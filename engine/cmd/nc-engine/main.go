package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ratel-hunter/core/internal/api"
	"github.com/ratel-hunter/core/internal/plugins/exposure"
	"github.com/ratel-hunter/core/internal/plugins/loot"
	"github.com/ratel-hunter/core/internal/plugins/posture"
	"github.com/ratel-hunter/core/internal/plugins/recon"
	"github.com/ratel-hunter/core/internal/plugins/sshthreat"
	"github.com/ratel-hunter/core/internal/plugins/webthreat"
)

func main() {
	targetFlag := flag.String("t", "", "Target domain atau IP VPS")
	pluginsFlag := flag.String("plugins", "all", "Daftar plugin dipisah koma (recon,exposure,posture,loot,webthreat,sshthreat)")
	sshFlag := flag.String("ssh", "", "Target SSH opsional untuk audit forensik agentless (misal: root@103.x.x.x)")
	flag.Parse()

	if strings.TrimSpace(*targetFlag) == "" {
		fmt.Fprintln(os.Stderr, "Error: Target wajib diisi menggunakan flag -t")
		os.Exit(1)
	}

	if err := verifikasiGrant(); err != nil {
		fmt.Fprintln(os.Stderr, "Gateway: "+err.Error())
		os.Exit(1)
	}

	rawTarget := strings.TrimSpace(*targetFlag)
	scheme := "https"
	domain := rawTarget
	fullURL := rawTarget
	if strings.HasPrefix(rawTarget, "http://") {
		scheme = "http"
		domain = strings.TrimPrefix(rawTarget, "http://")
	} else if strings.HasPrefix(rawTarget, "https://") {
		scheme = "https"
		domain = strings.TrimPrefix(rawTarget, "https://")
	} else {
		fullURL = "https://" + rawTarget
	}

	target := api.Target{
		Domain:    domain,
		URL:       fullURL,
		Scheme:    scheme,
		SSHTarget: strings.TrimSpace(*sshFlag),
	}

	registry := map[string]api.Plugin{
		"recon":     recon.New(),
		"exposure":  exposure.New(),
		"posture":   posture.New(),
		"loot":      loot.New(),
		"webthreat": webthreat.New(),
		"sshthreat": sshthreat.New(),
	}

	var selected []api.Plugin
	if *pluginsFlag == "" || *pluginsFlag == "all" {
		for _, p := range registry {
			selected = append(selected, p)
		}
	} else {
		for _, name := range strings.Split(*pluginsFlag, ",") {
			if p, ok := registry[strings.TrimSpace(name)]; ok {
				selected = append(selected, p)
			}
		}
	}

	var mu sync.Mutex
	emit := func(f api.Finding) {
		mu.Lock()
		defer mu.Unlock()
		if raw, err := json.Marshal(f); err == nil {
			fmt.Println(string(raw))
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, p := range selected {
		wg.Add(1)
		go func(pl api.Plugin) {
			defer wg.Done()
			_ = pl.Init(ctx, api.Deps{})
			_ = pl.Run(ctx, target, emit)
		}(p)
	}
	wg.Wait()
}

func verifikasiGrant() error {
	token := os.Getenv("RATEL_GRANT_TOKEN")
	pubkeyB64 := os.Getenv("RATEL_GATEWAY_PUBKEY")
	if token == "" || pubkeyB64 == "" {
		return fmt.Errorf("grant token atau public key tidak tersedia; jalankan hanya lewat adapter ratel (nc-engine tidak bisa dijalankan CLI langsung)")
	}
	pubkey, err := decodePubkey(pubkeyB64)
	if err != nil {
		return fmt.Errorf("grant pubkey tidak valid: %w", err)
	}
	edPubkey, ok := pubkey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("pubkey bukan ed25519")
	}
	decoder := &grantDecoder{
		publicKey: edPubkey,
	}
	grant, err := decoder.decode(token)
	if err != nil {
		return fmt.Errorf("verifikasi grant gagal: %w", err)
	}
	if grant.Expiry < time.Now().Unix() {
		return fmt.Errorf("grant kadaluwarsa")
	}
	if !strings.EqualFold(grant.Scheme, "http") && !strings.EqualFold(grant.Scheme, "https") {
		return fmt.Errorf("skema grant tidak didukung: %s", grant.Scheme)
	}
	if grant.Port < 1 || grant.Port > 65535 {
		return fmt.Errorf("port grant tidak valid: %d", grant.Port)
	}
	if len(grant.Plugins) > 0 {
		if strings.Contains(getEnv("RATEL_PLUGINS", ""), "all") {
			return fmt.Errorf("plugin 'all' tidak bisa digabung dengan grant berisi daftar spesifik")
		}
	}
	return nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func decodePubkey(b64 string) (crypto.PublicKey, error) {
	decoded, err := base64.URLEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	if len(decoded) != 32 {
		return nil, fmt.Errorf("pubkey panjang tidak valid: %d byte", len(decoded))
	}
	return ed25519.PublicKey(decoded), nil
}

type grantDecoder struct {
	publicKey ed25519.PublicKey
}

func (d *grantDecoder) decode(token string) (*api.AuthorizationGrant, error) {
	padded := token
	if rem := len(token) % 4; rem != 0 {
		padded = token + strings.Repeat("=", 4-rem)
	}
	decoded, err := base64.URLEncoding.DecodeString(padded)
	if err != nil {
		return nil, err
	}
	if len(decoded) < 64+1 {
		return nil, fmt.Errorf("token terlalu pendek")
	}
	sig := decoded[:64]
	grantBytes := decoded[64:]
	var sigBuf [64]byte
	copy(sigBuf[:], sig)
	if !ed25519.Verify(d.publicKey, grantBytes, sigBuf[:]) {
		return nil, fmt.Errorf("tanda tangan grant tidak valid")
	}
	var grant api.AuthorizationGrant
	if err := json.Unmarshal(grantBytes, &grant); err != nil {
		return nil, err
	}
	return &grant, nil
}
