package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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

var semuaNamaPlugin = []string{"exposure", "loot", "posture", "recon", "sshthreat", "webthreat"}

var polaNonce = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

type targetTervalidasi struct {
	scheme   string
	host     string
	port     int
	hostPort string
	fullURL  string
}

func main() {
	targetFlag := flag.String("t", "", "Target domain atau IP VPS")
	pluginsFlag := flag.String("plugins", "all", "Daftar plugin dipisah koma (recon,exposure,posture,loot,webthreat,sshthreat)")
	sshFlag := flag.String("ssh", "", "Target SSH opsional untuk audit forensik agentless (misal: root@103.x.x.x)")
	flag.Parse()

	if strings.TrimSpace(*targetFlag) == "" {
		fmt.Fprintln(os.Stderr, "Error: Target wajib diisi menggunakan flag -t")
		os.Exit(1)
	}

	parsed, err := parseTarget(*targetFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error: "+err.Error())
		os.Exit(1)
	}

	namaTerpilih, err := pilihPlugin(*pluginsFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error: "+err.Error())
		os.Exit(1)
	}

	grant, err := verifikasiGrant(os.Getenv("RATEL_GRANT_TOKEN"), pathPubkeyGateway())
	if err != nil {
		fmt.Fprintln(os.Stderr, "Gateway: "+err.Error())
		os.Exit(1)
	}

	if err := cocokkanGrant(grant, parsed, strings.TrimSpace(*sshFlag), namaTerpilih); err != nil {
		fmt.Fprintln(os.Stderr, "Gateway: "+err.Error())
		os.Exit(1)
	}

	if err := klaimNonce(dirNonce(), grant.Nonce, grant.Expiry); err != nil {
		fmt.Fprintln(os.Stderr, "Gateway: "+err.Error())
		os.Exit(1)
	}

	registry := map[string]api.Plugin{
		"recon":     recon.New(),
		"exposure":  exposure.New(),
		"posture":   posture.New(),
		"loot":      loot.New(),
		"webthreat": webthreat.New(),
		"sshthreat": sshthreat.New(),
	}

	target := api.Target{
		Domain:    parsed.hostPort,
		URL:       parsed.fullURL,
		Scheme:    parsed.scheme,
		SSHTarget: strings.TrimSpace(*sshFlag),
	}

	var selected []api.Plugin
	for _, name := range namaTerpilih {
		selected = append(selected, registry[name])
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
	deps := api.Deps{AllowPrivate: grant.AllowPrivate}
	var wg sync.WaitGroup
	for _, p := range selected {
		wg.Add(1)
		go func(pl api.Plugin) {
			defer wg.Done()
			_ = pl.Init(ctx, deps)
			_ = pl.Run(ctx, target, emit)
		}(p)
	}
	wg.Wait()
}

func pathPubkeyGateway() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("HOME")
	}
	return filepath.Join(home, ".ratel_v2", "keys", "gateway_ed25519.pub")
}

func dirNonce() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("HOME")
	}
	return filepath.Join(home, ".ratel_v2", "nonces")
}

func parseTarget(raw string) (targetTervalidasi, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return targetTervalidasi{}, errors.New("target kosong")
	}
	scheme := "https"
	rest := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = strings.ToLower(raw[:i])
		rest = raw[i+3:]
	}
	if scheme != "http" && scheme != "https" {
		return targetTervalidasi{}, fmt.Errorf("skema target tidak didukung: %s", scheme)
	}
	rest = strings.SplitN(rest, "/", 2)[0]
	if rest == "" {
		return targetTervalidasi{}, errors.New("host target kosong")
	}
	host := rest
	port := 443
	if scheme == "http" {
		port = 80
	}
	if h, p, err := net.SplitHostPort(rest); err == nil {
		host = h
		pn, convErr := strconv.Atoi(p)
		if convErr != nil || pn < 1 || pn > 65535 {
			return targetTervalidasi{}, fmt.Errorf("port target tidak valid: %s", p)
		}
		port = pn
	} else if strings.Count(rest, ":") == 1 {
		// host:port dengan port tidak valid (mis. domain:abc)
		return targetTervalidasi{}, fmt.Errorf("host:port target tidak valid: %s", rest)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return targetTervalidasi{}, errors.New("host target kosong")
	}
	hostPort := host
	if port != 80 && port != 443 || (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
		hostPort = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return targetTervalidasi{
		scheme:   scheme,
		host:     host,
		port:     port,
		hostPort: hostPort,
		fullURL:  scheme + "://" + hostPort,
	}, nil
}

func pilihPlugin(flag string) ([]string, error) {
	flag = strings.TrimSpace(flag)
	if flag == "" || flag == "all" {
		out := append([]string(nil), semuaNamaPlugin...)
		sort.Strings(out)
		return out, nil
	}
	valid := make(map[string]bool, len(semuaNamaPlugin))
	for _, n := range semuaNamaPlugin {
		valid[n] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(flag, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if !valid[name] {
			return nil, fmt.Errorf("plugin tidak dikenal: %s", name)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, errors.New("daftar plugin kosong")
	}
	sort.Strings(out)
	return out, nil
}

// verifikasiGrant memverifikasi tanda tangan Ed25519, masa berlaku, dan bentuk grant.
func verifikasiGrant(token, pubkeyPath string) (*api.AuthorizationGrant, error) {
	if token == "" {
		return nil, errors.New("grant token tidak tersedia; nc-engine hanya boleh dijalankan lewat adapter ratel")
	}
	pubkey, err := bacaPubkeyGateway(pubkeyPath)
	if err != nil {
		return nil, err
	}
	edPubkey, ok := pubkey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("pubkey bukan ed25519")
	}
	decoder := &grantDecoder{publicKey: edPubkey}
	grant, err := decoder.decode(token)
	if err != nil {
		return nil, fmt.Errorf("verifikasi grant gagal: %w", err)
	}
	if grant.Expiry < time.Now().Unix() {
		return nil, errors.New("grant kadaluwarsa")
	}
	if !strings.EqualFold(grant.Scheme, "http") && !strings.EqualFold(grant.Scheme, "https") {
		return nil, fmt.Errorf("skema grant tidak didukung: %s", grant.Scheme)
	}
	if grant.Port < 1 || grant.Port > 65535 {
		return nil, fmt.Errorf("port grant tidak valid: %d", grant.Port)
	}
	if !polaNonce.MatchString(grant.Nonce) {
		return nil, errors.New("nonce grant tidak valid")
	}
	if len(grant.Plugins) == 0 {
		return nil, errors.New("grant tidak mencantumkan daftar plugin")
	}
	return grant, nil
}

// cocokkanGrant memastikan grant benar-benar mengikat target, port, skema, SSH, dan plugin yang diminta.
func cocokkanGrant(grant *api.AuthorizationGrant, t targetTervalidasi, sshTarget string, pluginDiminta []string) error {
	if !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(grant.Target), "."), strings.TrimSuffix(strings.TrimSpace(t.host), ".")) {
		return fmt.Errorf("target grant (%s) tidak cocok dengan target yang diminta (%s)", grant.Target, t.host)
	}
	if strings.ToLower(strings.TrimSpace(grant.Scheme)) != t.scheme {
		return fmt.Errorf("skema grant (%s) tidak cocok dengan skema target (%s)", grant.Scheme, t.scheme)
	}
	if grant.Port != t.port {
		return fmt.Errorf("port grant (%d) tidak cocok dengan port target (%d)", grant.Port, t.port)
	}
	if strings.TrimSpace(grant.SSHTarget) != strings.TrimSpace(sshTarget) {
		return errors.New("ssh target grant tidak cocok dengan flag -ssh")
	}
	if !grant.AllowPrivate {
		if ip := net.ParseIP(t.host); ip != nil {
			if !api.IPDiizinkan(ip, false) {
				return fmt.Errorf("target IP %s bersifat privat/loopback dan tidak diizinkan grant", t.host)
			}
		} else if ips, err := net.LookupIP(t.host); err == nil {
			for _, ip := range ips {
				if !api.IPDiizinkan(ip, false) {
					return fmt.Errorf("domain %s menuju alamat privat/loopback %s yang tidak diizinkan grant", t.host, ip.String())
				}
			}
		}
	}
	diminta := map[string]bool{}
	for _, n := range pluginDiminta {
		diminta[strings.TrimSpace(n)] = true
	}
	diberikan := map[string]bool{}
	for _, n := range grant.Plugins {
		diberikan[strings.TrimSpace(n)] = true
	}
	if len(diminta) != len(diberikan) {
		return errors.New("daftar plugin grant tidak cocok dengan plugin yang diminta")
	}
	for n := range diminta {
		if !diberikan[n] {
			return fmt.Errorf("plugin %s tidak diizinkan oleh grant", n)
		}
	}
	return nil
}

// klaimNonce mencatat nonce secara atomik (O_EXCL) agar grant tidak dapat diputar ulang.
func klaimNonce(dir, nonce string, expiry int64) error {
	if !polaNonce.MatchString(nonce) {
		return errors.New("nonce tidak valid untuk disimpan")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("gagal menyiapkan direktori nonce: %w", err)
	}
	path := filepath.Join(dir, nonce+".json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return errors.New("nonce sudah pernah dipakai (replay ditolak)")
		}
		return fmt.Errorf("gagal mencatat nonce: %w", err)
	}
	_, werr := f.WriteString(fmt.Sprintf(`{"nonce":%q,"expiry":%d,"used_at":%d}`, nonce, expiry, time.Now().Unix()))
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(path)
		return errors.New("gagal menulis catatan nonce")
	}
	bersihkanNonceKedaluwarsa(dir)
	return nil
}

func bersihkanNonceKedaluwarsa(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			continue
		}
		var rec struct {
			Expiry int64 `json:"expiry"`
		}
		if json.Unmarshal(raw, &rec) == nil && rec.Expiry > 0 && rec.Expiry+3600 < now {
			_ = os.Remove(p)
		}
	}
}

// bacaPubkeyGateway membaca public key gateway dari berkas, menerima format
// baku base64url maupun 32 byte mentah (kompatibel dengan berkas lama).
func bacaPubkeyGateway(path string) (crypto.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("public key gateway tidak dapat dibaca dari %s: %w", path, err)
	}
	data := bytes.TrimSpace(raw)
	if len(data) == ed25519.PublicKeySize {
		return ed25519.PublicKey(append([]byte(nil), data...)), nil
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(append([]byte(nil), raw...)), nil
	}
	pub, err := decodePubkey(string(data))
	if err != nil {
		return nil, fmt.Errorf("grant pubkey tidak valid: %w", err)
	}
	return pub, nil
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
		return nil, errors.New("token terlalu pendek")
	}
	sig := decoded[:64]
	grantBytes := decoded[64:]
	var sigBuf [64]byte
	copy(sigBuf[:], sig)
	if !ed25519.Verify(d.publicKey, grantBytes, sigBuf[:]) {
		return nil, errors.New("tanda tangan grant tidak valid")
	}
	var grant api.AuthorizationGrant
	if err := json.Unmarshal(grantBytes, &grant); err != nil {
		return nil, err
	}
	return &grant, nil
}
