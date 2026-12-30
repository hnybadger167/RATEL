package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ratel-hunter/core/internal/api"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		raw        string
		wantErr    bool
		wantHost   string
		wantPort   int
		wantScheme string
		wantURL    string
	}{
		{"example.com", false, "example.com", 443, "https", "https://example.com"},
		{"http://example.com", false, "example.com", 80, "http", "http://example.com"},
		{"https://example.com/path", false, "example.com", 443, "https", "https://example.com"},
		{"example.com:8443", false, "example.com", 8443, "https", "https://example.com:8443"},
		{"http://example.com:8080/x", false, "example.com", 8080, "http", "http://example.com:8080"},
		{"127.0.0.1", false, "127.0.0.1", 443, "https", "https://127.0.0.1"},
		{"example.com:abc", true, "", 0, "", ""},
		{"example.com:70000", true, "", 0, "", ""},
		{"ftp://example.com", true, "", 0, "", ""},
		{"", true, "", 0, "", ""},
	}
	for _, c := range cases {
		got, err := parseTarget(c.raw)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseTarget(%q) seharusnya error", c.raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseTarget(%q) error tak terduga: %v", c.raw, err)
			continue
		}
		if got.host != c.wantHost || got.port != c.wantPort || got.scheme != c.wantScheme || got.fullURL != c.wantURL {
			t.Errorf("parseTarget(%q) = %+v, want host=%s port=%d scheme=%s url=%s", c.raw, got, c.wantHost, c.wantPort, c.wantScheme, c.wantURL)
		}
	}
}

func TestPilihPlugin(t *testing.T) {
	all, err := pilihPlugin("all")
	if err != nil || len(all) != 6 {
		t.Fatalf("pilihPlugin(all) = %v, %v", all, err)
	}
	subset, err := pilihPlugin("recon, exposure,recon")
	if err != nil {
		t.Fatalf("pilihPlugin subset error: %v", err)
	}
	if len(subset) != 2 || subset[0] != "exposure" || subset[1] != "recon" {
		t.Errorf("subset = %v, want [exposure recon]", subset)
	}
	if _, err := pilihPlugin("tidak-ada"); err == nil {
		t.Error("plugin tidak dikenal seharusnya error")
	}
	if _, err := pilihPlugin(" , "); err == nil {
		t.Error("daftar plugin kosong seharusnya error")
	}
}

func signedToken(t *testing.T, priv ed25519.PrivateKey, g api.AuthorizationGrant) string {
	t.Helper()
	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, raw)
	return base64.URLEncoding.EncodeToString(append(sig, raw...))
}

func TestVerifikasiGrant(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "gateway_ed25519.pub")
	if err := os.WriteFile(pubPath, []byte(base64.URLEncoding.EncodeToString(pub)), 0o644); err != nil {
		t.Fatal(err)
	}
	valid := api.AuthorizationGrant{
		Target:       "example.com",
		Port:         443,
		Scheme:       "https",
		Plugins:      []string{"recon"},
		AllowPrivate: false,
		Expiry:       time.Now().Add(time.Minute).Unix(),
		Nonce:        "nonce-uji-1234567890",
	}
	token := signedToken(t, priv, valid)
	grant, err := verifikasiGrant(token, pubPath)
	if err != nil {
		t.Fatalf("grant valid ditolak: %v", err)
	}
	if grant.Target != "example.com" || grant.Plugins[0] != "recon" {
		t.Errorf("grant terbaca salah: %+v", grant)
	}

	if _, err := verifikasiGrant("", pubPath); err == nil {
		t.Error("token kosong seharusnya ditolak")
	}
	if _, err := verifikasiGrant("AAAA"+token, pubPath); err == nil {
		t.Error("token rusak seharusnya ditolak")
	}
	expired := valid
	expired.Expiry = time.Now().Add(-time.Minute).Unix()
	if _, err := verifikasiGrant(signedToken(t, priv, expired), pubPath); err == nil {
		t.Error("grant kedaluwarsa seharusnya ditolak")
	}
	tanpaPlugin := valid
	tanpaPlugin.Plugins = nil
	if _, err := verifikasiGrant(signedToken(t, priv, tanpaPlugin), pubPath); err == nil {
		t.Error("grant tanpa daftar plugin seharusnya ditolak")
	}
	if _, err := verifikasiGrant(token, filepath.Join(dir, "tidak-ada.pub")); err == nil {
		t.Error("pubkey yang tidak ada seharusnya error")
	}
}

func TestCocokkanGrant(t *testing.T) {
	parsed, err := parseTarget("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	base := func() *api.AuthorizationGrant {
		return &api.AuthorizationGrant{
			Target:       "example.com",
			Port:         443,
			Scheme:       "https",
			Plugins:      []string{"recon", "exposure"},
			AllowPrivate: false,
		}
	}
	if err := cocokkanGrant(base(), parsed, "", []string{"recon", "exposure"}); err != nil {
		t.Fatalf("grant cocok ditolak: %v", err)
	}

	// Target berbeda
	g := base()
	g.Target = "evil.example"
	if err := cocokkanGrant(g, parsed, "", []string{"recon", "exposure"}); err == nil {
		t.Error("target grant berbeda seharusnya ditolak")
	}
	// Port berbeda
	g = base()
	g.Port = 8443
	if err := cocokkanGrant(g, parsed, "", []string{"recon", "exposure"}); err == nil {
		t.Error("port grant berbeda seharusnya ditolak")
	}
	// Skema berbeda
	g = base()
	g.Scheme = "http"
	if err := cocokkanGrant(g, parsed, "", []string{"recon", "exposure"}); err == nil {
		t.Error("skema grant berbeda seharusnya ditolak")
	}
	// SSH berbeda
	g = base()
	g.SSHTarget = "root@10.0.0.1"
	if err := cocokkanGrant(g, parsed, "", []string{"recon", "exposure"}); err == nil {
		t.Error("ssh target grant berbeda seharusnya ditolak")
	}
	// Plugin melebihi grant
	if err := cocokkanGrant(base(), parsed, "", []string{"recon", "exposure", "loot"}); err == nil {
		t.Error("plugin di luar grant seharusnya ditolak")
	}
	// Plugin kurang dari grant
	if err := cocokkanGrant(base(), parsed, "", []string{"recon"}); err == nil {
		t.Error("daftar plugin tidak sama dengan grant seharusnya ditolak")
	}
	// Target privat tanpa AllowPrivate
	private, _ := parseTarget("https://127.0.0.1")
	if err := cocokkanGrant(base(), private, "", []string{"recon", "exposure"}); err == nil {
		t.Error("target loopback tanpa AllowPrivate seharusnya ditolak")
	}
	g = base()
	g.Target = "127.0.0.1"
	g.AllowPrivate = true
	if err := cocokkanGrant(g, private, "", []string{"recon", "exposure"}); err != nil {
		t.Errorf("target loopback dengan AllowPrivate seharusnya diizinkan: %v", err)
	}
}

func TestKlaimNonceReplay(t *testing.T) {
	dir := t.TempDir()
	expiry := time.Now().Add(time.Minute).Unix()
	if err := klaimNonce(dir, "nonce-uji-abcdef123456", expiry); err != nil {
		t.Fatalf("klaim pertama gagal: %v", err)
	}
	if err := klaimNonce(dir, "nonce-uji-abcdef123456", expiry); err == nil {
		t.Fatal("klaim kedua (replay) seharusnya ditolak")
	}
	if err := klaimNonce(dir, "pendek", expiry); err == nil {
		t.Error("nonce tidak valid seharusnya ditolak")
	}
}
