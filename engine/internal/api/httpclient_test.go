package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestIPDiizinkan(t *testing.T) {
	cases := []struct {
		ip           string
		allowPrivate bool
		want         bool
	}{
		{"127.0.0.1", false, false},
		{"127.0.0.1", true, true},
		{"10.0.0.5", false, false},
		{"10.0.0.5", true, true},
		{"192.168.1.2", false, false},
		{"192.168.1.2", true, true},
		{"169.254.169.254", true, false}, // link-local metadata selalu ditolak
		{"0.0.0.0", true, false},
		{"224.0.0.1", true, false},
		{"93.184.216.34", false, true},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if got := IPDiizinkan(ip, c.allowPrivate); got != c.want {
			t.Errorf("IPDiizinkan(%s, %v) = %v, want %v", c.ip, c.allowPrivate, got, c.want)
		}
	}
	if IPDiizinkan(nil, true) {
		t.Error("IPDiizinkan(nil) harus false")
	}
}

func TestScopedClientMenolakLoopbackTanpaAllowPrivate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	client := NewScopedHTTPClient(ClientOptions{AllowPrivate: false, Timeout: 2 * time.Second})
	resp, err := client.Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("klien tanpa AllowPrivate seharusnya menolak loopback")
	}
}

func TestScopedClientMengizinkanLoopbackDenganAllowPrivate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	client := NewScopedHTTPClient(ClientOptions{AllowPrivate: true, Timeout: 3 * time.Second})
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("klien dengan AllowPrivate gagal mengakses loopback: %v", err)
	}
	_ = resp.Body.Close()
}

func TestScopedClientMenolakRedirectLintasHost(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("other"))
	}))
	defer other.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer origin.Close()

	client := NewScopedHTTPClient(ClientOptions{AllowPrivate: true, Timeout: 3 * time.Second})
	resp, err := client.Get(origin.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("redirect lintas host seharusnya ditolak")
	}
}

func TestScopedClientMengizinkanRedirectHostSama(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/akhir", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("selesai"))
	}))
	defer srv.Close()

	client := NewScopedHTTPClient(ClientOptions{AllowPrivate: true, Timeout: 3 * time.Second})
	resp, err := client.Get(srv.URL + "/start")
	if err != nil {
		t.Fatalf("redirect host sama seharusnya diizinkan: %v", err)
	}
	_ = resp.Body.Close()
	if resp.Request.URL.Path != "/akhir" {
		t.Errorf("path akhir = %s, want /akhir", resp.Request.URL.Path)
	}
}

func TestScopedClientMenolakTerlaluBanyakRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/lingkaran", http.StatusFound)
	}))
	defer srv.Close()

	client := NewScopedHTTPClient(ClientOptions{AllowPrivate: true, Timeout: 3 * time.Second})
	resp, err := client.Get(srv.URL + "/lingkaran")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("loop redirect seharusnya ditolak")
	}
}

func TestAlamatEfektif(t *testing.T) {
	u1, _ := url.Parse("https://example.com/a")
	u2, _ := url.Parse("https://example.com:443/b")
	if alamatEfektif(u1) != alamatEfektif(u2) {
		t.Errorf("port default 443 harus setara: %s vs %s", alamatEfektif(u1), alamatEfektif(u2))
	}
	u3, _ := url.Parse("http://example.com/a")
	if alamatEfektif(u1) == alamatEfektif(u3) {
		t.Error("skema berbeda harus menghasilkan alamat efektif berbeda")
	}
}
