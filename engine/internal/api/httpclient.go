package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

// ClientOptions mengatur kebijakan klien HTTP yang dibatasi scope target.
type ClientOptions struct {
	AllowPrivate bool
	Timeout      time.Duration
}

// IPDiizinkan menentukan apakah alamat IP boleh dihubungi menurut kebijakan scope.
// Alamat unspecified, multicast, dan link-local selalu ditolak; loopback/privat
// hanya diizinkan bila AllowPrivate bernilai true.
func IPDiizinkan(ip net.IP, allowPrivate bool) bool {
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return allowPrivate
	}
	return true
}

func alamatEfektif(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return u.Scheme + "://" + u.Hostname() + ":" + port
}

// ResolveIPTerizinkan menyaring hasil resolusi DNS sesuai kebijakan scope.
func ResolveIPTerizinkan(host string, allowPrivate bool) ([]net.IP, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	var allowed []net.IP
	for _, ip := range ips {
		if IPDiizinkan(ip, allowPrivate) {
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("scope: tidak ada alamat IP yang diizinkan untuk %s", host)
	}
	return allowed, nil
}

// NewScopedHTTPClient membuat klien HTTP yang:
//   - hanya berdial ke IP yang lolos kebijakan scope (pinned IP, anti DNS rebinding),
//   - menolak redirect lintas host/skema/port dan redirect dengan userinfo,
//   - membatasi jumlah redirect.
//
// InsecureSkipVerify dipertahankan karena target pemindaian dapat memakai
// sertifikat self-signed/kedaluwarsa; temuan TLS dilaporkan oleh plugin exposure.
func NewScopedHTTPClient(opts ClientOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ipa := range ips {
				if !IPDiizinkan(ipa.IP, opts.AllowPrivate) {
					continue
				}
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipa.IP.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("scope: tidak ada alamat IP yang diizinkan untuk %s", host)
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("scope: jumlah redirect melebihi batas")
			}
			prev := via[len(via)-1]
			if alamatEfektif(req.URL) != alamatEfektif(prev.URL) {
				return errors.New("scope: redirect lintas host/skema/port ditolak")
			}
			if req.URL.User != nil {
				return errors.New("scope: redirect dengan userinfo ditolak")
			}
			return nil
		},
	}
}
