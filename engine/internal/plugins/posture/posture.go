package posture

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ratel-hunter/core/internal/api"
)

type Plugin struct {
	client *http.Client
}

func New() *Plugin { return &Plugin{} }

func (p *Plugin) Manifest() api.Manifest {
	return api.Manifest{
		Name:        "posture-fingerprint",
		Version:     "1.0.0",
		Description: "Deteksi tech-stack, HTTP Security Headers, dan CORS Misconfiguration.",
		RiskLevel:   "P0",
	}
}

func (p *Plugin) Init(_ context.Context, _ api.Deps) error {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	p.client = &http.Client{Transport: tr, Timeout: 8 * time.Second}
	return nil
}

func (p *Plugin) Run(ctx context.Context, target api.Target, emit api.Emitter) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 R.A.T.E.L-Hunter/7.1")
	req.Header.Set("Origin", "https://evil-attacker.example.com")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	serverHdr := resp.Header.Get("Server")
	poweredBy := resp.Header.Get("X-Powered-By")
	if serverHdr != "" || poweredBy != "" {
		emit(api.Finding{
			Plugin:      "posture-fingerprint",
			Level:       api.SeverityLow,
			Title:       "Information Disclosure pada HTTP Response Header",
			Description: "Server membocorkan identitas perangkat lunak dan versi yang digunakan.",
			Evidence:    strings.TrimSpace(fmt.Sprintf("Server: %s | X-Powered-By: %s", serverHdr, poweredBy)),
			Resource:    api.Resource{URL: target.URL, StatusCode: resp.StatusCode},
			Target:      api.TargetRef{Domain: target.Domain},
			Mitigation: &api.Mitigation{
				TitleID: "Sembunyikan Banner Server",
				StepsID: []string{"Tambahkan `server_tokens off;` di Nginx dan `expose_php = Off` di php.ini."},
			},
			Tags: []string{"fingerprint", "headers"},
		})
	}

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := resp.Header.Get("Access-Control-Allow-Credentials")
	if acao == "https://evil-attacker.example.com" || (acao == "*" && strings.EqualFold(acac, "true")) {
		emit(api.Finding{
			Plugin:      "posture-fingerprint",
			Level:       api.SeverityHigh,
			Title:       "CORS Misconfiguration (Arbitrary Origin Reflected)",
			Description: "Aplikasi merefleksikan sembarang Origin pada header Access-Control-Allow-Origin.",
			Evidence:    fmt.Sprintf("ACAO: %s | ACAC: %s", acao, acac),
			Resource:    api.Resource{URL: target.URL, StatusCode: resp.StatusCode},
			Target:      api.TargetRef{Domain: target.Domain},
			Mitigation: &api.Mitigation{
				TitleID: "Batasi Whitelist Domain CORS",
				StepsID: []string{"Ganti wildcard/reflected origin dengan daftar domain tepercaya secara eksplisit."},
			},
			Tags: []string{"bug-bounty", "cors"},
		})
	}

	var missing []string
	for _, h := range []string{"Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"} {
		if resp.Header.Get(h) == "" {
			missing = append(missing, h)
		}
	}
	if len(missing) > 0 {
		emit(api.Finding{
			Plugin:      "posture-fingerprint",
			Level:       api.SeverityLow,
			Title:       fmt.Sprintf("Missing %d HTTP Security Headers", len(missing)),
			Description: "Header perlindungan browser tidak ditemukan pada respons utama.",
			Evidence:    "Missing: " + strings.Join(missing, ", "),
			Resource:    api.Resource{URL: target.URL, StatusCode: resp.StatusCode},
			Target:      api.TargetRef{Domain: target.Domain},
			Mitigation: &api.Mitigation{
				TitleID: "Tambahkan Security Headers pada Web Server",
				StepsID: []string{"Konfigurasikan HSTS, X-Frame-Options: DENY, dan X-Content-Type-Options: nosniff."},
			},
			Tags: []string{"hardening", "headers"},
		})
	}
	return nil
}
