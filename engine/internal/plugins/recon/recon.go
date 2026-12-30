package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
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
		Name:        "recon-surface",
		Version:     "1.0.0",
		Description: "Pemetaan DNS & enumerasi subdomain pasif via Certificate Transparency (crt.sh).",
		RiskLevel:   "P0",
	}
}

func (p *Plugin) Init(_ context.Context, deps api.Deps) error {
	p.client = api.NewScopedHTTPClient(api.ClientOptions{AllowPrivate: deps.AllowPrivate, Timeout: 10 * time.Second})
	return nil
}

func (p *Plugin) Run(ctx context.Context, target api.Target, emit api.Emitter) error {
	host := strings.Split(target.Domain, ":")[0]
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err == nil && len(ips) > 0 {
		emit(api.Finding{
			Plugin:      "recon-surface",
			Level:       api.SeverityInfo,
			Title:       fmt.Sprintf("Resolusi IP Utama Target: %s", strings.Join(ips, ", ")),
			Description: "Alamat IP publik yang terasosiasi dengan domain target berhasil dipetakan.",
			Evidence:    strings.Join(ips, ", "),
			Resource:    api.Resource{Host: host},
			Target:      api.TargetRef{Domain: host, IP: ips[0]},
			Tags:        []string{"recon", "dns"},
		})
	}

	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "R.A.T.E.L-Hunter/7.1")

	resp, err := p.client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	defer resp.Body.Close()

	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var subs []string
	for _, e := range entries {
		for _, line := range strings.Split(e.NameValue, "\n") {
			sub := strings.TrimSpace(strings.TrimPrefix(line, "*."))
			if sub != "" && sub != host && strings.HasSuffix(sub, host) && !seen[sub] {
				seen[sub] = true
				subs = append(subs, sub)
				if len(subs) >= 25 {
					break
				}
			}
		}
		if len(subs) >= 25 {
			break
		}
	}

	if len(subs) > 0 {
		emit(api.Finding{
			Plugin:      "recon-surface",
			Level:       api.SeverityInfo,
			Title:       fmt.Sprintf("Ditemukan %d Subdomain dari Log Sertifikat Publik", len(subs)),
			Description: "Subdomain terdeteksi melalui Certificate Transparency logs untuk perluasan permukaan audit.",
			Evidence:    strings.Join(subs, ", "),
			Resource:    api.Resource{Host: host},
			Target:      api.TargetRef{Domain: host},
			Tags:        []string{"recon", "subdomains"},
		})
	}
	return nil
}
