package loot

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ratel-hunter/core/internal/api"
	"golang.org/x/sync/semaphore"
)

type probeRule struct {
	path    string
	pattern *regexp.Regexp
	title   string
	level   api.Severity
}

var lootRules = []probeRule{
	{"/.env", regexp.MustCompile(`(?m)^(APP_KEY|DB_PASSWORD|AWS_SECRET_ACCESS_KEY|REDIS_PASSWORD|MAIL_PASSWORD)=.+`), "File Environment (.env) Terekspos ke Publik", api.SeverityCritical},
	{"/.git/HEAD", regexp.MustCompile(`(?m)^ref:\s+refs/heads/`), "Direktori Git (.git/HEAD) Terekspos ke Publik", api.SeverityHigh},
	{"/storage/logs/laravel.log", regexp.MustCompile(`(?i)(Stack trace:|local\.ERROR:|production\.ERROR:)`), "Log Aplikasi Laravel Bocor ke Publik", api.SeverityHigh},
	{"/phpinfo.php", regexp.MustCompile(`(?i)<title>phpinfo\(\)</title>`), "Halaman Diagnostik phpinfo.php Terekspos", api.SeverityMedium},
	{"/backup.sql", regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|MySQL dump)`), "File Database Dump (backup.sql) Terekspos", api.SeverityCritical},
	{"/db.sql", regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|PostgreSQL database dump)`), "File Database Dump (db.sql) Terekspos", api.SeverityCritical},
	{"/docker-compose.yml", regexp.MustCompile(`(?m)^(version:|services:)`), "Konfigurasi docker-compose.yml Terekspos", api.SeverityMedium},
}

type Plugin struct {
	client *http.Client
}

func New() *Plugin { return &Plugin{} }

func (p *Plugin) Manifest() api.Manifest {
	return api.Manifest{
		Name:        "loot-hunter",
		Version:     "1.0.0",
		Description: "Pemburu file sensitif & kredensial bocor dengan validasi konten anti-Soft-404.",
		RiskLevel:   "P1",
	}
}

func (p *Plugin) Init(_ context.Context, _ api.Deps) error {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	p.client = &http.Client{Transport: tr, Timeout: 6 * time.Second}
	return nil
}

func (p *Plugin) Run(ctx context.Context, target api.Target, emit api.Emitter) error {
	sem := semaphore.NewWeighted(10)
	var wg sync.WaitGroup

	for _, rule := range lootRules {
		if ctx.Err() != nil {
			break
		}
		if err := sem.Acquire(ctx, 1); err != nil {
			break
		}
		wg.Add(1)
		go func(r probeRule) {
			defer wg.Done()
			defer sem.Release(1)

			fullURL := strings.TrimRight(target.URL, "/") + r.path
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 R.A.T.E.L-Hunter/7.1")

			resp, err := p.client.Do(req)
			if err != nil || resp.StatusCode != http.StatusOK {
				return
			}
			defer resp.Body.Close()

			body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			if err != nil {
				return
			}
			content := string(body)

			if !r.pattern.MatchString(content) {
				return
			}

			snippet := content
			if len(snippet) > 140 {
				snippet = snippet[:140] + "... [REDACTED]"
			}

			emit(api.Finding{
				Plugin:      "loot-hunter",
				Level:       r.level,
				Title:       r.title,
				Description: fmt.Sprintf("File sensitif pada %s dapat diunduh secara publik dan tervalidasi isinya.", r.path),
				Evidence:    strings.ReplaceAll(snippet, "\n", " "),
				Resource:    api.Resource{URL: fullURL, StatusCode: resp.StatusCode},
				Target:      api.TargetRef{Domain: target.Domain},
				Mitigation: &api.Mitigation{
					TitleID: "Cabut Akses Publik File Sensitif",
					StepsID: []string{
						fmt.Sprintf("Hapus atau pindahkan file %s keluar dari document root publik.", r.path),
						" Tambahkan aturan deny all pada blok server Nginx.",
					},
				},
				Tags: []string{"loot", "bug-bounty", "data-exposure"},
			})
		}(rule)
	}
	wg.Wait()
	return nil
}
