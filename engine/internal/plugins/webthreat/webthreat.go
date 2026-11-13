package webthreat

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

var commonShellPaths = []string{
	"/shell.php", "/wso.php", "/c99.php", "/r57.php", "/alfa.php", "/b374k.php",
	"/uploads/shell.php", "/uploads/wso.php", "/wp-content/uploads/shell.php",
	"/images/shell.php", "/assets/shell.php", "/admin/shell.php", "/1.php", "/up.php",
}

var webshellSig = regexp.MustCompile(`(?i)(FilesMan|WSO\s+[0-9\.]+|b374k|c99shell|r57shell|Alfa\s+Team|eval\s*\(\s*(gzinflate|base64_decode)|shell_exec\s*\(\s*\$_(GET|POST))`)
var defacementSig = regexp.MustCompile(`(?i)(slot\s+gacor|judi\s+online|maxwin|pragmatic\s+play|zeus\s+slot|hacked\s+by)`)

type Plugin struct {
	client *http.Client
}

func New() *Plugin { return &Plugin{} }

func (p *Plugin) Manifest() api.Manifest {
	return api.Manifest{
		Name:        "web-threat-hunter",
		Version:     "1.0.0",
		Description: "Pemburu webshell aktif (WSO, c99, Alfa, b374k) dan defacement dari eksternal HTTP.",
		RiskLevel:   "P1",
	}
}

func (p *Plugin) Init(_ context.Context, _ api.Deps) error {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	p.client = &http.Client{Transport: tr, Timeout: 6 * time.Second}
	return nil
}

func (p *Plugin) Run(ctx context.Context, target api.Target, emit api.Emitter) error {
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil); err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0 R.A.T.E.L-Hunter/7.1")
		if resp, err := p.client.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
			_ = resp.Body.Close()
			if match := defacementSig.FindString(string(body)); match != "" {
				emit(api.Finding{
					Plugin:      "web-threat-hunter",
					Level:       api.SeverityHigh,
					Title:       "Indikasi Injeksi Halaman Defacement / Slot Judi Online",
					Description: "Ditemukan kata kunci anomali yang mengindikasikan halaman utama web telah disusupi.",
					Evidence:    "Matched keyword: " + match,
					Resource:    api.Resource{URL: target.URL, StatusCode: resp.StatusCode},
					Target:      api.TargetRef{Domain: target.Domain},
					Mitigation: &api.Mitigation{
						TitleID: "Audit Integritas File Web Root",
						StepsID: []string{"Periksa index.php / index.html dan bersihkan skrip injeksi pihak ketiga."},
					},
					Tags: []string{"threat-hunting", "defacement"},
				})
			}
		}
	}

	sem := semaphore.NewWeighted(10)
	var wg sync.WaitGroup
	for _, sp := range commonShellPaths {
		if ctx.Err() != nil {
			break
		}
		if err := sem.Acquire(ctx, 1); err != nil {
			break
		}
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			defer sem.Release(1)

			fullURL := strings.TrimRight(target.URL, "/") + path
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
			if sig := webshellSig.FindString(string(body)); sig != "" {
				emit(api.Finding{
					Plugin:      "web-threat-hunter",
					Level:       api.SeverityCritical,
					Title:       fmt.Sprintf("CRITICAL: Webshell Backdoor Aktif Terdeteksi pada %s", path),
					Description: "Terdeteksi antarmuka atau tanda tangan backdoor PHP yang memungkinkan eksekusi perintah jarak jauh.",
					Evidence:    "Signature matched: " + sig,
					Resource:    api.Resource{URL: fullURL, StatusCode: resp.StatusCode},
					Target:      api.TargetRef{Domain: target.Domain},
					Mitigation: &api.Mitigation{
						TitleID: "Isolasi & Hapus Webshell Segera",
						StepsID: []string{
							fmt.Sprintf("Hapus file %s dari server dan periksa access.log untuk melacak IP penyerang.", path),
							"Nonaktifkan eksekusi PHP di direktori uploads.",
						},
					},
					Tags: []string{"threat-hunting", "webshell", "critical"},
				})
			}
		}(sp)
	}
	wg.Wait()
	return nil
}
