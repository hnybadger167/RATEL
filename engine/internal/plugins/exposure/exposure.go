package exposure

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/ratel-hunter/core/internal/api"
)

type Plugin struct {
	allowPrivate bool
}

func New() *Plugin { return &Plugin{} }

func (p *Plugin) Manifest() api.Manifest {
	return api.Manifest{
		Name:        "service-exposure",
		Version:     "1.0.0",
		Description: "Audit port layanan kritikal terekspos (DB, Docker, SSH) dan validasi SSL/TLS.",
		RiskLevel:   "P0",
	}
}

func (p *Plugin) Init(_ context.Context, deps api.Deps) error {
	p.allowPrivate = deps.AllowPrivate
	return nil
}

var criticalPorts = []struct {
	port  int
	name  string
	level api.Severity
	desc  string
	fix   string
}{
	{21, "FTP", api.SeverityMedium, "Layanan FTP tidak terenkripsi terbuka ke publik.", "Nonaktifkan FTP dan gunakan SFTP berbasis SSH."},
	{22, "SSH", api.SeverityInfo, "Port manajemen SSH terbuka ke publik.", "Pastikan autentikasi password dinonaktifkan dan gunakan SSH Key + Fail2Ban."},
	{2375, "Docker Daemon Unencrypted API", api.SeverityCritical, "API Docker tanpa TLS terbuka ke publik, memungkinkan pengambilalihan root penuh!", "Segera blokir port 2375 di firewall (ufw deny 2375) dan aktifkan TLS."},
	{3306, "MySQL/MariaDB", api.SeverityHigh, "Port database MySQL terbuka langsung ke internet publik.", "Ubah bind-address menjadi 127.0.0.1 di my.cnf dan blokir port 3306 di firewall."},
	{5432, "PostgreSQL", api.SeverityHigh, "Port database PostgreSQL terbuka langsung ke internet publik.", "Batasi listen_addresses ke localhost di postgresql.conf dan tutup port 5432."},
	{6379, "Redis", api.SeverityCritical, "Port Redis terbuka ke publik; rentan terhadap RCE melalui penulisan SSH key/cron.", "Set bind 127.0.0.1 dan requirepass di redis.conf, lalu tutup port 6379."},
	{27017, "MongoDB", api.SeverityHigh, "Port database MongoDB terekspos ke jaringan publik.", "Aktifkan autentikasi dan batasi bindIp ke 127.0.0.1."},
}

func (p *Plugin) dialTerizinkan(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	ips, err := api.ResolveIPTerizinkan(host, p.allowPrivate)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	var lastErr error
	for _, ip := range ips {
		conn, derr := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("scope: tidak ada alamat IP yang diizinkan untuk %s", host)
}

func (p *Plugin) Run(ctx context.Context, target api.Target, emit api.Emitter) error {
	host := strings.Split(target.Domain, ":")[0]
	var wg sync.WaitGroup

	for _, cp := range criticalPorts {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(port int, name string, level api.Severity, desc, fix string) {
			defer wg.Done()
			conn, err := p.dialTerizinkan(ctx, host, port, 2500*time.Millisecond)
			if err != nil {
				return
			}
			_ = conn.Close()

			emit(api.Finding{
				Plugin:      "service-exposure",
				Level:       level,
				Title:       fmt.Sprintf("Port Terbuka: %d/tcp (%s)", port, name),
				Description: desc,
				Evidence:    net.JoinHostPort(host, fmt.Sprintf("%d", port)) + " [OPEN]",
				Resource:    api.Resource{Host: host, Port: port},
				Target:      api.TargetRef{Domain: host},
				Mitigation: &api.Mitigation{
					TitleID: fmt.Sprintf("Amankan Layanan %s (Port %d)", name, port),
					StepsID: []string{fix, fmt.Sprintf("ufw deny %d/tcp", port)},
				},
				Tags: []string{"exposure", "port-scan"},
			})
		}(cp.port, cp.name, cp.level, cp.desc, cp.fix)
	}
	wg.Wait()

	rawConn, err := p.dialTerizinkan(ctx, host, 443, 4*time.Second)
	if err == nil {
		conn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
		if herr := conn.HandshakeContext(ctx); herr != nil {
			_ = conn.Close()
			return nil
		}
		defer conn.Close()
		state := conn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
			if daysLeft < 0 || daysLeft < 14 || conn.VerifyHostname(host) != nil {
				expired := daysLeft < 0
				hostnameOK := conn.VerifyHostname(host) == nil
				level := api.SeverityMedium
				title := ""
				desc := ""
				mitigation := "Perbarui sertifikat SSL/TLS yang kedaluwarsa atau gagal verifikasi hostname."
				if expired {
					title = fmt.Sprintf("Sertifikat SSL/TLS Telah Kedaluwarsa (%d hari sejak kadaluwarsa)", -daysLeft)
					desc = fmt.Sprintf("Sertifikat untuk %s telah kedaluwarsa pada %s.", cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02"))
				} else if !hostnameOK {
					title = fmt.Sprintf("Penolakan Verifikasi Hostname TLS pada %s", host)
					desc = fmt.Sprintf("Hostname %s gagal diverifikasi oleh koneksi TLS; kemungkinan SNI mismatch atau MITM.", host)
				} else {
					title = fmt.Sprintf("Sertifikat SSL/TLS Hampir Kedaluwarsa (%d hari tersisa)", daysLeft)
					desc = fmt.Sprintf("Sertifikat untuk %s akan berakhir pada %s.", cert.Subject.CommonName, cert.NotAfter.Format("2006-01-02"))
				}
				emit(api.Finding{
					Plugin:      "service-exposure",
					Level:       level,
					Title:       title,
					Description: desc,
					Evidence:    cert.NotAfter.Format(time.RFC3339),
					Resource:    api.Resource{Host: host, Port: 443},
					Target:      api.TargetRef{Domain: host},
					Mitigation: &api.Mitigation{
						TitleID: "Perbarui Sertifikat SSL/TLS",
						StepsID: []string{mitigation},
					},
					Tags: []string{"tls", "certificate"},
				})
			}
		}
	}
	return nil
}
