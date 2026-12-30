package sshthreat

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/ratel-hunter/core/internal/api"
)

type Plugin struct{}

func New() *Plugin { return &Plugin{} }

func (p *Plugin) Manifest() api.Manifest {
	return api.Manifest{
		Name:        "ssh-threat-hunter",
		Version:     "1.0.0",
		Description: "Agentless VPS Threat Hunter via Read-Only SSH Memory Stream (tanpa menanam file di target).",
		RiskLevel:   "P1",
	}
}

func (p *Plugin) Init(_ context.Context, _ api.Deps) error { return nil }

var forensicProbes = []struct {
	id       string
	title    string
	severity api.Severity
	cmd      string
	fix      string
}{
	{
		id:       "THREAT-PHP-BACKDOOR",
		title:    "Backdoor PHP Terobfuskasi Ditemukan di Direktori Web",
		severity: api.SeverityCritical,
		cmd:      `grep -rnE "(eval\s*\(\s*(base64_decode|gzinflate)|passthru\s*\(|shell_exec\s*\(|system\s*\(\s*\$_(GET|POST|REQUEST)|FilesMan|b374k|c99shell)" /var/www/ /home/ 2>/dev/null | head -n 10`,
		fix:      "Karantina dan hapus file PHP terinfeksi, lalu audit seluruh direktori unggahan.",
	},
	{
		id:       "THREAT-RECENT-SCRIPT",
		title:    "File Script Baru Dimodifikasi dalam 48 Jam Terakhir di Web Root",
		severity: api.SeverityHigh,
		cmd:      `find /var/www/ -type f \( -name "*.php" -o -name "*.phtml" -o -name "*.alfa" \) -mtime -2 2>/dev/null | head -n 10`,
		fix:      "Verifikasi apakah perubahan file sesuai jadwal rilis; jika bukan, segera hapus.",
	},
	{
		id:       "THREAT-TMP-EXEC",
		title:    "Proses Berjalan dari Direktori Temporer (/tmp atau /dev/shm)",
		severity: api.SeverityCritical,
		cmd:      `ls -l /proc/*/exe 2>/dev/null | grep -E "(/tmp/|/dev/shm/|/var/tmp/|deleted)" | head -n 10`,
		fix:      "Hentikan proses dengan `kill -9 <PID>` dan hapus binary liar di /tmp atau /dev/shm.",
	},
	{
		id:       "THREAT-CRON-PERSIST",
		title:    "Indikasi Persistensi Malware/Reverse Shell pada Cronjob",
		severity: api.SeverityCritical,
		cmd:      `grep -rnE "(curl|wget|bash\s+-i|/dev/tcp/|nc\s+-e|python.*socket)" /etc/cron* /var/spool/cron/ 2>/dev/null | head -n 10`,
		fix:      "Hapus baris cronjob berbahaya tersebut agar payload tidak aktif kembali.",
	},
}

func (p *Plugin) Run(ctx context.Context, target api.Target, emit api.Emitter) error {
	if strings.TrimSpace(target.SSHTarget) == "" {
		return nil
	}

	for _, probe := range forensicProbes {
		if ctx.Err() != nil {
			break
		}
		out := runSSHReadOnly(ctx, target.SSHTarget, probe.cmd)
		if out == "" {
			continue
		}
		emit(api.Finding{
			Plugin:      "ssh-threat-hunter",
			Level:       probe.severity,
			Title:       probe.title,
			Description: "Ditemukan indikator kompromi (IOC) melalui audit memori SSH agentless.",
			Evidence:    out,
			Resource:    api.Resource{Host: target.Domain},
			Target:      api.TargetRef{Domain: target.Domain},
			Mitigation: &api.Mitigation{
				TitleID: "Tindakan Pembersihan Forensik VPS (" + probe.id + ")",
				StepsID: []string{probe.fix},
			},
			Tags: []string{"threat-hunting", "ssh-agentless", "ioc"},
		})
	}
	return nil
}

func runSSHReadOnly(ctx context.Context, sshHost, remoteCmd string) string {
	cleanHost := strings.TrimSpace(sshHost)
	if cleanHost == "" || strings.HasPrefix(cleanHost, "-") {
		return ""
	}
	subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(subCtx, "ssh",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=5",
		"--",
		cleanHost,
		remoteCmd,
	)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run()
	return strings.TrimSpace(stdout.String())
}
