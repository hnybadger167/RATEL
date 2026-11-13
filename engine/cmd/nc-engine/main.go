package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/ratel-hunter/core/internal/api"
	"github.com/ratel-hunter/core/internal/plugins/exposure"
	"github.com/ratel-hunter/core/internal/plugins/loot"
	"github.com/ratel-hunter/core/internal/plugins/posture"
	"github.com/ratel-hunter/core/internal/plugins/recon"
	"github.com/ratel-hunter/core/internal/plugins/sshthreat"
	"github.com/ratel-hunter/core/internal/plugins/webthreat"
)

func main() {
	targetFlag := flag.String("t", "", "Target domain atau IP VPS")
	pluginsFlag := flag.String("plugins", "all", "Daftar plugin dipisah koma (recon,exposure,posture,loot,webthreat,sshthreat)")
	sshFlag := flag.String("ssh", "", "Target SSH opsional untuk audit forensik agentless (misal: root@103.x.x.x)")
	flag.Parse()

	if strings.TrimSpace(*targetFlag) == "" {
		fmt.Fprintln(os.Stderr, "Error: Target wajib diisi menggunakan flag -t")
		os.Exit(1)
	}

	rawTarget := strings.TrimSpace(*targetFlag)
	scheme := "https"
	domain := rawTarget
	fullURL := rawTarget
	if strings.HasPrefix(rawTarget, "http://") {
		scheme = "http"
		domain = strings.TrimPrefix(rawTarget, "http://")
	} else if strings.HasPrefix(rawTarget, "https://") {
		scheme = "https"
		domain = strings.TrimPrefix(rawTarget, "https://")
	} else {
		fullURL = "https://" + rawTarget
	}

	target := api.Target{
		Domain:    domain,
		URL:       fullURL,
		Scheme:    scheme,
		SSHTarget: strings.TrimSpace(*sshFlag),
	}

	registry := map[string]api.Plugin{
		"recon":     recon.New(),
		"exposure":  exposure.New(),
		"posture":   posture.New(),
		"loot":      loot.New(),
		"webthreat": webthreat.New(),
		"sshthreat": sshthreat.New(),
	}

	var selected []api.Plugin
	if *pluginsFlag == "" || *pluginsFlag == "all" {
		for _, p := range registry {
			selected = append(selected, p)
		}
	} else {
		for _, name := range strings.Split(*pluginsFlag, ",") {
			if p, ok := registry[strings.TrimSpace(name)]; ok {
				selected = append(selected, p)
			}
		}
	}

	var mu sync.Mutex
	emit := func(f api.Finding) {
		mu.Lock()
		defer mu.Unlock()
		if raw, err := json.Marshal(f); err == nil {
			fmt.Println(string(raw))
		}
	}

	ctx := context.Background()
	var wg sync.WaitGroup
	for _, p := range selected {
		wg.Add(1)
		go func(pl api.Plugin) {
			defer wg.Done()
			_ = pl.Init(ctx, api.Deps{})
			_ = pl.Run(ctx, target, emit)
		}(p)
	}
	wg.Wait()
}
