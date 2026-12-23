package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"argos/internal/config"
	"argos/internal/core"
	"argos/internal/models"
	"argos/internal/network"
	"argos/internal/report"
	"argos/internal/scanner"
	"argos/internal/ui"
)

var version = "dev"

func profiles() map[string]models.Profile {
	return map[string]models.Profile{
		"scout": {
			ID: "scout", Name: "SCOUT", Desc: "Balanced reconnaissance",
			Timeout: 1500 * time.Millisecond, Threads: 600,
			PortRange: "21-23,25,53,80,110,143,443,445,993,995,3306,3389,5432,6379,8000,8080,8443,27017",
			ThemeName: "scout",
		},
		"shadow": {
			ID: "shadow", Name: "SHADOW", Desc: "Low-and-slow jittered sweep",
			Timeout: 2 * time.Second, Delay: 150 * time.Millisecond, Threads: 100,
			PortRange: "21-23,25,53,80,110,143,443,445,993,995,3306,3389,5432,6379,8000,8080,8443,27017",
			ThemeName: "shadow",
		},
		"blitz": {
			ID: "blitz", Name: "BLITZ", Desc: "High-concurrency strike",
			Timeout: 800 * time.Millisecond, Threads: 2000,
			PortRange: "1-1024",
			ThemeName: "blitz",
		},
		"titan": {
			ID: "titan", Name: "TITAN", Desc: "Deep service fingerprinting",
			Timeout: 2500 * time.Millisecond, Threads: 1200, DeepScan: true,
			PortRange: "1-10000",
			ThemeName: "titan",
		},
	}
}

func run(ctx context.Context, eng *core.Engine, jobs <-chan models.Target, quiet bool) ([]*models.ScanResult, error) {
	eng.Run(ctx, jobs)
	if quiet {
		var results []*models.ScanResult
		for {
			select {
			case <-ctx.Done():
				return results, ctx.Err()
			case res, ok := <-eng.ResultsChan:
				if !ok {
					return results, nil
				}
				results = append(results, res)
			}
		}
	}
	return ui.Start(eng)
}

func main() {
	var (
		hostArg   = flag.String("host", "", "Target IP, CIDR, domain or comma-separated list")
		modeArg   = flag.String("mode", "scout", "Tactical preset: scout | shadow | blitz | titan")
		portsArg  = flag.String("p", "", "Port override (e.g. 22,80 or 1-5000 or all)")
		skipPing  = flag.Bool("Pn", false, "Skip pre-scan host discovery")
		deepFlag  = flag.Bool("deep", false, "Enable service identity fingerprinting")
		randomArg = flag.Bool("random", false, "Shuffle port order")
		proxyPath = flag.String("proxy", "", "Path to a SOCKS5 proxy JSON list")
		jsonPath  = flag.String("json", "", "Write JSON report to file")
		htmlPath  = flag.String("html", "", "Write HTML report to file")
		useSYN    = flag.Bool("syn", false, "Use raw SYN probe instead of TCP connect (requires root, bypasses proxies)")
		quiet     = flag.Bool("quiet", false, "Run headless without TUI until scan completion")
		showVer   = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVer {
		fmt.Printf("argos %s\n", version)
		return
	}

	preset, ok := profiles()[strings.ToLower(*modeArg)]
	if !ok {
		fmt.Fprintln(os.Stderr, "invalid -mode (expected scout, shadow, blitz or titan)")
		os.Exit(2)
	}
	if strings.TrimSpace(*hostArg) == "" {
		fmt.Fprintln(os.Stderr, "missing required -host target")
		flag.Usage()
		os.Exit(2)
	}

	flag.Visit(func(f *flag.Flag) {
		if f.Name == "deep" {
			preset.DeepScan = *deepFlag
		}
		if f.Name == "random" {
			preset.Randomize = *randomArg
		}
	})
	if *portsArg != "" {
		preset.PortRange = *portsArg
	}

	var ips []string
	seen := map[string]bool{}
	for _, part := range strings.Split(*hostArg, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		parsed, err := config.ParseTargets(part)
		if err != nil {
			fmt.Fprintf(os.Stderr, "target %q: %v\n", part, err)
			os.Exit(2)
		}
		for _, ip := range parsed {
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		fmt.Fprintln(os.Stderr, "no IPv4 target resolved from -host")
		os.Exit(2)
	}

	ports, err := config.ParsePorts(preset.PortRange)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ports: %v\n", err)
		os.Exit(2)
	}

	pm := network.NewProxyManager()
	if *proxyPath != "" {
		if err := pm.Load(*proxyPath); err != nil {
			fmt.Fprintf(os.Stderr, "proxy list: %v\n", err)
			os.Exit(1)
		}
	}

	var probe scanner.Probe = scanner.NewTCPConnectProbe()
	if *useSYN {
		syn, err := scanner.NewTCPSynProbe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "syn probe init: %v (root + libpcap required)\n", err)
			os.Exit(1)
		}
		probe = syn
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	jobs, total := core.GenerateJobs(ctx, ips, ports, preset.Randomize, *skipPing)
	eng := core.NewEngine(preset, probe, pm, total)

	start := time.Now()
	results, err := run(ctx, eng, jobs, *quiet)
	stop()

	if !*quiet || err == nil {
		fmt.Printf("\nargos %s · mode %s · %s · %d IPs · %d ports · %s elapsed · %d open services\n",
			version, preset.ID, probe.Name(), len(ips), len(ports), time.Since(start).Round(time.Millisecond), len(results))
	}
	if err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "tui: %v\n", err)
		os.Exit(1)
	}

	if *jsonPath != "" {
		if err := (&report.JSONExporter{}).Export(results, *jsonPath); err != nil {
			fmt.Fprintf(os.Stderr, "json export: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("json report ->", *jsonPath)
	}
	if *htmlPath != "" {
		if err := (&report.HTMLExporter{}).Export(results, *htmlPath); err != nil {
			fmt.Fprintf(os.Stderr, "html export: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("html report ->", *htmlPath)
	}
}
