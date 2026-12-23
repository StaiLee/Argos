<div align="center">

<img src="assets/readme-banner.svg" alt="Argos Panoptes — The all-seeing eye of concurrent network recon" width="100%"/>

<p><em>Named after Argos Panoptes, the many-eyed giant of Greek myth: one watcher that never closes all its eyes at once.</em></p>

<p>
  <img src="https://img.shields.io/badge/Go-1.26.2-06B6D4?style=flat-square&logo=go&logoColor=white&labelColor=0D0D12" alt="Go 1.26.2"/>
  <img src="https://img.shields.io/badge/Bubble_Tea-1.3.10-06B6D4?style=flat-square&labelColor=0D0D12" alt="Bubble Tea 1.3.10"/>
  <img src="https://img.shields.io/badge/TCP_Connect_%2F_SYN-gopacket-06B6D4?style=flat-square&labelColor=0D0D12" alt="TCP Connect and SYN"/>
  <img src="https://img.shields.io/github/actions/workflow/status/StaiLee/Argos/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI&labelColor=0D0D12" alt="CI workflow status"/>
  <img src="https://img.shields.io/github/v/release/StaiLee/Argos?style=flat-square&logo=github&logoColor=white&label=Release&labelColor=0D0D12&color=06B6D4" alt="Latest release"/>
  <img src="https://img.shields.io/badge/License-MIT-06B6D4?style=flat-square&labelColor=0D0D12" alt="MIT License"/>
</p>

**Concurrent Go reconnaissance core · TCP connect & raw SYN probes · passive/active service identity · Bubble Tea war-room TUI**

[Overview](#sec-overview) · [Capabilities](#sec-features) · [Architecture](#sec-arch) · [Build & Packages](#sec-build) · [Profiles & Proxies](#sec-config) · [Limits & Ethics](#sec-limits)

</div>

<a id="sec-overview"></a>
## 👁️ Overview

**Argos Panoptes** is a concurrent network reconnaissance engine written in Go. It pairs a goroutine worker pool with TCP connect and raw SYN probes, an optional service-identity pass (HTTP, TLS and banners), a live [Bubble Tea](https://github.com/charmbracelet/bubbletea) terminal dashboard, and JSON / HTML mission exporters.

The code lives under `internal/` and is organised into small, composable packages (`config`, `models`, `network`, `scanner`, `identity`, `core`, `ui`, `report`) wired around Go interfaces such as `scanner.Probe` and `report.Exporter`.

> [!TIP]
> **Quick start:** download a prebuilt archive from [Releases](https://github.com/StaiLee/Argos/releases) (Linux `amd64`, macOS Apple Silicon and Intel — SHA-256 checksums included), extract it and run `./argos -host <target>` on a network you are authorised to test. Or build from source with `make build` (`cmd/argos/main.go` is the CLI entrypoint).

<a id="sec-features"></a>
## ✨ Key capabilities (from the source)

| Area | What the code actually implements |
|:---|:---|
| **Target parsing** (`internal/config`) | `ParseTargets` accepts an IPv4 literal, an IPv4 CIDR (excluding network and broadcast addresses) or a DNS name resolved to IPv4 only. IPv6 CIDRs return an explicit error. |
| **Port parsing** | `ParsePorts` expands comma lists (`22,80-82,443`) and ranges; `all` or `-` expands to `1..65535`. |
| **TCP ping sweep** (`internal/network/ping.go`) | `IsAlive` races **parallel TCP connect probes** (not ICMP) against ports `80, 443, 22, 445, 3389, 8080` with a `400 ms` timeout. Used by `GenerateJobs` only when scanning multiple IPs and `skipPing` is false. |
| **Concurrent engine** (`internal/core/engine.go`) | Spawns `Profile.Threads` worker goroutines, optional cancellable random jitter (`0..Profile.Delay`), atomic `Completed` counter and a `ResultsChan` buffered at `2000`. Job channel capacity is `5000` (`pipeline.go`). |
| **TCP Connect probe** (`scanner/tcp_connect.go`) | Full TCP handshake through a `ContextDialer` (SOCKS5-capable), `KeepAlive: -1`, context timeout, immediate close, zero result allocation for closed/filtered ports. |
| **TCP SYN probe** (`scanner/tcp_syn.go`) | Half-open SYN crafting with `gopacket` over `pcap`, BPF filter for SYN-ACK/RST and `NewTCPSynProbe()` handle setup. Requires `libpcap` and root privileges; details and caveats in [Limits](#sec-limits). |
| **Identity Engine** (`engine.go` + `identity/`) | When `Profile.DeepScan` is true on an open port: HTTP title + `Server` header on ports `80, 443, 8080, 8443`; TLS certificate Common Name on `443, 8443` (used as `[TLS] <CN>` if there is no HTML title); raw banner read on other ports with a `sync.Pool` of 1024-byte buffers. |
| **Ghost proxy pool** (`network/proxy.go`, `dialer.go`) | JSON-loaded `ProxyManager` (`RWMutex` reads, random selection), SOCKS5 wrapping through `golang.org/x/net/proxy`. Only protocols prefixed with `socks5` create a tunnel. |
| **God Eye TUI** (`internal/ui`) | Bubble Tea Model-View-Update loop in alternate screen (`tea.WithAltScreen()`), `100 ms` tick while scanning, scrolling log viewport capped at **100 lines**, progress bar and risk counters (`CRT >= 20`, `HGH >= 10`, `LOW`). Keys: `q` or `Ctrl+C` to quit, arrow keys for viewport scroll. |
| **Risk & service hints** (`models/types.go`) | Built-in service map (18 ports, e.g. FTP, SSH, HTTP, SMB, Redis, MongoDB, Portainer) and port risk weights (`23:30`, `445:25`, `21:20`, `3389:15`, `22/80:5`, default `1` in the TCP connect probe). |
| **Exporters** (`internal/report`) | `JSONExporter` writes indented JSON (`[]` instead of `null` when empty, mode `0644`); `HTMLExporter` renders a self-contained dark report via `html/template` (automatic HTML escaping) with `CRITICAL` / `HIGH` / `LOW` labels. |

<a id="sec-arch"></a>
## 🗺️ Architecture & pipeline

<div align="center">
  <img src="assets/readme-pipeline.svg" alt="Argos Panoptes package pipeline: targeting, worker pool and dialer, probes and identity, Bubble Tea TUI and exporters" width="100%"/>
</div>

| Package | Key types / functions | Role in the pipeline |
|:---|:---|:---|
| `internal/config` | `ParseTargets`, `ParsePorts` | Turns an operator target/port expression into IPv4 strings and port integers. Unit-tested in `config_test.go`. |
| `internal/models` | `Target`, `ScanResult`, `Profile`, `ProxyDef`, `CommonPorts`, `RiskWeights` | Shared data contracts and tactical profile configuration (JSON tags on `ScanResult` and `ProxyDef`). |
| `internal/network` | `IsAlive`, `ProxyManager`, `BuildDialer`, `ContextDialer` | Pre-scan host discovery and direct or SOCKS5 socket construction. |
| `internal/core` | `GenerateJobs`, `Engine`, `NewEngine`, `Run` | Streams `(IP, port)` jobs into workers, optionally enriches open ports, forwards findings on `ResultsChan` and closes it after `wg.Wait()`. |
| `internal/scanner` | `Probe` interface, `TCPConnectProbe`, `TCPSynProbe` | Pluggable port probes returning `*models.ScanResult` or `nil`. |
| `internal/identity` | `ProbeHTTP`, `ProbeTLS`, `GrabBanner` | HTTP metadata (2 KB body cap, redirects not followed), TLS CN extraction and printable-ASCII banner capture. |
| `internal/ui` | `Start`, `Dashboard`, `GetTheme` | Non-blocking TUI lifecycle (`ui.Start` returns `resultsList` and the Bubble Tea error). |
| `internal/report` | `Exporter`, `JSONExporter`, `HTMLExporter` | File output for the results collected by the dashboard. |

<a id="sec-build"></a>
## 🛠️ Build, verification & Makefile targets

### Prerequisites (read from `go.mod` and CI)

- **Go `1.26.2`** — exact version declared in `go.mod` (the previous README's "Go 1.22+" is outdated).
- **`libpcap` development headers** — required because `internal/scanner/tcp_syn.go` imports `github.com/google/gopacket/pcap`. The CI installs `libpcap-dev` on `ubuntu-latest`.
- A TrueColor terminal for the Bubble Tea / Lip Gloss dashboard; Linux is the primary target for raw sockets.

### Package build, vet & tests (exact CI commands)

These are the commands defined in [`.github/workflows/ci.yml`](.github/workflows/ci.yml). They build all packages including `cmd/argos`, run `go vet` and execute unit tests:

```bash
go mod download
go build -v ./...
go vet ./...
go test -v ./...
```

Unit tests live in `internal/config/config_test.go` and cover IPv4 literals, CIDR network/broadcast exclusion and host counts, IPv6 CIDR rejection, invalid CIDRs, unresolvable DNS names, single ports, lists/ranges and `all`. *They are cited here from static reading; this README refactor did not execute the repository's code.*

### Makefile targets (real targets in `Makefile`)

| Command | What the Makefile runs | Status |
|:---|:---|:---|
| `make` or `make build` | `go build -ldflags="-s -w" -o argos cmd/argos/main.go` | Native build on Linux/macOS (requires `libpcap` headers) |
| `make build-all` | Cross-compiles `build/argos_linux_amd64`, `build/argos_windows_amd64.exe`, `build/argos_macos_arm64` (`-s -w`) | Cross-CGO requires target C toolchains and libpcap; prefer native builds or [Releases](https://github.com/StaiLee/Argos/releases) |
| `make install` | Depends on `build`, then `sudo mv argos /usr/local/bin/argos` and `chmod +x` | Works after native `make build` (uses `sudo` to write `/usr/local/bin`) |
| `make uninstall` | `sudo rm -f /usr/local/bin/argos` | Removes the installed binary only |
| `make clean` | `rm -f argos` and `rm -rf build/` | Removes local build artifacts |

### Prebuilt release binaries

Pushing a tag `v*.*.*` triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), which builds natively with CGO enabled on `ubuntu-latest` (Linux `amd64`) and `macos-latest` (`arm64` and `amd64`), packages `.tar.gz` archives with `README.md`, `LICENSE` and SHA-256 checksums and publishes them to [Releases](https://github.com/StaiLee/Argos/releases).

Verify a downloaded archive before running it:

```bash
sha256sum -c checksums.txt
tar -xzf argos_v0.1.0_linux_amd64.tar.gz
./argos -version
```

### CLI flags (`cmd/argos`)

| Flag | Default | Meaning |
|:---|:---|:---|
| `-host <targets>` | *(required)* | IPv4 address, CIDR, domain name or comma-separated list (deduplicated) |
| `-mode scout\|shadow\|blitz\|titan` | `scout` | Tactical preset (`scout` balanced, `shadow` jittered 150 ms, `blitz` 2000 workers on `1-1024`, `titan` deep scan on `1-10000`) |
| `-p <ports>` | preset ports | Port override (`22,80`, `1-5000`, `all`) via `ParsePorts` |
| `-Pn` | `false` | Skip pre-scan host discovery |
| `-deep` | mode-dependent | Enable HTTP/TLS/banner fingerprinting (`true` by default on `titan`) |
| `-random` | `false` | Shuffle port order |
| `-proxy <file.json>` | none | JSON array of `{"address","protocol"}` SOCKS5 proxies (fails fast if unreadable) |
| `-json <file>` / `-html <file>` | none | Export collected results via `JSONExporter` / `HTMLExporter` |
| `-syn` | `false` | Raw SYN half-open probe instead of TCP connect (root + pcap, bypasses SOCKS5) |
| `-quiet` | `false` | Headless mode: no TUI, runs until workers finish and prints a summary |
| `-version` | `false` | Print build version (injected from release tag) and exit |

Examples against lab hosts you own:

```bash
./argos -host 192.168.1.10 -mode scout -json scan.json -html report.html
./argos -host 192.168.1.0/24 -mode blitz -Pn -quiet -json subnet.json
sudo ./argos -host 192.168.1.10 -mode scout -syn
```

<details>
<summary><strong>Original project banner (preserved at <code>assets/banner.svg</code>)</strong></summary>
<br/>
<div align="center"><img src="./assets/banner.svg" alt="Original Argos banner" width="90%"/></div>
</details>

<a id="sec-config"></a>
## ⚙️ Profiles, themes & proxy configuration

### `models.Profile` — configuration consumed by the engine

| Field | Type | Where it takes effect |
|:---|:---|:---|
| `Timeout` | `time.Duration` | Per-probe `DialContext` timeout and read/handshake deadlines |
| `Delay` | `time.Duration` | Maximum random jitter per job (`rand.Int63n(int64(Delay))`, interruptible via `ctx`) |
| `Threads` | `int` | Number of worker goroutines launched by `Engine.Run` |
| `PortRange` | `string` | Stored on the profile struct; the caller passes the parsed `[]int` ports to `GenerateJobs` |
| `Randomize` | `bool` | Field on `Profile` (port shuffling itself is the `randomize` argument of `GenerateJobs`) |
| `DeepScan` | `bool` | Enables `enrichIdentity` after an open port |
| `ThemeName` | `string` | Selects the Lip Gloss palette via `ui.GetTheme` |

> Note: `GenerateJobs(ctx, ips, ports, randomize, skipPing)` returns a theoretical `TotalJobs` of `len(ips) * len(ports)` even when ping-unresponsive hosts are skipped.

### TUI themes (`internal/ui/theme.go`)

| `ThemeName` | Primary | Secondary | Text / Gradient | Character |
|:---|:---|:---|:---|:---|
| `titan` | `#00FFFF` | `#0066FF` | `#E0FFFF` | Corporate ice cyan / blue |
| `blitz` | `#FF2200` | `#FF8800` | `#FFCC00` | Neon red / orange strike |
| `shadow` | `#FFFFFF` | `#666666` | `#AAAAAA` | Monochrome stealth |
| `scout` (and any other value, via `default`) | `#00FF00` | `#004400` | `#AAFFAA` | Retro terminal green |

### Proxy list format (`ProxyManager.Load`)

A proxy file is a JSON array matching `models.ProxyDef` (`address` and `protocol`; extra fields such as `latency_ms` and `timestamp` in the bundled `proxies_elite.json` are ignored by `encoding/json`):

```json
[
  { "address": "127.0.0.1:1080", "protocol": "socks5" }
]
```

The repository ships `proxies_elite.json` (705 entries mixing `socks5`, `socks4` and `http` protocols), although `.gitignore` lists `proxies*.json`. **Only entries whose protocol starts with `socks5` are actually tunnelled** by `BuildDialer`.

## 🗂️ Project tree (tracked files on `main`)

```text
.
├── cmd/argos/main.go                 # CLI flags, tactical presets, engine/TUI/export wiring
├── .github/workflows/ci.yml          # CI: libpcap-dev, go build/vet/test ./...
├── .github/workflows/release.yml     # Tag-triggered native binary builds + GitHub Release
├── assets/
│   ├── banner.svg                    # Original banner (preserved untouched)
│   ├── readme-banner.svg             # New animated panoptes hero banner (SMIL)
│   └── readme-pipeline.svg           # New animated package pipeline diagram (SMIL)
├── internal/
│   ├── config/
│   │   ├── config.go                 # ParseTargets, ParsePorts
│   │   └── config_test.go            # Unit tests for target/port parsing
│   ├── core/
│   │   ├── engine.go                 # Engine worker pool, ResultsChan, enrichIdentity
│   │   └── pipeline.go               # GenerateJobs feeder + TCP discovery gate
│   ├── identity/
│   │   ├── banner.go                 # GrabBanner + sync.Pool + printable-ASCII filter
│   │   ├── http.go                   # ProbeHTTP (title + Server, 2 KB cap)
│   │   └── tls.go                    # ProbeTLS (peer certificate CommonName)
│   ├── models/types.go               # Target, ScanResult, Profile, ProxyDef, risk maps
│   ├── network/
│   │   ├── dialer.go                 # ContextDialer + BuildDialer (SOCKS5 or direct)
│   │   ├── ping.go                   # IsAlive TCP vital-port sweep
│   │   └── proxy.go                  # ProxyManager JSON pool
│   ├── report/
│   │   ├── html.go                   # HTMLExporter (html/template dark report)
│   │   ├── interface.go              # Exporter interface
│   │   └── json.go                   # JSONExporter (MarshalIndent, 0644)
│   ├── scanner/
│   │   ├── interface.go              # Probe interface
│   │   ├── tcp_connect.go            # TCPConnectProbe
│   │   └── tcp_syn.go                # TCPSynProbe (gopacket / pcap raw SYN)
│   └── ui/
│       ├── dashboard.go              # Bubble Tea MVU Dashboard + GetTheme usage
│       ├── theme.go                  # scout / blitz / titan / shadow palettes
│       └── tui.go                    # Start (AltScreen program runner)
├── LICENSE                           # MIT
├── Makefile                          # build / build-all / install / uninstall / clean
├── README.md
├── SECURITY.md                       # Private vulnerability reporting policy
├── go.mod / go.sum                   # Go 1.26.2 module + Bubble Tea / gopacket deps
└── proxies_elite.json                # Bundled proxy pool (mixed protocols)
```

<a id="sec-limits"></a>
## ⚖️ Honest limitations, security & ethics

- **IPv4 only.** IPv6 CIDRs are explicitly rejected; `ParseTargets` materialises every CIDR host IP in a slice in memory, so very large subnets consume memory up front.
- **Ping sweep is direct TCP, not ICMP.** `IsAlive` connects directly without the proxy dialer on 6 vital ports. Hosts exposing only other ports look "dead" to the sweep, and the pre-scan connections originate from your real IP even when proxies are configured.
- **Proxy behaviour is fail-open.** `BuildDialer` falls back to a direct connection if the proxy protocol is not `socks5*` or SOCKS5 dialer creation fails. A mixed `http` / `socks4` / `socks5` list therefore silently exposes the real IP for non-SOCKS5 picks.
- **Raw SYN constraints (`tcp_syn.go`).** Interface name is hard-coded to `"eth0"`, source port is fixed to `54321` and sequence number to `1105024978`. It bypasses SOCKS5 proxies by design (L3/L4 packets), needs root/pcap permissions, and returns `nil` on both RST and timeout (no separate closed/filtered classification). Multiple concurrent SYN workers share one pcap handle.
- **Fingerprinting trade-offs.** HTTP and TLS probes set `InsecureSkipVerify: true` (self-signed certificates do not block fingerprinting) and send a browser-like `User-Agent` ending in `Argos/5.0`. HTTP bodies are capped at 2 KB and redirects are not followed. Banners keep printable ASCII bytes (`32..126`) only; HTML output relies on `html/template` escaping.
- **Progress accounting with skipped hosts.** Because `TotalJobs` is precomputed before ping filtering and `Completed` only counts processed jobs, a subnet scan with skipped hosts can finish its worker pool while the TUI percentage stays below 100%. The TUI stays open until `q` / `Ctrl+C`.
- **Privilege & scope discipline.** SYN scanning and low-level packet capture require elevated privileges. Run Argos **only against hosts and networks you own or are explicitly authorised to test**. Port scanning third parties without permission may be illegal and disruptive.
- **Security policy.** Security vulnerabilities in Argos should be reported privately as described in [SECURITY.md](SECURITY.md) (do not open a public issue).

## 📜 License

Distributed under the **MIT License** — see [LICENSE](LICENSE).

<div align="center">
<br/>

**StaiLee** — offensive security tools · terminal craftsmanship · mythological engineering<br/>
<sub>Argos Panoptes — concurrent Go reconnaissance core · TCP connect / SYN · service identity · Bubble Tea war-room</sub>

</div>
