# Jin: Your Passive OSINT & Recon CLI Toolkit

[![Sponsor sapiuwu](https://img.shields.io/badge/Sponsor-sapiuwu-pink?logo=github)](https://github.com/sponsors/sapiuwu)

<img src="./public/jin-demo.gif">

**Version: 2.8.0**

Jin is an open-source command-line toolkit for OSINT (Open-Source Intelligence)
and reconnaissance. It gathers server, network, and technology-stack information
about a target using **passive, safe techniques — no active exploitation**. Built
with Go, it is lightweight, portable, and containerizable with Docker.

> ⚠️ **Intended for ethical and educational use only.** Use it responsibly and
> only against systems you own or are authorized to test.

---

## Table of contents

- [Features](#features)
- [Installation](#installation)
- [Commands](#commands)
- [Shared flags](#shared-flags)
- [Usage](#usage)
- [SARIF / CI integration](#sarif--ci-integration)
- [Configuration](#configuration)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Disclaimer](#disclaimer)

---

## Features

- **Security grading** — every server scan yields a weighted 0–100 score and a
  letter grade (A+ → F), ideal for quick posture checks and CI gates.
- **Technology fingerprinting** with confidence levels and concrete evidence
  (CMS, server, frameworks, JS libraries, CDN, favicon hash).
- **Vulnerability awareness** — cross-reference detected versions against the
  NVD, sorted newest-first, and flag CVEs confirmed exploited in the wild via
  CISA's [KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- **Purely passive** — certificate transparency, RDAP, DNS, the Wayback Machine,
  and safe HTTP probes. No exploitation, ever.
- **Automation-friendly** — JSON output, on-disk caching, rate limiting, and
  valid [SARIF 2.1.0](#sarif--ci-integration) for GitHub code scanning.

---

## Installation

### Homebrew (recommended)

```sh
brew tap sapiuwu/jin
brew install jin
```

### Prerequisites

| Tool | Purpose |
| --- | --- |
| [Homebrew](https://brew.sh) | Install via the tap above |
| Go 1.25+ | Build from source |
| Docker | Optional, for containerized usage |

### From source

```sh
git clone https://github.com/sapiuwu/jin.git
cd jin
go build -o jin ./cmd/
./jin
```

The release version lives in **`.env`** (`JIN_VERSION`) — the single source of
truth. `build.sh` and the `Dockerfile` inject it at build time. To inject it into
a plain `go build`:

```sh
set -a; . ./.env; set +a
go build -ldflags "-X github.com/aliftech/jin/internal/version.Version=$JIN_VERSION" -o jin ./cmd/
```

Without that flag, the binary falls back to the version compiled into
`internal/version/version.go` (fine for local `go run`).

### Docker

Images are published per base image (e.g. `alpine-latest`, `debian-bookworm`,
`ubuntu-24.04`):

```sh
docker pull wahyouka/jin:v2.8.0-alpine-latest
```

**Interactive mode (REPL — recommended).** Running with no command starts the
REPL, so the prompt returns after each command. Always add `--rm` so the
container is removed on quit (`exit`/`quit` or `Ctrl+C`):

```sh
docker run -it --rm wahyouka/jin:v2.8.0-alpine-latest
```

**One-shot command.** Pass the command directly; the program runs once and exits:

```sh
docker run -it --rm wahyouka/jin:v2.8.0-alpine-latest ports -t example.com
docker run -it --rm wahyouka/jin:v2.8.0-alpine-latest dns -t example.com
```

**Reuse a single container.** `docker run` always creates a new container; to
keep one persistent container, name it and reconnect or `exec` into it:

```sh
docker run -it --name jin-session wahyouka/jin:v2.8.0-alpine-latest   # then quit
docker start -ai jin-session                                          # reconnect to REPL
docker exec -it jin-session ports -t example.com                      # run a command inside
docker rm -f jin-session                                              # remove when done
```

To build and publish locally, see [`build.sh`](./build.sh) and
[`DOCKERBUILD.md`](./DOCKERBUILD.md).

---

## Commands

| Command | Description |
| --- | --- |
| `info` | Full server reconnaissance — response headers, TLS version, and a weighted **security grade** (0–100, A+→F). |
| `ports` | Open-port scan via TCP connect (custom port lists supported). |
| `tech-stack` | Fingerprint the tech stack (CMS, server, frameworks, JS libs, CDN, favicon) with confidence + evidence. Supports `--subdomains` (passive subdomain + DNS discovery) and `--cve` (NVD cross-reference). |
| `headers` | Security-header evaluation + raw response headers. |
| `cookies` | Analyze `Set-Cookie` security flags (Secure / HttpOnly / SameSite). |
| `tls` | Deep TLS inspection (protocol, cipher, certificate chain, OCSP). |
| `dns` | Resolve DNS records (nameservers, MX, TXT). |
| `subdomains` | Enumerate subdomains passively via certificate transparency (crt.sh). |
| `whois` | Registration data (RDAP) for a domain — registrar, creation/expiry, nameservers. |
| `wayback` | Discover archived URLs via the Wayback Machine (passive). |
| `exposed` | Probe for exposed files (`.git`, `.env`, `robots.txt`, backups). |
| `cdn` | Detect CDN/WAF fronting and origin-server exposure. |
| `scan` | One combined report covering `info` + `ports` + `tech-stack` (accepts the same flags). |
| `watch` | Periodically rescan and report changes (`--interval <sec>`). |
| `diff` | Compare two saved JSON reports and print what changed. |
| `update` | Check for a newer release on GitHub. |
| `completions` | Emit a shell completion script (`bash`, `zsh`, or `fish`). |

### Vulnerability checks (`tech-stack --cve`)

Adding `--cve` cross-references detected (versioned) technologies against the
NVD. Results are sorted **newest-first** and flagged when CISA's KEV catalog
confirms in-the-wild exploitation (with remediation deadline and required
action), plus links to public exploit references (Exploit-DB, Metasploit, PoCs).
This is informational only — **Jin never executes or deploys an exploit.**

---

## Shared flags

| Flag | Description |
| --- | --- |
| `-t, --target <host>` | Target URL or host. Accepts `host`, `host:port`, `[IPv6]:port`, and full URLs. |
| `-j, --json` | Output as JSON (for piping/automation). |
| `-o, --output <file>` | Write the JSON report to a file instead of stdout. |
| `--format <fmt>` | Output format: `table` (default) or `sarif` (see [SARIF](#sarif--ci-integration)). |
| `-p, --ports <list>` | Custom ports for `ports`/`scan` (comma-separated). Wins over a port embedded in the target. |
| `-s, --subdomains` | Include subdomain + DNS discovery (`tech-stack`/`scan`). |
| `--cve` | Cross-reference detected versions against the NVD (`tech-stack`/`scan`). |
| `--interval <sec>` | Rescan interval for `watch` mode (default 60). |
| `--min-grade <grade>` | CI gate: exit non-zero if the security grade is below this (e.g. `B`). |
| `--fail-on-low` | CI gate: exit non-zero if the security grade is below `C`. |
| `--cache-dir <dir>` | On-disk cache directory for NVD/crt.sh results (default `~/.jin/cache`). |
| `--no-cache` | Disable the on-disk result cache (per-run dedupe stays on). |
| `--nvd-cache-ttl <dur>` | TTL for cached NVD CVE lookups (default `24h`). |
| `--ct-cache-ttl <dur>` | TTL for cached crt.sh enumerations (default `6h`). |
| `--nvd-rate-limit <n>` | NVD requests per 30s window (default 5, or 50 with an API key). |

NVD queries are rate limited (5 req/30s unauthenticated) and retried with
backoff on throttling; set `JIN_NVD_API_KEY` (or `nvd_api_key` in `~/.jin.json`)
to raise the budget to 50 req/30s. Throttling is surfaced as a warning instead
of being silently treated as "no CVEs".

---

## Usage

### Interactive mode (recommended)

Running `jin` with no arguments starts an interactive session. Type a command
(or a bare URL), press Enter, and the prompt returns so you can keep
investigating. Press `Ctrl+C` (or type `exit`/`quit`) to leave. Up/Down recall
history, and `Tab` completes command names.

```
jin
jin> https://example.com
jin> ports -t example.com -p 80,443
jin> tech-stack -t example.com --subdomains --cve
jin> dns -t example.com
jin> whois -t example.com
jin> scan -t example.com -o report.json
jin> exit
```

### One-shot commands

For scripts and Docker, pass the command directly — it runs once and exits:

```
jin <command> [options] <url> [options]
```

```sh
jin info -t example.com
jin tech-stack -t example.com --cve --json -o report.json
jin ports -t "example.com:8080"        # scan only the target's port
jin ports -t "[::1]:8080"              # IPv6 target
jin scan -t example.com -o scan.json
jin diff before.json after.json
jin watch -t example.com --interval 30
```

---

## SARIF / CI integration

`--format sarif` emits a valid **SARIF 2.1.0** document on stdout — safe to pipe
into GitHub code scanning or a file. SARIF is available for:

| Command | Findings |
| --- | --- |
| `info` / `headers` / `scan` | Security checks (with severity, fingerprints, and target location) |
| `tech-stack --cve` | One rule per CVE (`jin/CVE-<id>`), CVSS severity, KEV-aware level |
| `ports` | One result per open port (`jin/open-port`) |

The banner and progress lines are suppressed for SARIF so the emitted document is
the only thing on stdout; diagnostics go to stderr.

```sh
# Write a SARIF report
jin scan -t example.com --format sarif -o jin.sarif

# Fail CI when the security grade is below B
jin info -t example.com --min-grade B
jin info -t example.com --fail-on-low
```

---

## Configuration

Values are resolved with the precedence:

```
CLI flags  >  JIN_* environment variables  >  ~/.jin.json  >  built-in defaults
```

The config file is optional JSON at `$JIN_CONFIG` (default `~/.jin.json`); a
malformed file is ignored so the tool still runs with defaults.

| Setting | Env var | Config file key |
| --- | --- | --- |
| Route traffic via proxy (http/https/socks5) | `JIN_PROXY` | `proxy` |
| Default output format | `JIN_FORMAT` | `format` |
| Default ports | `JIN_DEFAULT_PORTS` | `default_ports` |
| NVD API key (50 req/30s) | `JIN_NVD_API_KEY` | `nvd_api_key` |
| NVD rate limit (req/30s) | `JIN_NVD_RATE_LIMIT` | `nvd_rate_limit` |
| Cache directory (empty disables disk cache) | `JIN_CACHE_DIR` | `cache_dir` |
| NVD cache TTL | `JIN_NVD_CACHE_TTL` | `nvd_cache_ttl` |
| crt.sh cache TTL | `JIN_CT_CACHE_TTL` | `ct_cache_ttl` |
| HTTP / port / tech-stack / subdomain / whois / CVE timeouts | `JIN_HTTP_TIMEOUT`, `JIN_PORT_SCAN_TIMEOUT`, `JIN_TECHSTACK_TIMEOUT`, `JIN_SUBDOMAIN_TIMEOUT`, `JIN_WHOIS_TIMEOUT`, `JIN_CVE_TIMEOUT` | `http_timeout`, `port_scan_timeout`, `techstack_timeout`, `subdomain_timeout`, `whois_timeout`, `cve_timeout` |
| Concurrency / limits | `JIN_PORT_CONCURRENCY`, `JIN_SUBDOMAIN_CONCURRENCY`, `JIN_MAX_SUBDOMAINS` | `port_concurrency`, `subdomain_concurrency`, `max_subdomains` |

Example `~/.jin.json`:

```json
{
  "format": "table",
  "proxy": "socks5://127.0.0.1:1080",
  "nvd_api_key": "your-nvd-key",
  "default_ports": [80, 443, 8080],
  "nvd_cache_ttl": "24h",
  "ct_cache_ttl": "6h"
}
```

---

## Roadmap

Planned fixes and improvements are tracked in [ROADMAP.md](./ROADMAP.md).

| Version | Highlights |
| --- | --- |
| **v2.8.0** | Complete, valid SARIF output (`info`/`headers`/`scan`/`tech-stack`/`ports`) |
| v2.7.0 | Latest-CVE detection + CISA KEV exploit-awareness |
| v2.6.0 | NVD/crt.sh rate limiting, caching, throttle transparency |
| v2.5.0 | IPv6 / `host:port` target parsing + first unit tests |

---

## Contributing

We welcome contributions!

1. Fork the repository.
2. Create a feature branch: `git checkout -b feature-name`.
3. Commit changes: `git commit -m "Add feature-name"`.
4. Push to the branch: `git push origin feature-name`.
5. Submit a pull request.

---

## License

This project is licensed under the Apache 2.0 License. See the
[LICENSE](LICENSE) file for details.

## Disclaimer

The tools in this project are intended for ethical and educational purposes
only. Use them responsibly and avoid actions that could harm others or violate
privacy laws.

## About

Jin began as [sapiuwu/jin](https://github.com/sapiuwu/jin), a project focused on
ethical port scanning and DDoS simulation for educational purposes. It has since
been rewritten in Go and repurposed as a passive OSINT and recon toolkit for
security research and education.
