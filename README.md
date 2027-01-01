# Twiddllo V2Ray Healthcheck & Config Hub

![Configs](https://img.shields.io/badge/configs-auto--verified-3DF5C4?style=flat-square)
![Proxies](https://img.shields.io/badge/proxies-SOCKS5%20%7C%20HTTP%20%7C%20HTTPS%20%7C%20MTProto-4D8DFF?style=flat-square)
![Updates](https://img.shields.io/badge/app%20updates-signed%20APK-9B7BFF?style=flat-square)

This repository is the public data and release hub for **Twidd Smart VPN**. It contains automatically verified V2Ray/Xray configurations, proxy exit lists, verified user-reported configs and signed app updates. Everything is organized into clearly separated folders so the Android app, backend and automation workflows always read and write the right files.

## Repository layout

```text
Twiddllo/v2ray-healthcheck
├── README.md                         # This overview
├── LICENSE
├── pyproject.toml                    # Ruff and mypy configuration
├── requirements.txt                  # Proxy checker runtime dependencies (pinned)
├── requirements-dev.txt              # Lint/type-check tools (pinned)
├── app_version.json                  # Latest app update manifest (legacy clients + fallback)
├── desktop-release-metadata.json     # Linux/Windows desktop update manifest (same version as Android)
├── configs/                          # All V2Ray/Xray configuration lists
│   ├── result.txt                    # Auto-verified working configs (latency sorted)
│   ├── server-results.txt            # Independently discovered server configs (200 target)
│   ├── iran.txt                      # Iranian-egress verified configs
│   ├── iran_unverified.txt           # Large unverified Iranian pool (opt-in in app)
│   ├── cloudflare.txt                # Free-Configs pipeline output (country + speed ranked)
│   ├── verified.txt                  # Public configs reported by real app users
│   ├── verified-subscription.txt     # Subscription format of verified configs
│   ├── split-by-port/                # <port>.txt subsets
│   └── split-by-security/            # <security>.txt subsets (reality/tls/none)
├── proxies/                          # Proxy exit and Telegram proxy lists
│   ├── socks5.json
│   ├── http.json
│   ├── https.json
│   └── telegram_proxies.txt
├── data/                             # App learning/statistics data
│   └── success-list.json
├── updates/                          # App update archive
│   └── legacy/                       # Split APK parts for pre-2.1.0 clients
├── src/                              # Checker source code
├── tests/                            # Unit, integration and security regression tests
├── v2ray_checker.py                  # Config verification pipeline
└── .github/workflows/                # Scheduled automation
```

## Raw endpoints used by Twidd Smart VPN

Base URL: `https://raw.githubusercontent.com/Twiddllo/v2ray-healthcheck/main`

| Purpose | Raw path |
| --- | --- |
| Primary verified configs | `configs/result.txt` |
| Independent server results | `configs/server-results.txt` |
| Security split | `configs/split-by-security/reality.txt`, `tls.txt`, `none.txt` |
| Port split | `configs/split-by-port/443.txt` |
| Large opt-in pool | `configs/iran_unverified.txt` |
| User-verified configs | `configs/verified.txt` |
| Proxy exits | `proxies/socks5.json`, `proxies/http.json`, `proxies/https.json` |
| Telegram MTProto proxies | `proxies/telegram_proxies.txt` |
| App update manifest | `app_version.json` |
| App release APK | GitHub Releases (`releases/latest`) |

> **Important:** config and proxy files live under `configs/` and `proxies/`. Legacy root-level config/proxy files were removed; install the mandatory **v2.2.0+** update to keep using the service.

## Architecture

The checker is split into small, single-purpose modules:

| Module | Responsibility |
| --- | --- |
| `v2ray_checker.py` | Orchestration, bounded worker pools, deadline/signal handling, failure counters and atomic output generation. |
| `src/parser.py` | Strict URL/subscription parsing for VLESS, VMess, Trojan and Shadowsocks with URL decoding and validation reasons. |
| `src/config_sources.py` | Concurrent HTTPS source fetching, response size limits, subscription decoding, deduplication and ingestion statistics. |
| `src/dns.py` | Bounded DNS resolution and shared SSRF address filtering. |
| `src/tcp_checker.py` | TCP/TLS precheck with IPv4/IPv6 target selection; explicitly **not** proof that a proxy works. |
| `src/xray_validator.py` | Xray config generation, secure process lifecycle, port leasing, exit-IP quorum checks, scored site probing and optional throughput measurement. |
| `src/naming.py` | Country/flag/latency naming, config-name rewriting and cached geolocation (with ASN/org details and a fallback provider). |
| `src/iran_networks.py` | RIPE delegated-feed parsing for Iranian IP ranges and quorum-based test-origin verification. |
| `src/socks5_checker.py` | Bounded concurrency health checking for SOCKS5/HTTP/HTTPS proxies with SSRF hostname validation. |

### Execution lifecycle

1. **Phase 0 — ingestion:** Fetch sources concurrently over HTTPS (2 attempts, size-limited), decode plain or base64 subscriptions, parse and deduplicate configurations, filter ports, and record rejection statistics (`duplicates`, `port_filtered`, `unsupported`, `malformed`). Separately load the RIPE Iranian CIDR feed and verify the runner origin using independent public-IP endpoints.
2. **Phase 1 — TCP/TLS precheck:** Resolve server addresses, reject blocked/private targets, and perform bounded TCP (or TLS) probes. A successful precheck only means the endpoint is reachable; it never marks a config as working.
3. **Phase 2 — Xray end-to-end validation:** For each prechecked config, allocate isolated local ports under a lease, write a mode-`0600` temporary config, start Xray with a minimal sanitized environment, verify local inbounds are ready, and send real HTTPS requests through the local proxy.
4. **Validation result:** A config passes only when at least two independent IP-echo endpoints return the same exit IP, and its scored optional-site connectivity meets the configured threshold. Exit-IP consistency is mandatory.
5. **Output:** Deduplicate working configs, resolve country metadata, rewrite display names, and atomically write `configs/result.txt`, `configs/iran.txt`, `configs/split-by-port/` and `configs/split-by-security/`. Stale grouped files are removed.

### Supported protocols and transports

The selected Xray Core version is `v25.12.8` (verified by SHA-256 in CI). The checker parses and builds outbounds for:

- **Protocols:** VLESS, VMess, Trojan, Shadowsocks.
- **Transports:** TCP/raw, WebSocket, gRPC, HTTPUpgrade, XHTTP (including `splithttp` alias), KCP.
- **Security:** TLS, XTLS vision flow (`flow=xtls-rprx-vision`), REALITY (`pbk`, `sid`, `spx`, `fp`, `sni`), ALPN and fingerprints.
- **Addressing:** IPv4, IPv6 and domain names (resolved and pinned before Xray validation).
- **Shadowsocks forms:** SIP002 (`method:password@host:port` or base64 userinfo) and legacy base64 payloads.

Unsupported schemes, transports, invalid ports, malformed base64/JSON and incomplete credentials are rejected with a reason and counted in ingestion statistics. H2/QUIC transport links are intentionally rejected because the selected Xray Core version removed those transports. TLS verification is strict; `allowInsecure` parameters are not honored.

## Verification methodology

`v2ray_checker.py` never treats an open TCP port as proof that a proxy works.

- **TCP latency:** measured during the precheck only for reachability filtering.
- **Proxy startup:** time from Xray process launch until both local inbounds accept connections.
- **HTTPS response latency:** median of successful IP-echo requests through the local Xray proxy; this is the latency stored in output names and used for sorting.
- **Exit-IP consistency:** at least two of the three independent IP-echo endpoints must succeed and all successful observations must report the same exit IP. A single endpoint outage does not reject a working proxy, while inconsistent exits do.
- **Site connectivity score:** six general HTTPS destinations are probed in parallel through the proxy. The score is the percentage reachable; the default minimum is `60` (`XRAY_MIN_SCORE`). A single optional site outage therefore does not automatically reject a usable config.
- **Iran-specific reachability:** `https://mci.ir/` is evaluated separately and reported independently (`mci_reachable`). It does not reduce the general score; set `XRAY_REQUIRE_MCI=1` to require it explicitly.
- **Reliability:** successful probe count divided by total attempts, including retries.
- **Download throughput (optional):** `XRAY_MEASURE_DOWNLOAD=1` performs a bounded download through the proxy and records Mbps. Upload throughput is not implemented.
- **Geographic/ASN metadata:** `ipwho.is` with an `ipapi.co` fallback; ASN/organization details are cached when available.

Failure categories are logged in aggregate without printing configuration URLs, UUIDs, passwords or private keys.

## Performance measurements

Measured locally on the same machine before and after optimization:

| Operation | Before | After |
| --- | --- | --- |
| Xray local inbound readiness (5 runs, Xray `v25.12.8`) | 0.251s average | 0.052s average (~4.8x faster; removed fixed startup sleep, 50ms polling) |
| 7 site probes with simulated 50ms latency | 0.351s sequential | 0.152s with 3 workers (~2.3x faster) |
| Parse + deduplicate 23,129 config lines | 0.438s | 0.617s (37k lines/s; extra strict validation and stats cost ~0.18s) |

Additional bounded-resource improvements: source fetching runs concurrently, proxy checks use a bounded in-flight future window instead of submitting every candidate at once, worker HTTP sessions are thread-local and closed, and Xray subprocesses use reserved local ports and bounded cleanup.

## Configuration options

### Config checker (`v2ray_checker.py`)

| Variable | Default | Meaning |
| --- | --- | --- |
| `V2RAY_MAX_CONFIGS` | `0` (unlimited) | Cap unique configs after deduplication. |
| `V2RAY_DEADLINE_SECONDS` | `0` (disabled) | Soft run budget; partial results are only saved when at least one config passed. |
| `V2RAY_TCP_WORKERS` | `min(128, max(16, cpu*8))` | Bounded TCP precheck workers. |
| `V2RAY_TCP_TIMEOUT` | `5` | Per-target TCP/TLS timeout in seconds. |
| `V2RAY_XRAY_WORKERS` | `min(8, max(2, cpu))` | Bounded concurrent Xray processes. |
| `XRAY_PATH` | `xray` | Xray executable path. |
| `XRAY_STARTUP_DELAY` | `0.25` | Upper bound for startup polling interval (clamped to 10-50ms). |
| `XRAY_STARTUP_TIMEOUT` | `4` | Seconds to wait for local inbounds. |
| `XRAY_TEST_TIMEOUT` | `10` | Per-request timeout through the local proxy. |
| `XRAY_MIN_SCORE` | `60` | Minimum general site score (0-100). |
| `XRAY_SITE_WORKERS` | `3` | Parallel site probes per config (1-8). |
| `XRAY_CHECK_MCI` | `1` | Probe MCI separately for Iran-reachability metadata. |
| `XRAY_REQUIRE_MCI` | `0` | Reject configs when MCI is unreachable. |
| `XRAY_MEASURE_DOWNLOAD` | `0` | Enable optional download throughput measurement. |
| `XRAY_DOWNLOAD_BYTES` | `262144` | Download size in bytes (1 KiB-4 MiB). |
| `XRAY_DOWNLOAD_URL` | Cloudflare speed endpoint | HTTPS URL template containing `{bytes}`. |
| `V2RAY_GEO_TIMEOUT` | `5` | Geolocation request timeout. |

### Proxy checker (`python -m src.socks5_checker`)

`PROXY_TIMEOUT` (fallback `SOCKS5_TIMEOUT`), `PROXY_MAX_WORKERS` (fallback `SOCKS5_MAX_WORKERS`), `PROXY_RETRIES` (fallback `SOCKS5_RETRIES`), `PROXY_MAX_PER_COUNTRY`. Invalid values fall back to safe defaults.

## Output formats and compatibility

Existing public contracts are preserved:

- `configs/result.txt` keeps the existing header block and one rewritten config per line, sorted by latency with deterministic tie-breaking.
- `configs/iran.txt` contains only configs whose verified exit IP belongs to the Iranian CIDR registry and only when the runner origin is verified as Iranian; otherwise it is cleared.
- `configs/split-by-port/<port>.txt` and `configs/split-by-security/<security>.txt` keep the same naming and are regenerated atomically with stale group files removed.
- `configs/server-results.txt`, `configs/verified.txt`, `configs/verified-subscription.txt`, `configs/cloudflare.txt`, `configs/iran_unverified.txt`, `proxies/*.json`, `data/success-list.json` and all raw GitHub URLs are unchanged.
- Proxy JSON records preserve the source schema plus `latency_ms` and `checked_at`, selected per country and sorted deterministically.

If no configs can be fetched, no TCP checks pass, or no configs pass Xray validation, the run exits non-zero and preserves the previous outputs rather than publishing an empty or incomplete result. Deadline-stopped runs that already produced working configs are marked `# Partial run` in the header.

## Automation

| Workflow / service | Schedule | Output |
| --- | --- | --- |
| `.github/workflows/ci.yml` | push to main, pull requests + manual | lint, type-check, byte-compile and unit test results |
| `.github/workflows/check.yml` | every 2 hours, checker code changes + manual | `configs/result.txt`, `configs/iran.txt`, `configs/split-by-*` |
| `.github/workflows/socks5-check.yml` | every 2 hours, proxy checker changes + manual | `proxies/socks5.json`, `proxies/http.json`, `proxies/https.json` |
| Server discovery | scheduled | `configs/server-results.txt` |
| Cloudflare pipeline | hourly | `configs/cloudflare.txt` |
| Iran unverified mirror | live sync | `configs/iran_unverified.txt` |
| Telegram proxy publisher | every 2 hours | `proxies/telegram_proxies.txt` |
| Backend GitHub sync | on report + every 30 min | `configs/verified.txt`, `configs/verified-subscription.txt`, `data/success-list.json` |

Workflow hardening:

- Workflows are split into a read-only `check` job (runs tests and processes untrusted configs/proxies with `persist-credentials: false`) and a separate write-enabled `publish` job that only validates generated files and commits them. The write token is never present in the configuration-processing job.
- Third-party Actions are pinned to immutable commit SHAs.
- The Xray archive is verified against a pinned SHA-256 checksum before extraction.
- Python runtime and lint dependencies are pinned to exact versions.
- Results are transferred through short-lived artifacts; empty results are rejected before publishing.
- Publishing skips commits when files are unchanged, retries rebase/push safely, uses `[skip ci]`, and uses the repository owner identity (`Twiddllo <alireza.nekounam86@gmail.com>`).
- `check.yml` and `socks5-check.yml` install both runtime and development dependencies, then run `ruff`, `mypy`, byte-compilation and the full test suite before the checker.
- `ci.yml` runs the same static analysis and test suite on Python 3.10 and 3.11 for pushes and pull requests with read-only permissions, without running network-heavy checkers or writing to the repository.
- Data-sync commits (`configs/`, `proxies/`, `data/`, `updates/`) no longer trigger full checker runs through the workflow push filters.

## Security considerations

- All downloaded subscriptions, configs and proxy lists are treated as untrusted input. Source downloads require HTTPS, retry twice and are capped at 16 MiB; subscription base64 decoding is validated and size-limited.
- Config parsing percent-decodes credentials, validates hosts/ports/transports and never logs complete URLs, UUIDs, passwords or keys.
- TCP prechecks and proxy hostname resolution reject loopback, private, link-local/metadata, CGNAT, multicast, reserved and IPv4-mapped private addresses to reduce SSRF risk. Documentation ranges are allowed for synthetic tests only.
- Xray config files are created with mode `0600` and removed in `finally` blocks. Xray receives a minimal environment allowlist (no GitHub tokens or cloud credentials) and is launched without a shell using argument lists.
- Local ports are leased under a lock and released after process cleanup; processes are started in their own process group and terminated with SIGTERM then SIGKILL fallback. Cancellation/shutdown kills active Xray processes.
- TLS verification is enabled for config validation; proxy-checker HTTPS proxy transport relaxes only the proxy's own certificate because public HTTPS proxies commonly use mismatched certificates, while the inner HTTPS target keeps strict verification.
- Remaining limitations: Xray still runs as the same OS user as the checker without a container/namespace sandbox; a temporary config containing proxy credentials exists briefly on disk (mode `0600`); public config files themselves inherently contain working credentials; port reservation eliminates internal collisions but an external process could still race for a port; geolocation and validation rely on external endpoints; upload throughput and true packet-loss measurement are not implemented.

## App updates

- `app_version.json` at the repository root remains the compatibility manifest for pre-2.1.0 clients and the fallback for newer clients.
- GitHub Releases is the authoritative source for current clients: one complete signed APK asset with embedded `twidd-smart-vpn-update` metadata.
- Releases from **v2.2.0** are mandatory (`mandatory: true`, `minSupportedVersionCode: 20005`) so all older versions update before use.
- Release APKs are signed with the existing Twiddllo release key; updates install in place without losing settings.

## Desktop clients (Linux & Windows) — v2.2.2

The desktop clients share the same connection engine, screens, connect flow and version number as the Android app (**v2.2.2**, `versionCode 20007`). The window is a compact Windscribe-style panel with the same bottom dock, 3D Earth, connection ring and mode picker as mobile.

| Platform | Download |
| --- | --- |
| Linux x64 (portable, bundled runtime) | [Twidd-Smart-VPN-v2.2.2-linux-x64.tar.gz](https://github.com/Twiddllo/v2ray-healthcheck/releases/download/v2.2.2/Twidd-Smart-VPN-v2.2.2-linux-x64.tar.gz) |
| Ubuntu / Debian amd64 | [twidd-smart-vpn_2.2.2_amd64.deb](https://github.com/Twiddllo/v2ray-healthcheck/releases/download/v2.2.2/twidd-smart-vpn_2.2.2_amd64.deb) |
| Windows x64 (portable, bundled JRE) | [Twidd-Smart-VPN-v2.2.2-windows-x64.zip](https://github.com/Twiddllo/v2ray-healthcheck/releases/download/v2.2.2/Twidd-Smart-VPN-v2.2.2-windows-x64.zip) |

**What is included (same as mobile):**

- **Connect / Quick Connection:** fresh verified scan, **USE OLDER SCAN**, **FRESH SCAN**, **Filters Bypass** and **Fast Speed** (Aether MASQUE over HTTP/2 with dynamic endpoint scanning, IPv4/IPv6 selection and quick reconnect).
- **Normal Connection:** same configuration sources, TCP prefilter, real Xray end-to-end HTTPS verification, real 1 MB speed tests, ranking, failover, quality monitoring, auto-reconnect and auto-switch.
- **Filters Bypass:** identical bundled Serverless-for-Iran snapshot with the local mixed listener on `127.0.0.1:10808`, FakeDNS/DoH rules and TUN capture.
- **Static IP:** Lifetime Static IP plus SOCKS5 / HTTP / HTTPS verified proxy exits with Auto Select, manual mode, country filter, encrypted credentials and full-chain exit verification.
- **Exit Node**, **Iran Bypass**, **Always Tunnel**, **Telegram MTProto proxy**, **Servers**, **Live Testing**, **Terminal Logs**, **Settings**, and the hidden **Advanced Settings** section (tap the version line 10 times).
- **3D Earth:** same point-cloud globe, curved primary and exit-route rays, scan pulses and country markers.
- **In-app update check:** uses `desktop-release-metadata.json` and SHA-256 verification before installing a newer desktop version.

**Run:**

```bash
# Linux portable
tar -xzf Twidd-Smart-VPN-v2.2.2-linux-x64.tar.gz
sudo ./TwiddSmartVPN/bin/TwiddSmartVPN        # TUN routing requires root

# Ubuntu / Debian
sudo dpkg -i twidd-smart-vpn_2.2.2_amd64.deb
twidd-smart-vpn
```

**Windows:** extract the zip and run `TwiddSmartVPN.exe` **as Administrator** (required for the Wintun TUN adapter and system routes). No Java installation is needed.

Bundled engines: patterniha Xray-core v26.12.22 (same revision as Android), Aether v2.5.4 (musl on Linux, native exe on Windows), Wintun 0.14.1 and the pinned Geo assets. Desktop binaries are published with SHA-256 checksums and verified in the release build; desktop metadata is also available at [desktop-release-metadata.json](desktop-release-metadata.json).

## Development setup and testing

The config checker uses only the Python standard library. The proxy checker additionally requires the pinned packages in `requirements.txt`; development tools are in `requirements-dev.txt`.

```bash
python3 -m unittest discover -s tests -v
ruff check v2ray_checker.py src tests
mypy v2ray_checker.py src
python3 v2ray_checker.py
python3 -m src.socks5_checker
```

Tests cover parser edge cases (URL-encoded credentials, Unicode names, IPv4/IPv6, malformed/unsupported links), deduplication statistics, Xray config builders for all supported transports, port leasing and process cleanup, startup failure cleanup, scoring/quorum behavior, SSRF protections, output compatibility, deterministic ordering, workflow security invariants and failure recovery. Network calls are mocked in unit tests; the Xray lifecycle test runs only when an Xray binary is available and is skipped otherwise.

## License

MPL-2.0. See [LICENSE](LICENSE).
