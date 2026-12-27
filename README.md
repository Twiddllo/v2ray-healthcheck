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
├── tests/                            # Unit and integration tests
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

## Verification pipeline

The config checker (`v2ray_checker.py`) validates public VLESS, VMess, Shadowsocks and Trojan links:

1. Fetch, deduplicate and port-filter subscription sources.
2. TCP/TLS precheck and pinned-IP Xray startup.
3. Real HTTPS requests through the local Xray proxy to independent IP-echo services and required destinations (including MCI and the six site checks).
4. Measure median latency, resolve country metadata, and write sorted outputs.
5. Refresh `configs/result.txt`, `configs/iran.txt`, `configs/split-by-port/` and `configs/split-by-security/` atomically.

The proxy checker (`src/socks5_checker.py`) validates SOCKS5, HTTP and HTTPS proxies with real exit-IP and `generate_204` checks and keeps the fastest working entries per country in `proxies/`.

The Android app reports verified working public configs to the private backend. The backend immediately pushes updated working links to `configs/verified.txt` (and refreshes the success list/subscription via its 30-minute safety-net timer).

## Automation

| Workflow / service | Schedule | Output |
| --- | --- | --- |
| `.github/workflows/check.yml` | every 2 hours + manual | `configs/result.txt`, `configs/iran.txt`, `configs/split-by-*` |
| `.github/workflows/socks5-check.yml` | every 2 hours + manual | `proxies/socks5.json`, `proxies/http.json`, `proxies/https.json` |
| Server discovery | scheduled | `configs/server-results.txt` |
| Cloudflare pipeline | hourly | `configs/cloudflare.txt` |
| Iran unverified mirror | live sync | `configs/iran_unverified.txt` |
| Telegram proxy publisher | every 2 hours | `proxies/telegram_proxies.txt` |
| Backend GitHub sync | on report + every 30 min | `configs/verified.txt`, `configs/verified-subscription.txt`, `data/success-list.json` |

All generated commits use `[skip ci]` where needed to avoid automation loops.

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

## Running locally

```bash
python3 v2ray_checker.py
python3 -m src.socks5_checker
python3 -m unittest discover -s tests -v
```

Environment variables for the checker: `V2RAY_MAX_CONFIGS`, `V2RAY_DEADLINE_SECONDS`, `V2RAY_TCP_WORKERS`, `V2RAY_TCP_TIMEOUT`, `V2RAY_XRAY_WORKERS`, `XRAY_PATH`, `XRAY_STARTUP_DELAY`, `XRAY_STARTUP_TIMEOUT`, `XRAY_TEST_TIMEOUT`.

## License

MPL-2.0. See [LICENSE](LICENSE).
