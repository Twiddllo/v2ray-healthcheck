# V2Ray Config Checker

Validates public VLESS, VMess, Shadowsocks, and Trojan links using Xray, preserves the existing `result.txt` output format, and writes strictly qualified Iranian-egress results to `iran.txt`.

## What the checker verifies

1. Fetches and deduplicates links from the configured subscription sources, keeping only the allowed ports listed under Outputs. HTTPS certificate verification is enabled.
2. Uses a TCP/TLS precheck to discard unreachable servers.
3. Pins the Xray test to a resolved server IP while retaining the configured host/SNI. Xray must start both local proxy inbounds.
4. Sends HTTPS requests through the local Xray HTTP proxy to three independent IP-echo services. Every service must return a valid, identical IP. Failures, timeouts, or disagreement reject the configuration.
5. Requires `https://mci.ir/` to return a successful HTTP response through the proxy. Instagram, Telegram, YouTube, GitHub, Cloudflare, and Google must also all respond successfully for the config to appear in `result.txt`; one failed website check rejects the config. Checks stop early once a failure determines the result.
6. Measures elapsed time for the proxied IP-echo requests and stores the median as the displayed latency.
7. Resolves the tested server IP's country using `ipwho.is`. Failed or unavailable lookups use `🏳️ ZZ`; the check itself does not depend on geolocation.

The generated display name is `[country flag] [country code] | [resolved server IP] | [median latency]ms`. It replaces the link fragment (or the VMess `ps` property). The checker does not create per-configuration files.

## Iranian-egress verification

The checker downloads the current RIPE NCC delegated-address feed and builds IPv4 and IPv6 networks from records assigned to `IR`. It verifies the runner's direct public egress against three independent IP-echo services. Only if those all agree on an IP inside an Iranian allocation can the runner qualify for Iran testing. A configuration is written to `iran.txt` only when its complete Xray E2E test also succeeds and all three proxied observations agree on an IP inside the same Iranian ranges.

The GitHub-hosted runner is not an Iranian network. Its run is clearly identified in `result.txt`, and its `iran.txt` will normally be empty. To perform Iranian-origin tests, manually dispatch the workflow with **iran_egress** enabled and provide an isolated self-hosted Linux runner labeled `iran-egress` with real Iranian egress. The workflow never treats server geolocation as evidence of Iranian proxy egress. If the RIPE feed or the public-IP checks are unavailable, no configuration is added to `iran.txt`.

This verifies current connectivity from the runner and the observed proxy exit IP; it is not a guarantee of long-term availability, universal reachability inside Iran, censorship circumvention, or all routing/DNS behavior. The three endpoint checks are point-in-time HTTPS requests, not a long-duration stability test.

## Running locally

Install Xray and run:

```bash
python3 v2ray_checker.py
```

The checker needs outbound HTTPS access to the configured source repositories, RIPE NCC, the geolocation provider, the IP-echo services, MCI, and the five additional site checks. No Python packages beyond the standard library are required. Xray must be on `PATH` or configured with `XRAY_PATH`.

Environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `V2RAY_MAX_CONFIGS` | `0` | Optional cap; `0` processes all fetched links |
| `V2RAY_DEADLINE_SECONDS` | `0` | Optional run budget; `0` has no deadline |
| `V2RAY_TCP_WORKERS` | CPU-based, max 128 | Concurrent TCP prechecks |
| `V2RAY_TCP_TIMEOUT` | `5` | TCP precheck timeout in seconds |
| `V2RAY_XRAY_WORKERS` | CPU-based, max 8 | Concurrent Xray E2E tests |
| `XRAY_PATH` | `xray` | Xray executable |
| `XRAY_STARTUP_DELAY` | `0.25` | Delay before checking local Xray inbounds |
| `XRAY_STARTUP_TIMEOUT` | `4` | Maximum Xray startup wait |
| `XRAY_TEST_TIMEOUT` | `10` | Timeout for each proxied IP-echo request |

Malformed links and individual network failures do not abort the whole run. Xray processes and temporary configuration files are cleaned up after each test. Proxy credentials are not printed to logs; generated result links retain their original credentials as required by the existing output format.

## Outputs

- `result.txt` retains the generated header followed by one working link per line, sorted by measured latency. It keeps only the fastest config for each resolved server IP and each `(domain, config ID)` pair. The ID is a UUID for VLESS/VMess, a password for Trojan, and the method/password pair for Shadowsocks. Link names use resolved server IP, not a server-provided name.
- `iran.txt` contains only verified Iranian-egress links, one per line, with no headers. It is emptied whenever the current run cannot establish the required conditions.
- Only configs on the requested ports are eligible: `80`, `81`, `82`, `83`, `88`, `443`, `444`, `3000`, `3001`, `4000`, `5000`, `5001`, `7000`, `8000`, `8001`, `8080`, `8081`, `8088`, `8443`, `8444`, `8888`, `9000`, `9090`, `9443`, `10000`, `10443`, `12443`, `14443`, `18443`, and `20443`. The filter is applied during source deduplication and again before any result file is written.
- `split-by-port/` contains one `<port>.txt` file per port represented in the working results.
- `split-by-security/` contains one file per security value (for example `tls.txt`, `reality.txt`, and `none.txt`). Unrecognized values are grouped in `other.txt`.

All result files are written atomically. The split folders are refreshed on each run, so obsolete generated category files are removed. Duplicate configs are removed from the outputs using the same uniqueness rules.

## GitHub Actions

`.github/workflows/check.yml` runs tests and the checker on pushes to `main`, every two hours, and on manual dispatch. The workflow installs a pinned Xray release, serializes runs, and commits changes to the result files and split folders. Generated commits use `[skip ci]` to avoid a loop. The optional `iran_egress` dispatch input selects the labeled self-hosted Iranian runner; ordinary scheduled and push runs use `ubuntu-latest`.

The self-hosted runner must be isolated and trusted. It executes Xray against third-party public configurations and needs outbound internet access. No runner can be inferred or provisioned by this repository.

## Tests

Run the unit, mocked integration, and local Xray-core startup suite with:

```bash
python3 -m unittest discover -s tests -v
```

The suite covers malformed feeds and links, IPv4/IPv6 range membership, name rewriting, output filtering and deduplication, the port allowlist, mandatory MCI access, all-six-website reachability, endpoint disagreement, timeouts, and local Xray-core startup for all supported protocols. It does not claim that public configurations work; live E2E outcomes are generated only by the workflow/local checker.

## License

MPL-2.0. See [LICENSE](LICENSE).
