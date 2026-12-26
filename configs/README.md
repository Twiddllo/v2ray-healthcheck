# Configurations

All V2Ray/Xray configuration outputs live here.

| File | Description |
| --- | --- |
| `result.txt` | Automatically verified working configs, latency sorted. |
| `server-results.txt` | Independently discovered verified configs (up to 200). |
| `iran.txt` | Configs verified with an Iranian egress IP. |
| `iran_unverified.txt` | Large opt-in unverified Iranian pool. |
| `cloudflare.txt` | Free-Configs pipeline output ranked by country and speed. |
| `verified.txt` | Public configs reported as working by real app users. |
| `verified-subscription.txt` | Subscription format for boosted/verified configs. |
| `split-by-port/` | One `<port>.txt` file per port represented in `result.txt`. |
| `split-by-security/` | One `<security>.txt` file per security type. |

Raw base URL: `https://raw.githubusercontent.com/Twiddllo/v2ray-healthcheck/main/configs/`

Do not edit generated files manually; workflows and the backend refresh them automatically.
