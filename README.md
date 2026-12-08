# proxy-rules

Single-source, multi-device proxy routing ruleset compiler for **Clash Verge Rev (Mihomo)** and **Shadowrocket**.

## Design Highlights

- **Single Source of Truth (`main` → `release`)**: Edit `custom/*.txt` once; GitHub Actions fetches `MetaCubeX/meta-rules-dat` (`meta` branch), cleans false positives, compiles binary `.mrs` rulesets via `mihomo convert-ruleset`, and publishes clean artifacts to the orphan `release` branch.
- **Fail-Closed Claude Isolation**: `🏠 AI 家宽` always puts `REJECT` first (`['REJECT', ...validProxies]`), preventing accidental datacenter IP leakage when a residential node is unselected, renamed, or switched across subscriptions. Claude & Private rules are statically inlined for zero cold-start network dependency.
- **Standardized DNS & Low Memory**: `clash_common.js` dynamically inherits `config.ipv6`, merges local `Merge.yaml` `x-local-prepend-rules` + `fake-ip-filter`, and uses MRS + explicit DoH rules without triggering implicit `Country.mmdb` / `geosite.dat` loads.
- **Zero Secrets in Repo**: Subscription URLs, personal domains, and host-specific LAN overlays stay strictly local in each client's `Merge.yaml` (never committed).

## Release Artifacts (`release` branch)

- **Clash Verge Rev (Linux / Windows)** Global Extend Script:
  `https://raw.githubusercontent.com/NuyohaUUwa/proxy-rules/release/mihomo/clash_common.js`
- **iPhone Shadowrocket** Profile:
  `https://raw.githubusercontent.com/NuyohaUUwa/proxy-rules/release/sr/Shadowrocket_Daily.conf`

## Custom Rules Syntax (`custom/*.txt`)

| Syntax | Meaning |
| :--- | :--- |
| `example.com` | `DOMAIN-SUFFIX,example.com` |
| `=exact.example.com` | `DOMAIN,exact.example.com` |
| `kw:keyword` | `DOMAIN-KEYWORD,keyword` |
| `ip:198.51.100.0/24` | `IP-CIDR,198.51.100.0/24,no-resolve` |
| `ip6:2001:db8::/32` | `IP-CIDR6,2001:db8::/32,no-resolve` |
| `asn:64512` | `IP-ASN,64512,no-resolve` |
| `process:appname` | `PROCESS-NAME,appname` (Mihomo only; skipped on Shadowrocket) |

## Local Development & Verification

```bash
python3 scripts/check.py
python3 scripts/build.py --out dist
python3 scripts/check.py --dist dist
```
