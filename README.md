# ThreatLens

A lightweight, dependency-free TCP port scanner with plain-language exposure notes — built for security students, SOC analysts, and small teams who need a quick, understandable check of what's exposed on their own network.

> ⚠️ **Authorized use only.** Scan only systems you own or have explicit written permission to test. Unauthorized scanning may be illegal in your jurisdiction.

## Why ThreatLens?
- **Zero dependencies** — pure Python 3.10+ standard library. No nmap binary, no pip installs to run it.
- **Exposure notes, not scareware** — an open port isn't a confirmed vulnerability. Each finding explains *why it deserves a second look* (e.g. Telnet = cleartext, Redis = often unauthenticated).
- **Fast** — concurrent probes with configurable timeouts and workers.
- **Scriptable** — text, JSON, or CSV output.
- **Safe defaults** — per-run host cap so you can't accidentally sweep a /8.

## Install
```bash
git clone https://github.com/noxvix/ThreatLens.git
cd ThreatLens
pip install .          # provides the `threatlens` command
# or run without installing:
python -m threatlens.cli 127.0.0.1
```

## Usage
```bash
# Scan common services on one host
threatlens 192.168.1.10

# Specific ports (lists and ranges) across a subnet, JSON output
threatlens 192.168.1.0/24 -p 22,80,443,8000-8010 -f json -o results.json

# CSV for a spreadsheet, with service banners
threatlens example.local -f csv --banner -o results.csv
```

Example output:
```
192.168.1.10:
  22/tcp open  SSH
      ! Ensure key-based auth, fail2ban/rate-limiting, no root login.
  23/tcp open  Telnet
      ! Cleartext protocol; replace with SSH.
```

## Options
| Flag | Meaning | Default |
|---|---|---|
| `-p, --ports` | Comma list / ranges | 20 common services |
| `-f, --format` | `text` \| `json` \| `csv` | `text` |
| `-o, --output` | Write to file | stdout |
| `-t, --timeout` | Per-port timeout (s) | `1.0` |
| `-w, --workers` | Concurrent probes | `50` |
| `--banner` | Grab service banners | off |

## Roadmap
- [ ] UDP scanning for DNS/SNMP
- [x] TLS certificate checks (expiry, version) `--tls`
- [x] HTML report output `-f html`
- [ ] PyPI release

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). Good first issues are labeled in the tracker.

## License
MIT — see [LICENSE](LICENSE).

---

## بالعربي
ThreatLens أداة خفيفة لفحص المنافذ المفتوحة على شبكتك، بدون أي مكتبات خارجية. تعرض كل منفذ مفتوح مع شرح مبسّط لسبب أهميته أمنيًا، وتدعم الإخراج بصيغ نصية وJSON وCSV. استخدمها فقط على الأنظمة التي تملكها أو لديك إذن صريح بفحصها.
