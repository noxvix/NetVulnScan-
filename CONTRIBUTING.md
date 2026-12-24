# Contributing to NetVulnScan

Thanks for helping! NetVulnScan is a small, dependency-free Python tool — contributions of any size are welcome.

## Quick start
```bash
git clone https://github.com/noxvix/NetVulnScan-.git
cd NetVulnScan-
pip install pytest
python -m pytest -q
```

## Guidelines
- Keep the core dependency-free (standard library only).
- Add a test for every behavior change.
- Exposure notes must be factual and hedged — an open port is not a confirmed vulnerability.
- Never add features designed to evade detection or attack third parties. This tool is for authorized assessment and education.

## Good first issues
- Add service notes for more well-known ports.
- Improve banner parsing for a specific service.
- Translate the README.
