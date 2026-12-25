"""Command-line interface: threatlens <target> -p <ports> [options]"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys

from . import __version__
from .core import expand_targets, parse_ports, scan_targets, tls_info

DEFAULT_PORTS = "21,22,23,25,53,80,110,135,139,143,443,445,1433,3306,3389,5432,5900,6379,8080,27017"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="threatlens",
        description="Lightweight TCP port scanner with exposure notes. "
                    "Use only on systems you own or are authorized to test.",
    )
    p.add_argument("target", help="IP, hostname, or CIDR range (e.g. 192.168.1.0/24)")
    p.add_argument("-p", "--ports", default=DEFAULT_PORTS,
                   help="Ports: comma list and/or ranges (default: common services)")
    p.add_argument("-o", "--output", help="Write results to this file")
    p.add_argument("-f", "--format", choices=["text", "json", "csv", "html"], default="text")
    p.add_argument("-t", "--timeout", type=float, default=1.0, help="Per-port timeout seconds")
    p.add_argument("-w", "--workers", type=int, default=50, help="Concurrent probes per host")
    p.add_argument("--tls", action="store_true", help="Check TLS version/cert expiry on 443")
    p.add_argument("--banner", action="store_true", help="Grab service banners on open ports")
    p.add_argument("--version", action="version", version=f"threatlens {__version__}")
    return p


def render(results, fmt: str) -> str:
    if fmt == "json":
        return json.dumps([r.to_dict() for r in results], indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ip", "port", "service", "note", "banner"])
        for r in results:
            for pr in r.open_ports:
                writer.writerow([r.ip, pr.port, pr.service, pr.note, pr.banner])
        return buf.getvalue()
    if fmt == "html":
        import html as _h
        rows = "".join(
            f"<tr><td>{_h.escape(r.ip)}</td><td>{p.port}</td><td>{_h.escape(p.service)}</td><td>{_h.escape(p.note)}</td></tr>"
            for r in results for p in r.open_ports)
        return ("<!doctype html><title>ThreatLens report</title>"
                "<h1>ThreatLens report</h1><table border=1>"
                "<tr><th>Host</th><th>Port</th><th>Service</th><th>Exposure note</th></tr>"
                f"{rows}</table>")
    lines = []
    for r in results:
        if not r.open_ports:
            lines.append(f"{r.ip}: no open ports found")
            continue
        lines.append(f"{r.ip}:")
        for pr in r.open_ports:
            line = f"  {pr.port}/tcp open"
            if pr.service:
                line += f"  {pr.service}"
            if pr.banner:
                line += f"  [{pr.banner}]"
            lines.append(line)
            if pr.note:
                lines.append(f"      ! {pr.note}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        targets = expand_targets(args.target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    results = scan_targets(targets, ports, args.timeout, args.workers, args.banner)
    output = render(results, args.format)
    if args.tls:
        for r in results:
            info = tls_info(r.ip)
            output += f"\nTLS {r.ip}: {info}"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output + "\n")
        print(f"Results saved to {args.output}")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
