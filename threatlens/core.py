"""Core scanning logic (standard library only)."""
from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field

# Well-known services and why an exposed port deserves a second look.
# These are *exposure notes*, not confirmed vulnerabilities.
SERVICE_NOTES: dict[int, tuple[str, str]] = {
    21: ("FTP", "Cleartext protocol; credentials and data are unencrypted."),
    22: ("SSH", "Ensure key-based auth, fail2ban/rate-limiting, no root login."),
    23: ("Telnet", "Cleartext protocol; replace with SSH."),
    25: ("SMTP", "Check for open-relay configuration."),
    53: ("DNS", "Check for open recursion / amplification abuse."),
    80: ("HTTP", "Cleartext web; redirect to HTTPS."),
    110: ("POP3", "Cleartext mail retrieval; prefer POP3S/IMAPS."),
    135: ("MS-RPC", "Windows RPC exposed; restrict to trusted networks."),
    139: ("NetBIOS", "Legacy Windows sharing; restrict to trusted networks."),
    143: ("IMAP", "Cleartext mail; prefer IMAPS."),
    443: ("HTTPS", "Verify TLS version and certificate validity."),
    445: ("SMB", "Historically wormable; never expose to the internet."),
    1433: ("MSSQL", "Database port exposed; restrict to app servers."),
    3306: ("MySQL", "Database port exposed; restrict to app servers."),
    3389: ("RDP", "Remote desktop exposed; use VPN + MFA, patch promptly."),
    5432: ("PostgreSQL", "Database port exposed; restrict to app servers."),
    5900: ("VNC", "Remote desktop exposed; tunnel over SSH/VPN."),
    6379: ("Redis", "Often unauthenticated by default; bind to localhost."),
    8080: ("HTTP-Alt", "Alternate web port; check for admin panels."),
    27017: ("MongoDB", "Database port exposed; enable auth, restrict network."),
}

MAX_HOSTS = 1024  # safety cap per run; split larger ranges deliberately


@dataclass
class PortResult:
    port: int
    state: str  # open | closed | filtered
    service: str = ""
    note: str = ""
    banner: str = ""


@dataclass
class HostResult:
    ip: str
    open_ports: list[PortResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"ip": self.ip, "open_ports": [asdict(p) for p in self.open_ports]}


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,443' or ranges '8000-8010' into a sorted unique list."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)  # ValueError propagates with context below
            if lo > hi:
                raise ValueError(f"Invalid port range: {part!r} (start > end)")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports:
        raise ValueError("No ports given.")
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Ports out of range (1-65535): {sorted(bad)}")
    return sorted(ports)


def expand_targets(spec: str) -> list[str]:
    """Expand a single IP/hostname or CIDR range into host addresses."""
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        # Not an IP/CIDR — treat as a hostname and resolve it.
        try:
            return [socket.gethostbyname(spec)]
        except socket.gaierror as exc:
            raise ValueError(f"Cannot resolve target: {spec!r}") from exc
    hosts = [str(h) for h in net.hosts()] or [str(net.network_address)]
    if len(hosts) > MAX_HOSTS:
        raise ValueError(
            f"Range has {len(hosts)} hosts; cap is {MAX_HOSTS} per run. "
            "Split the range to scan deliberately."
        )
    return hosts


def probe_port(ip: str, port: int, timeout: float = 1.0, banner: bool = False) -> PortResult:
    service, note = SERVICE_NOTES.get(port, ("", ""))
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            grabbed = ""
            if banner:
                sock.settimeout(min(timeout, 0.5))
                try:
                    grabbed = sock.recv(128).decode("utf-8", "replace").strip()
                except OSError:
                    grabbed = ""
            return PortResult(port, "open", service, note, grabbed)
    except (ConnectionRefusedError,):
        return PortResult(port, "closed", service)
    except (socket.timeout, TimeoutError, OSError):
        return PortResult(port, "filtered", service)


def scan_host(ip: str, ports: list[int], timeout: float = 1.0,
              workers: int = 50, banner: bool = False) -> HostResult:
    result = HostResult(ip=ip)
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports)))) as pool:
        futures = [pool.submit(probe_port, ip, p, timeout, banner) for p in ports]
        for fut in as_completed(futures):
            pr = fut.result()
            if pr.state == "open":
                result.open_ports.append(pr)
    result.open_ports.sort(key=lambda p: p.port)
    return result


def scan_targets(targets: list[str], ports: list[int], timeout: float = 1.0,
                 workers: int = 50, banner: bool = False) -> list[HostResult]:
    return [scan_host(ip, ports, timeout, workers, banner) for ip in targets]


def tls_info(ip: str, port: int = 443, timeout: float = 2.0) -> dict:
    """Return TLS version + cert expiry for a host:port, or error dict."""
    import ssl
    from datetime import datetime, timezone
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=ip) as tls:
                cert = tls.getpeercert() or {}
                expiry = cert.get("notAfter", "")
                days = None
                if expiry:
                    exp = datetime.strptime(expiry, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days = (exp - datetime.now(timezone.utc)).days
                return {"port": port, "tls_version": tls.version(),
                        "cert_expires": expiry, "days_until_expiry": days}
    except OSError as exc:
        return {"port": port, "error": str(exc)}
