import socket
import threading

import pytest

from threatlens.cli import render
from threatlens.core import expand_targets, parse_ports, probe_port, scan_host


def test_parse_ports_list_and_range():
    assert parse_ports("443,22,8000-8002") == [22, 443, 8000, 8001, 8002]


def test_parse_ports_dedupes():
    assert parse_ports("80,80,80") == [80]


@pytest.mark.parametrize("spec", ["", "0", "65536", "90-80", "abc"])
def test_parse_ports_rejects_bad(spec):
    with pytest.raises(ValueError):
        parse_ports(spec)


def test_expand_single_ip():
    assert expand_targets("192.168.1.10") == ["192.168.1.10"]


def test_expand_cidr_excludes_network_broadcast():
    hosts = expand_targets("192.168.1.0/30")
    assert hosts == ["192.168.1.1", "192.168.1.2"]


def test_expand_rejects_huge_range():
    with pytest.raises(ValueError):
        expand_targets("10.0.0.0/8")


def test_expand_unresolvable_hostname(monkeypatch):
    def boom(_):
        raise socket.gaierror("nope")
    monkeypatch.setattr(socket, "gethostbyname", boom)
    with pytest.raises(ValueError):
        expand_targets("no-such-host")


@pytest.fixture()
def open_port():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    t = threading.Thread(target=lambda: srv.accept(), daemon=True)
    t.start()
    yield port
    srv.close()


def test_probe_open_and_closed(open_port):
    assert probe_port("127.0.0.1", open_port, timeout=2).state == "open"
    # Bind then release a port to get a (very likely) closed one.
    s = socket.socket(); s.bind(("127.0.0.1", 0)); closed = s.getsockname()[1]; s.close()
    assert probe_port("127.0.0.1", closed, timeout=2).state in {"closed", "filtered"}


def test_scan_host_and_render(open_port):
    result = scan_host("127.0.0.1", [open_port], timeout=2)
    assert [p.port for p in result.open_ports] == [open_port]
    assert "127.0.0.1" in render([result], "text")
    assert '"ip": "127.0.0.1"' in render([result], "json")
    assert render([result], "csv").splitlines()[0] == "ip,port,service,note,banner"


def test_tls_info_closed_port():
    from threatlens.core import tls_info
    assert "error" in tls_info("127.0.0.1", port=1, timeout=0.5)


def test_html_render():
    from threatlens.cli import render
    from threatlens.core import HostResult, PortResult
    out = render([HostResult("127.0.0.1", [PortResult(22, "open", "SSH", "note")])], "html")
    assert "ThreatLens report" in out and "SSH" in out
