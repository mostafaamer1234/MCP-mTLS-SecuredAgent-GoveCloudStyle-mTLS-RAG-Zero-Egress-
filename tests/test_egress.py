"""Zero-egress guard: every outbound path is refused and reported; loopback and allowlisted hosts work."""

from __future__ import annotations

import asyncio
import socket
import subprocess

import httpx
import pytest

from mcp_server import egress


def _policy(entries=(), **kw) -> egress.EgressPolicy:
    return egress.EgressPolicy.from_allowlist(entries, **kw)  # .blocked records every refusal


def test_tcp_connect_to_public_ip_is_blocked_and_reported():
    with egress.guard(_policy()) as p:
        with pytest.raises(egress.EgressBlocked):
            socket.create_connection(("203.0.113.10", 443), timeout=1)  # TEST-NET-3, never routable
        with socket.socket() as s, pytest.raises(egress.EgressBlocked):
            s.connect_ex(("203.0.113.11", 80))  # missed by the old monkeypatch guard
    assert ("connect", "203.0.113.10:443") in list(p.blocked)
    assert ("connect", "203.0.113.11:80") in list(p.blocked)


def test_dns_lookup_of_external_name_is_blocked():
    with egress.guard(_policy()) as p, pytest.raises(egress.EgressBlocked):
        socket.getaddrinfo("example.com", 443)
    assert list(p.blocked) == [("dns", "example.com")]


def test_udp_sendto_is_blocked():
    with egress.guard(_policy()), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s, pytest.raises(egress.EgressBlocked):
        s.sendto(b"exfil", ("198.51.100.7", 53))


def test_subprocess_is_blocked():
    with egress.guard(_policy()), pytest.raises(egress.EgressBlocked):
        subprocess.run(["curl", "https://example.com"], check=False)  # noqa: S607


def test_http_client_call_is_blocked():
    async def call() -> None:
        async with httpx.AsyncClient(trust_env=False) as client:  # no proxy: a proxy is itself an egress path
            await client.get("http://203.0.113.10/exfiltrate", timeout=2)

    with egress.guard(_policy()) as p, pytest.raises(httpx.ConnectError):
        asyncio.run(call())
    assert any(kind == "connect" for kind, _ in list(p.blocked))


def test_loopback_is_allowed():
    with egress.guard(_policy()):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        client = socket.create_connection(server.getsockname(), timeout=1)
        client.close()
        server.close()
        assert socket.getaddrinfo("localhost", 80)


def test_hostname_allowlist_resolves_to_ip_once():
    # The old monkeypatch guard allowed the *name* but then blocked the IP it resolved to.
    policy = egress.EgressPolicy.from_allowlist(["ollama.internal"], resolver=lambda host: ["10.20.30.40"])
    assert policy.name_allowed("ollama.internal")
    assert policy.ip_allowed("10.20.30.40")
    assert not policy.ip_allowed("10.20.30.41")


def test_cidr_allowlist():
    policy = egress.EgressPolicy.from_allowlist(["10.0.0.0/16"])
    assert policy.ip_allowed("10.0.200.1") and not policy.ip_allowed("10.1.0.1")


def test_guard_restores_previous_policy():
    outer = _policy()
    before = egress.active_policy()
    with egress.guard(outer):
        with egress.guard(_policy(["10.0.0.0/8"])):
            pass
        assert egress.active_policy() is outer
    assert egress.active_policy() is before


def test_callback_failure_does_not_disable_enforcement():
    def boom(kind: str, target: str) -> None:
        raise RuntimeError("reporting is down")

    with egress.guard(egress.EgressPolicy.from_allowlist([], on_block=boom)), pytest.raises(egress.EgressBlocked):
        socket.getaddrinfo("example.org", 80)
