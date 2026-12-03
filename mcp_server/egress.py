"""Zero-egress guard built on Python audit hooks (PEP 578).

In a GovCloud deployment egress is blocked by the network: private subnets, no internet
gateway, no NAT, VPC endpoints only (infra/terraform/network.tf). This module enforces the
same rule inside the process, so a misbehaving dependency or a prompt-injected tool cannot
call out even if the network is misconfigured.

Why audit hooks instead of monkeypatching `socket.connect`: CPython raises an audit event
inside the C implementation of every socket operation, so the hook sees all of them,
including `connect_ex`, UDP `sendto`/`sendmsg`, asyncio's non-blocking connects and DNS
lookups (`getaddrinfo`, `gethostbyname`, reverse lookups), which a monkeypatch misses.
Optionally it also refuses to start subprocesses (`curl` would bypass any socket check).

Allowlist entries are IPs, CIDRs or hostnames. Hostnames are resolved once at install
time, so `connect()` to the resolved IP is allowed (the previous monkeypatch version
checked the name but then blocked the IP it resolved to). Loopback is always allowed.

Limits (it is a tripwire, not a sandbox): native extensions that open sockets without
going through CPython's socket module, and anything outside this process. Audit hooks
cannot be removed, so `uninstall()` deactivates the policy rather than the hook.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import os
import socket
import sys
import threading
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

_CONNECT_EVENTS = frozenset({"socket.connect", "socket.sendto", "socket.sendmsg"})
_DNS_EVENTS = frozenset({"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr", "socket.getnameinfo"})
_PROCESS_EVENTS = frozenset({"subprocess.Popen", "os.system", "os.posix_spawn", "os.exec", "os.spawn"})
_ALL_EVENTS = _CONNECT_EVENTS | _DNS_EVENTS | _PROCESS_EVENTS
_LOCAL_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})

BlockCallback = Callable[[str, str], None]  # (kind, target)
Resolver = Callable[[str], list[str]]


class EgressBlocked(ConnectionRefusedError):
    """Raised for any blocked outbound action. A ConnectionRefusedError, so HTTP clients report a connect error."""


def _system_resolver(host: str) -> list[str]:
    return sorted({str(info[4][0]) for info in socket.getaddrinfo(host, None)})


@dataclass
class EgressPolicy:
    allow_hosts: frozenset[str] = frozenset()
    allow_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    block_subprocess: bool = True
    on_block: BlockCallback | None = None
    blocked: deque[tuple[str, str]] = field(default_factory=lambda: deque(maxlen=256))  # recent blocks, for tests/debugging

    @classmethod
    def from_allowlist(
        cls,
        entries: Iterable[str],
        *,
        block_subprocess: bool = True,
        on_block: BlockCallback | None = None,
        resolver: Resolver = _system_resolver,
    ) -> EgressPolicy:
        hosts: set[str] = set()
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in entries:
            entry = raw.strip().lower()
            if not entry:
                continue
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
                continue
            except ValueError:
                pass
            hosts.add(entry)
            try:  # resolve before the guard is active; connect() is then checked against these IPs
                networks.extend(ipaddress.ip_network(ip) for ip in resolver(entry))
            except OSError as exc:
                log.warning("egress allowlist host %s did not resolve (%s); connections to it will be blocked", entry, exc)
        return cls(frozenset(hosts), tuple(networks), block_subprocess, on_block)

    # --- decisions -------------------------------------------------------------------------
    def ip_allowed(self, host: str) -> bool | None:
        """True/False for an IP literal, None if `host` is not an IP."""
        try:
            ip = ipaddress.ip_address(host.split("%", 1)[0])  # strip IPv6 zone id
        except ValueError:
            return None
        if ip.is_loopback or ip.is_unspecified:
            return True
        return any(ip in net for net in self.allow_networks)

    def name_allowed(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if host in _LOCAL_NAMES or host in self.allow_hosts:
            return True
        verdict = self.ip_allowed(host)
        return bool(verdict)

    def _block(self, kind: str, target: str) -> None:
        self.blocked.append((kind, target))
        if self.on_block is not None:
            try:
                self.on_block(kind, target)
            except Exception:  # never let reporting break enforcement
                log.exception("egress on_block callback failed")
        raise EgressBlocked(f"zero-egress policy blocked {kind} to {target}")

    def check(self, event: str, args: tuple[object, ...]) -> None:
        if event in _CONNECT_EVENTS:
            address = args[1] if len(args) > 1 else None
            if not isinstance(address, tuple) or len(address) < 2:
                return  # AF_UNIX and friends are local by definition
            host = str(address[0])
            verdict = self.ip_allowed(host)
            if not (verdict if verdict is not None else self.name_allowed(host)):
                self._block("connect", f"{host}:{address[1]}")
        elif event in _DNS_EVENTS:
            target = args[0] if args else None
            if isinstance(target, tuple):  # getnameinfo((ip, port), flags)
                target = target[0]
            if target is None:
                return  # passive lookup, e.g. binding to all interfaces
            name = target.decode() if isinstance(target, bytes) else str(target)
            if event in ("socket.gethostbyaddr", "socket.getnameinfo"):
                if not self.ip_allowed(name):
                    self._block("reverse-dns", name)
            elif self.ip_allowed(name) is None and not self.name_allowed(name):
                # IP literals never reach a DNS server; the connect() that follows is checked instead.
                self._block("dns", name)
        elif event in _PROCESS_EVENTS and self.block_subprocess:
            self._block("process", str(args[0]) if args else event)


_active: EgressPolicy | None = None
_hook_lock = threading.Lock()
_hook_added = False


def _audit_hook(event: str, args: tuple[object, ...]) -> None:
    policy = _active
    if policy is None or event not in _ALL_EVENTS:
        return
    policy.check(event, args)


def install(policy: EgressPolicy) -> EgressPolicy | None:
    """Activate `policy` process-wide; returns the previously active policy (for `restore`)."""
    global _active, _hook_added
    proxies = [k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy") if os.environ.get(k)]
    if proxies:
        # A proxy on an allowed address would tunnel any destination past this guard.
        log.warning("proxy environment variables are set (%s); traffic through an allowed proxy is not inspected", ", ".join(proxies))
    with _hook_lock:
        if not _hook_added:
            sys.addaudithook(_audit_hook)
            _hook_added = True
        previous, _active = _active, policy
    return previous


def restore(previous: EgressPolicy | None) -> None:
    global _active
    with _hook_lock:
        _active = previous


def uninstall() -> None:
    restore(None)


def active_policy() -> EgressPolicy | None:
    return _active


@contextlib.contextmanager
def guard(policy: EgressPolicy) -> Iterator[EgressPolicy]:
    previous = install(policy)
    try:
        yield policy
    finally:
        restore(previous)
