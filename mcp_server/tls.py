"""TLS settings for mutual authentication, plus the uvicorn hook that exposes the peer certificate.

uvicorn verifies client certificates when `ssl_cert_reqs=CERT_REQUIRED`, but it does not put
the verified certificate into the ASGI scope, so the application cannot see *who* connected.
`MtlsH11Protocol` fills the ASGI TLS extension (`scope["extensions"]["tls"]`) from the
connection's SSL object, which is what lets authorization use the certificate identity.
"""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from uvicorn.protocols.http.h11_impl import H11Protocol


@dataclass(frozen=True)
class ServerCerts:
    ca: Path
    cert: Path
    key: Path

    @classmethod
    def under(cls, root: str | Path) -> ServerCerts:
        r = Path(root)
        return cls(r / "ca.crt", r / "server.crt", r / "server.key")


@dataclass(frozen=True)
class ClientCerts:
    ca: Path
    cert: Path
    key: Path

    @classmethod
    def for_identity(cls, root: str | Path, identity: str) -> ClientCerts:
        r = Path(root)
        return cls(r / "ca.crt", r / f"{identity}.crt", r / f"{identity}.key")


def server_ssl_kwargs(certs: ServerCerts) -> dict[str, Any]:
    """uvicorn keyword arguments that require and verify a client certificate on every connection."""
    return {
        "ssl_certfile": str(certs.cert),
        "ssl_keyfile": str(certs.key),
        "ssl_ca_certs": str(certs.ca),
        "ssl_cert_reqs": ssl.CERT_REQUIRED,  # without this, uvicorn accepts clients with no certificate
        "http": MtlsH11Protocol,
    }


def client_ssl_context(certs: ClientCerts) -> ssl.SSLContext:
    """Trust only the private CA for the server, require TLS 1.2+, and present the client certificate."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(certs.ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(certs.cert), str(certs.key))
    return ctx


_TLS_VERSIONS = {"TLSv1.2": 0x0303, "TLSv1.3": 0x0304}


def tls_extension(ssl_object: ssl.SSLObject | ssl.SSLSocket | None) -> dict[str, Any] | None:
    """Build the ASGI TLS extension dict for a connection (None if it is not TLS)."""
    if ssl_object is None:
        return None
    der = ssl_object.getpeercert(binary_form=True)
    return {
        "server_cert": None,
        "client_cert_chain": [ssl.DER_cert_to_PEM_cert(der)] if der else [],
        "client_cert_name": None,  # parsed lazily by mcp_server.identity
        "client_cert_error": None,
        "tls_version": _TLS_VERSIONS.get(ssl_object.version() or ""),
        "cipher_suite": None,
    }


class MtlsH11Protocol(H11Protocol):
    """uvicorn's h11 protocol with the ASGI TLS extension populated per connection."""

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        tls = tls_extension(transport.get_extra_info("ssl_object"))
        if tls is None:
            return
        inner = self.app

        async def app_with_tls(scope: Any, receive: Any, send: Any) -> None:
            extensions = scope.get("extensions") or {}
            scope["extensions"] = {**extensions, "tls": tls}
            await inner(scope, receive, send)

        self.app = app_with_tls
