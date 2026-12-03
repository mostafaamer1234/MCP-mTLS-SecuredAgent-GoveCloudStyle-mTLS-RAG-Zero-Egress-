"""Client identity from the mutual-TLS certificate.

Two sources, one result type:

* `TlsIdentityResolver` (default): the TLS handshake already verified the certificate
  chain against the private CA; we read the verified peer certificate from the ASGI TLS
  extension and turn it into a `ClientIdentity`.
* `GatewayHeaderIdentityResolver` (AWS deployment): API Gateway terminates mTLS and
  forwards the verified subject DN and serial in headers it overwrites (see
  infra/terraform/apigw.tf). The header is trusted only
  when the TCP peer is inside the configured proxy CIDRs, so a caller that reaches the
  service directly cannot forge an identity.

Either way the identity is bound to possession of a private key, not to a shared secret.
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

IDENTITY_STATE_KEY = "client_identity"


@dataclass(frozen=True)
class ClientIdentity:
    common_name: str | None
    subject: str
    uri_sans: tuple[str, ...] = ()
    fingerprint_sha256: str | None = None
    serial: str | None = None
    issuer: str | None = None
    source: Literal["tls", "gateway"] = "tls"

    @classmethod
    def from_certificate(cls, cert: x509.Certificate, *, source: Literal["tls", "gateway"] = "tls") -> ClientIdentity:
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            uris = tuple(san.get_values_for_type(x509.UniformResourceIdentifier))
        except x509.ExtensionNotFound:
            uris = ()
        der = cert.public_bytes(Encoding.DER)
        return cls(
            common_name=str(cns[0].value) if cns else None,
            subject=cert.subject.rfc4514_string(),
            uri_sans=uris,
            fingerprint_sha256=hashlib.sha256(der).hexdigest(),
            serial=format(cert.serial_number, "x"),
            issuer=cert.issuer.rfc4514_string(),
            source=source,
        )

    @classmethod
    def from_pem(cls, pem: str | bytes) -> ClientIdentity:
        return cls.from_certificate(x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem))

    @classmethod
    def from_subject_dn(cls, dn: str, *, uri_sans: Iterable[str] = (), serial: str | None = None) -> ClientIdentity:
        name = x509.Name.from_rfc4514_string(dn)
        cns = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return cls(
            common_name=str(cns[0].value) if cns else None,
            subject=name.rfc4514_string(),
            uri_sans=tuple(uri_sans),
            serial=serial,
            source="gateway",
        )

    @property
    def cert_ref(self) -> str | None:
        """What the audit log records about the certificate: its SHA-256, or the serial when only that is known."""
        if self.fingerprint_sha256:
            return self.fingerprint_sha256
        return f"serial:{self.serial}" if self.serial else None


class IdentityResolver(Protocol):
    def resolve(self, scope: dict[str, Any]) -> ClientIdentity | None: ...


class TlsIdentityResolver:
    """Reads the verified peer certificate from `scope["extensions"]["tls"]` (see tls.MtlsH11Protocol)."""

    def resolve(self, scope: dict[str, Any]) -> ClientIdentity | None:
        tls = (scope.get("extensions") or {}).get("tls") or {}
        chain = tls.get("client_cert_chain") or []
        if not chain:
            return None
        try:
            return ClientIdentity.from_pem(chain[0])
        except ValueError:
            return None


class GatewayHeaderIdentityResolver:
    """Trusts a subject-DN header only from the gateway / load balancer network."""

    def __init__(self, header: str, trusted_proxies: Iterable[str], serial_header: str | None = None):
        self.header = header.lower().encode()
        self.serial_header = serial_header.lower().encode() if serial_header else None
        self.trusted = [ipaddress.ip_network(c, strict=False) for c in trusted_proxies]
        if not self.trusted:
            raise ValueError("gateway identity requires at least one trusted proxy CIDR")

    def _from_trusted_peer(self, scope: dict[str, Any]) -> bool:
        client = scope.get("client")
        if not client:
            return False
        try:
            ip = ipaddress.ip_address(client[0])
        except ValueError:
            return False
        return any(ip in net for net in self.trusted)

    def resolve(self, scope: dict[str, Any]) -> ClientIdentity | None:
        if not self._from_trusted_peer(scope):
            return None
        headers = dict(scope.get("headers") or [])
        dn = headers.get(self.header)
        if not dn:
            return None
        serial = headers.get(self.serial_header) if self.serial_header else None
        try:
            return ClientIdentity.from_subject_dn(dn.decode(), serial=serial.decode() if serial else None)
        except ValueError:
            return None


def identity_from_scope(scope: dict[str, Any]) -> ClientIdentity | None:
    """The identity that `ClientIdentityMiddleware` attached to this request, if any."""
    state = scope.get("state") or {}
    ident = state.get(IDENTITY_STATE_KEY)
    return ident if isinstance(ident, ClientIdentity) else None
