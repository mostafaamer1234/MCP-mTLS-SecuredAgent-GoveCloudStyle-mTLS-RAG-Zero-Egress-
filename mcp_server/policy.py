"""Least-privilege authorization keyed on the client certificate identity.

The policy file lists every enrolled workload (matched on the certificate's CN and,
optionally, its SPIFFE URI SAN) and the exact tools it may call. Everything else is
denied: an unknown certificate, an unknown tool, or a known tool that was not granted.

Decisions carry a machine-readable reason. The reason goes to the audit log; clients
only ever see a generic "forbidden", so probing does not reveal the permission model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

import yaml

from .identity import ClientIdentity


class DenyReason(StrEnum):
    NO_IDENTITY = "no_identity"
    UNKNOWN_PRINCIPAL = "unknown_principal"
    URI_SAN_MISMATCH = "uri_san_mismatch"
    UNKNOWN_TOOL = "unknown_tool"
    TOOL_NOT_GRANTED = "tool_not_granted"


@dataclass(frozen=True)
class Principal:
    name: str
    common_name: str
    uri_san: str | None
    tools: frozenset[str]
    capabilities: frozenset[str]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    principal: str | None
    reason: str

    def __bool__(self) -> bool:  # lets callers write `if policy.authorize(...)`
        return self.allowed


@dataclass
class Policy:
    principals: dict[str, Principal] = field(default_factory=dict)  # keyed by certificate CN
    known_tools: frozenset[str] = frozenset()

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        raw = yaml.safe_load(Path(path).read_text()) or {}
        if raw.get("version") != 2:
            raise ValueError(f"{path}: expected policy version 2")
        known = frozenset((raw.get("tools") or {}).keys())
        principals: dict[str, Principal] = {}
        for name, spec in (raw.get("principals") or {}).items():
            match = spec.get("match") or {}
            cn = match.get("common_name")
            if not cn:
                raise ValueError(f"{path}: principal {name!r} needs match.common_name")
            tools = frozenset(spec.get("tools") or [])
            if unknown := tools - known:
                raise ValueError(f"{path}: principal {name!r} grants undeclared tools {sorted(unknown)}")
            if cn in principals:
                raise ValueError(f"{path}: common name {cn!r} is mapped twice")
            principals[cn] = Principal(name, cn, match.get("uri_san"), tools, frozenset(spec.get("capabilities") or []))
        return cls(principals, known)

    def principal_for(self, identity: ClientIdentity | None) -> tuple[Principal | None, DenyReason | None]:
        if identity is None or not identity.common_name:
            return None, DenyReason.NO_IDENTITY
        principal = self.principals.get(identity.common_name)
        if principal is None:
            return None, DenyReason.UNKNOWN_PRINCIPAL
        if principal.uri_san and identity.source == "tls" and principal.uri_san not in identity.uri_sans:
            return None, DenyReason.URI_SAN_MISMATCH
        return principal, None

    def authorize(self, identity: ClientIdentity | None, tool: str | None) -> Decision:
        principal, problem = self.principal_for(identity)
        if principal is None:
            return Decision(False, None, str(problem))
        if not tool or tool not in self.known_tools:
            return Decision(False, principal.name, DenyReason.UNKNOWN_TOOL)
        if tool not in principal.tools:
            return Decision(False, principal.name, DenyReason.TOOL_NOT_GRANTED)
        return Decision(True, principal.name, "granted")

    def allowed_tools(self, identity: ClientIdentity | None) -> frozenset[str]:
        principal, _ = self.principal_for(identity)
        return principal.tools & self.known_tools if principal else frozenset()

    def has_capability(self, identity: ClientIdentity | None, capability: str) -> bool:
        principal, _ = self.principal_for(identity)
        return principal is not None and capability in principal.capabilities
