"""FastAPI application: the MCP Streamable HTTP endpoint plus operational endpoints.

    GET  /healthz   liveness (no identity needed; still behind the mTLS handshake)
    GET  /readyz    readiness: index loaded, audit log writable and its chain intact
    GET  /whoami    the identity derived from your client certificate and the tools it grants
    GET  /metrics   Prometheus metrics (requires the `metrics` capability in the policy)
    POST /mcp       MCP JSON-RPC (Streamable HTTP), per-tool authorization

Request path through the middleware stack (outermost first):
    TraceMiddleware -> ClientIdentityMiddleware -> FastAPI routes
                                                -> ToolAuthorizationMiddleware -> MCP SDK app
                                                   (DNS-rebinding check, session, McpToolGuard, tool)
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import AsyncIterator
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from mcp.server.transport_security import TransportSecuritySettings

from . import egress
from .audit import verify_chain
from .authz import ClientIdentityMiddleware, ToolAuthorizationMiddleware
from .identity import ClientIdentity, identity_from_scope
from .observability import TraceMiddleware
from .server import build_mcp_server
from .services import Services
from .settings import Settings

log = logging.getLogger("govmcp.app")


def require_identity(request: Request) -> ClientIdentity:
    identity = identity_from_scope(request.scope)
    if identity is None:  # unreachable behind ClientIdentityMiddleware; kept so routes fail closed
        raise HTTPException(status_code=401, detail="client certificate identity required")
    return identity


Identity = Annotated[ClientIdentity, Depends(require_identity)]


def create_app(settings: Settings | None = None, *, services: Services | None = None, install_egress_guard: bool = True) -> FastAPI:
    """Build the FastAPI app. `install_egress_guard=False` lets an embedding process manage the guard itself."""
    settings = settings or Settings.from_env()
    services = services or Services.build(settings)
    mcp = build_mcp_server(services)
    mcp_http = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=list(settings.allowed_hosts)),
    )

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        previous = services.install_egress_guard() if install_egress_guard else egress.active_policy()
        log.info(
            "server started",
            extra={"chunks": services.retriever.size, "retriever": services.retriever_name, "identity_source": settings.identity_source},
        )
        try:
            async with mcp.session_manager.run():  # mounted sub-apps do not get lifespan events
                yield
        finally:
            if install_egress_guard:
                egress.restore(previous)

    api = FastAPI(title="govcloud-mcp-agent", version="2.0.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    api.state.services = services

    @api.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @api.get("/readyz")
    async def readyz(_: Identity) -> JSONResponse:
        report = verify_chain(services.audit.path)
        ready = services.retriever.size > 0 and report.ok
        body = {"ready": ready, "chunks": services.retriever.size, "audit_chain_ok": report.ok, "audit_records": report.records}
        return JSONResponse(body, status_code=200 if ready else 503)

    @api.get("/whoami")
    async def whoami(identity: Identity) -> dict[str, Any]:
        principal, problem = services.policy.principal_for(identity)
        return {
            "common_name": identity.common_name,
            "uri_sans": list(identity.uri_sans),
            "fingerprint_sha256": identity.fingerprint_sha256,
            "issuer": identity.issuer,
            "source": identity.source,
            "principal": principal.name if principal else None,
            "enrolled": principal is not None,
            "reason": str(problem) if problem else None,
            "tools": sorted(services.policy.allowed_tools(identity)),
        }

    @api.get("/metrics")
    async def metrics(identity: Identity) -> Response:
        if not services.policy.has_capability(identity, "metrics"):
            raise HTTPException(status_code=403, detail="metrics capability required")
        return Response(services.metrics.render(), media_type="text/plain; version=0.0.4")

    # Everything that is not a FastAPI route (i.e. /mcp) goes to the MCP SDK app, behind the tool gate.
    api.mount("/", ToolAuthorizationMiddleware(mcp_http, services.policy, services.audit, services.metrics, settings.max_request_bytes))

    # add_middleware wraps outside-in: the last one added runs first.
    api.add_middleware(ClientIdentityMiddleware, resolver=services.resolver, metrics=services.metrics)
    api.add_middleware(TraceMiddleware, metrics=services.metrics)
    return api
