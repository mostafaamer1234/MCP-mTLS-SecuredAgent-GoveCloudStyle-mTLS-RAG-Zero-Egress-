from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
TEST_HMAC_KEY = "test-only-audit-hmac-key"  # noqa: S105 - not a secret, used only by the test server


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def cert_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    from scripts.gen_certs import generate

    return generate(tmp_path_factory.mktemp("certs"))


@pytest.fixture(scope="session")
def live_server(cert_dir: Path, tmp_path_factory: pytest.TempPathFactory) -> Any:
    """The real FastAPI + MCP app under uvicorn over HTTPS with client certificates required."""
    from mcp_server.app import create_app
    from mcp_server.settings import Settings
    from mcp_server.tls import ServerCerts, server_ssl_kwargs

    port = free_port()
    audit_path = tmp_path_factory.mktemp("audit") / "audit.jsonl"
    settings = Settings(
        audit_log=audit_path,
        audit_hmac_key=TEST_HMAC_KEY,
        audit_fsync=False,
        zero_egress=True,
        allowed_hosts=(f"localhost:{port}",),
        log_json=True,
    )
    app = create_app(settings)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on", **server_ssl_kwargs(ServerCerts.under(cert_dir)))
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not server.started:
        if time.time() > deadline or not thread.is_alive():
            raise RuntimeError("server did not start")
        time.sleep(0.05)
    yield {
        "base": f"https://localhost:{port}",
        "url": f"https://localhost:{port}/mcp",
        "audit_path": audit_path,
        "services": app.state.services,
        "cert_dir": cert_dir,
    }
    server.should_exit = True
    thread.join(timeout=10)


@contextlib.asynccontextmanager
async def mcp_session(live: dict[str, Any], identity: str, trace_id: str | None = None) -> AsyncIterator[Any]:
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    from agents.orchestrator import mtls_http_client
    from mcp_server.tls import ClientCerts

    async with mtls_http_client(ClientCerts.for_identity(live["cert_dir"], identity), trace_id=trace_id) as http:
        async with Client(streamable_http_client(live["url"], http_client=http)) as client:
            yield client
