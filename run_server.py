"""Start the MCP server over HTTPS.

Local / Docker (default): uvicorn terminates mutual TLS with CERT_REQUIRED against the
private CA and hands the verified peer certificate to the app (mcp_server/tls.py).

    python scripts/gen_certs.py --out certs
    python run_server.py

AWS (IDENTITY_SOURCE=gateway, TLS_CLIENT_AUTH=none): API Gateway terminates mTLS and forwards
the verified subject; the task still serves TLS to the internal ALB. On Fargate the server
certificate arrives as TLS_CERT_PEM / TLS_KEY_PEM (from Secrets Manager) and is written to a
private temp directory, because the root filesystem is read-only.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import uvicorn

from mcp_server.app import create_app
from mcp_server.observability import configure_logging
from mcp_server.settings import Settings
from mcp_server.tls import ServerCerts, server_ssl_kwargs


def _certs_from_env_or_dir() -> ServerCerts:
    cert_pem, key_pem = os.getenv("TLS_CERT_PEM"), os.getenv("TLS_KEY_PEM")
    base = ServerCerts.under(os.getenv("CERT_DIR", "certs"))
    if not (cert_pem and key_pem):
        return base
    tmp = Path(tempfile.mkdtemp(prefix="tls-"))  # 0700, on the task's tmpfs
    cert, key = tmp / "server.crt", tmp / "server.key"
    cert.write_text(cert_pem)
    key.touch(mode=0o600)
    key.write_text(key_pem)
    ca_pem = os.getenv("TLS_CA_PEM")
    ca = tmp / "ca.crt"
    if ca_pem:
        ca.write_text(ca_pem)
    return ServerCerts(ca if ca_pem else base.ca, cert, key)


def main() -> None:
    settings = Settings.from_env()
    configure_logging(settings.log_level, settings.log_json)
    host, port = os.getenv("HOST", "127.0.0.1"), int(os.getenv("PORT", "8443"))
    ssl_kwargs = server_ssl_kwargs(_certs_from_env_or_dir())
    if settings.identity_source == "gateway" and os.getenv("TLS_CLIENT_AUTH", "required") == "none":
        # The client certificate was verified by API Gateway; the ALB -> task hop is TLS without client auth.
        ssl_kwargs = {k: v for k, v in ssl_kwargs.items() if k not in ("ssl_ca_certs", "ssl_cert_reqs", "http")}
    uvicorn.run(create_app(settings), host=host, port=port, log_config=None, access_log=False, **ssl_kwargs)


if __name__ == "__main__":
    main()
