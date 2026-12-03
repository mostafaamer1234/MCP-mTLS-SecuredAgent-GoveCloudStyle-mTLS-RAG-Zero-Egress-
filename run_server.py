"""Start the MCP server over HTTPS with client certificates required.

    python scripts/gen_certs.py --out certs
    python run_server.py

TLS is terminated by uvicorn with CERT_REQUIRED against the private CA, and the verified
peer certificate is passed to the app (see mcp_server/tls.py). In the AWS deployment API
Gateway terminates mTLS instead and IDENTITY_SOURCE=gateway (see infra/terraform).
"""

from __future__ import annotations

import os

import uvicorn

from mcp_server.app import create_app
from mcp_server.observability import configure_logging
from mcp_server.settings import Settings
from mcp_server.tls import ServerCerts, server_ssl_kwargs


def main() -> None:
    settings = Settings.from_env()
    configure_logging(settings.log_level, settings.log_json)
    host, port = os.getenv("HOST", "127.0.0.1"), int(os.getenv("PORT", "8443"))
    ssl_kwargs = server_ssl_kwargs(ServerCerts.under(os.getenv("CERT_DIR", "certs")))
    if settings.identity_source == "gateway" and os.getenv("TLS_CLIENT_AUTH", "required") == "none":
        # Behind API Gateway + internal ALB the client cert was verified upstream; the task keeps TLS but not mTLS.
        ssl_kwargs = {k: v for k, v in ssl_kwargs.items() if k not in ("ssl_ca_certs", "ssl_cert_reqs", "http")}
    uvicorn.run(create_app(settings), host=host, port=port, log_config=None, access_log=False, **ssl_kwargs)


if __name__ == "__main__":
    main()
