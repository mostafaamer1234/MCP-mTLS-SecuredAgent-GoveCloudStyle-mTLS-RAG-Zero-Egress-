"""Container health check: GET /healthz over mutual TLS with the monitor identity.

Runs as a separate process (docker exec), so the server's in-process egress guard does
not apply to it; it only ever talks to loopback.
"""

from __future__ import annotations

import os
import sys
import urllib.request

from mcp_server.tls import ClientCerts, client_ssl_context


def main() -> int:
    certs = ClientCerts.for_identity(os.getenv("CERT_DIR", "/certs"), os.getenv("HEALTHCHECK_IDENTITY", "monitor"))
    url = f"https://localhost:{os.getenv('PORT', '8443')}/healthz"
    try:
        with urllib.request.urlopen(url, context=client_ssl_context(certs), timeout=3) as resp:  # noqa: S310 - fixed https URL
            return 0 if resp.status == 200 else 1
    except OSError as exc:
        print(f"unhealthy: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
