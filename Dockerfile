# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

# Dependencies first for layer caching. Everything the server needs at runtime is baked
# into the image: it runs on a network with no route out, so nothing can be fetched later.
COPY pyproject.toml README.md ./
COPY mcp_server ./mcp_server
COPY agents ./agents
COPY llm_providers ./llm_providers
RUN pip install .

COPY config ./config
COPY corpus ./corpus
COPY scripts ./scripts
COPY run_server.py ./

RUN useradd --create-home --uid 10001 app && mkdir -p /app/logs && chown app /app/logs
USER 10001

ENV HOST=0.0.0.0 PORT=8443 CERT_DIR=/certs ZERO_EGRESS=1 LOG_JSON=1
EXPOSE 8443
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD ["python", "scripts/healthcheck.py"]
CMD ["python", "run_server.py"]
