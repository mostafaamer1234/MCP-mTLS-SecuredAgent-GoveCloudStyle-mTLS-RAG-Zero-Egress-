"""Export the corpus and authorization policy for the browser demo (site/corpus.json, site/policy.json).

The demo at govcloud-mcp-agent.vercel.app is a JavaScript port of the pipeline (policy check,
BM25 retrieval, extractive answer, verifier, egress guard, hash-chained audit) that runs in
the browser. A web page cannot present a client certificate from JavaScript, so the demo
stands in a per-identity *demo token* for the certificate: `dev-<identity>-token` maps to the
same principal and the same tool grants that config/policy.yaml gives that certificate.
The real server has no tokens; identity comes only from the mTLS certificate.

    python scripts/export_site.py
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def demo_token(principal: str) -> str:
    return f"dev-{principal.removesuffix('-agent')}-token"


def main() -> None:
    docs = [{"name": p.name, "text": p.read_text()} for p in sorted((ROOT / "corpus").glob("*.md"))]
    raw = yaml.safe_load((ROOT / "config" / "policy.yaml").read_text())
    tokens = [
        {"client_id": name, "token_sha256": hashlib.sha256(demo_token(name).encode()).hexdigest(), "scopes": spec.get("tools", [])}
        for name, spec in raw["principals"].items()
        if spec.get("tools")
    ]
    policy = {"tokens": tokens, "tools": {name: name for name in raw["tools"]}}
    (ROOT / "site" / "corpus.json").write_text(json.dumps(docs, indent=1))
    (ROOT / "site" / "policy.json").write_text(json.dumps(policy, indent=1))
    print(len(docs), "documents,", len(tokens), "demo identities")


if __name__ == "__main__":
    main()
