"""Audit log verifier CLI.

    python -m mcp_server.audit_cli verify logs/audit.jsonl
    python -m mcp_server.audit_cli verify logs/audit.jsonl --anchor anchor.json --json
    python -m mcp_server.audit_cli head logs/audit.jsonl > anchor.json   # store this outside the host

Exit codes: 0 = chain intact, 1 = tampering detected, 2 = usage or I/O error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import Anchor, AuditLog, verify_chain


def _load_anchor(path: str) -> Anchor:
    raw = json.loads(Path(path).read_text())
    return Anchor(int(raw["seq"]), str(raw["hash"]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="govmcp-audit", description="Verify a hash-chained JSONL audit log.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify the chain (and optionally an external anchor)")
    v.add_argument("path")
    v.add_argument("--anchor", help="JSON file with {seq, hash} recorded outside the writer's reach")
    v.add_argument("--json", action="store_true", help="machine-readable output")
    h = sub.add_parser("head", help="print the current chain head as an anchor")
    h.add_argument("path")
    args = parser.parse_args(argv)

    try:
        if args.cmd == "head":
            if not Path(args.path).exists():
                raise FileNotFoundError(args.path)
            head = AuditLog(args.path, fsync=False).head()
            print(json.dumps({"seq": head.seq, "hash": head.hash} if head else {"seq": 0, "hash": None}))
            return 0
        anchor = _load_anchor(args.anchor) if args.anchor else None
        if not Path(args.path).exists():
            raise FileNotFoundError(args.path)
        report = verify_chain(args.path, anchor=anchor)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict()))
    elif report.ok:
        print(f"OK: {report.records} records, chain intact" + (f", head seq {report.head.seq}" if report.head else ""))
    else:
        where = f"line {report.broken_at}" if report.broken_at else "end of log"
        print(f"TAMPERED at {where}: {report.reason}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
