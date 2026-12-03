"""Hash-chained audit log: tamper detection, truncation via anchors, multi-writer safety, CLI."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from mcp_server.audit import GENESIS, Anchor, AuditLog, verify_chain
from mcp_server.audit_cli import main as audit_cli


def _log(tmp_path: Path, n: int = 5, **kw) -> AuditLog:
    log = AuditLog(tmp_path / "audit.jsonl", fsync=False, **kw)
    for i in range(n):
        log.record(event="tool_call", decision="allow", tool="search_docs", principal="research-agent", args={"q": i})
    return log


def _rewrite(path: Path, fn) -> None:
    lines = path.read_text().splitlines()
    fn(lines)
    path.write_text("\n".join(lines) + "\n")


def test_records_are_chained_and_sequenced(tmp_path):
    log = _log(tmp_path, 3)
    records = [json.loads(line) for line in log.path.read_text().splitlines()]
    assert [r["seq"] for r in records] == [1, 2, 3]
    assert records[0]["prev_hash"] == GENESIS
    assert all(records[i]["prev_hash"] == records[i - 1]["hash"] for i in range(1, 3))
    report = verify_chain(log.path)
    assert report.ok and report.records == 3 and report.head == Anchor(3, records[-1]["hash"])


def test_chain_continues_across_restarts(tmp_path):
    _log(tmp_path, 2)
    reopened = AuditLog(tmp_path / "audit.jsonl", fsync=False)
    rec = reopened.record(event="tool_call", decision="deny", tool="rag_answer")
    assert rec["seq"] == 3 and verify_chain(reopened.path).ok


def test_edited_record_is_detected(tmp_path):
    log = _log(tmp_path)

    def edit(lines):
        rec = json.loads(lines[2])
        rec["decision"] = "deny"
        lines[2] = json.dumps(rec)

    _rewrite(log.path, edit)
    report = verify_chain(log.path)
    assert not report.ok and report.broken_at == 3 and "modified" in report.reason


def test_edit_with_recomputed_hash_breaks_the_next_link(tmp_path):
    from mcp_server.audit import record_hash

    log = _log(tmp_path)

    def forge(lines):
        rec = json.loads(lines[1])
        rec.pop("hash")
        rec["principal"] = "someone-else"
        rec["hash"] = record_hash(rec)
        lines[1] = json.dumps(rec)

    _rewrite(log.path, forge)
    report = verify_chain(log.path)
    assert not report.ok and report.broken_at == 3 and "prev_hash" in report.reason


@pytest.mark.parametrize("mutation", ["delete", "reorder", "insert_copy", "garbage"])
def test_structural_tampering_is_detected(tmp_path, mutation):
    log = _log(tmp_path)

    def mutate(lines):
        if mutation == "delete":
            del lines[1]
        elif mutation == "reorder":
            lines[1], lines[2] = lines[2], lines[1]
        elif mutation == "insert_copy":
            lines.insert(2, lines[1])
        else:
            lines[3] = "{not json"

    _rewrite(log.path, mutate)
    assert not verify_chain(log.path).ok


def test_truncation_is_only_detectable_with_an_external_anchor(tmp_path):
    log = _log(tmp_path, 5)
    anchor = log.head()
    _rewrite(log.path, lambda lines: lines.__delitem__(slice(3, None)))  # drop the last two records
    assert verify_chain(log.path).ok  # a shorter chain is still a valid chain...
    report = verify_chain(log.path, anchor=anchor)
    assert not report.ok and "truncated" in report.reason  # ...but not against the stored head


def test_full_rewrite_is_detected_by_anchor(tmp_path):
    log = _log(tmp_path, 3)
    anchor = log.head()
    log.path.write_text("")
    for i in range(3):  # attacker rebuilds a perfectly valid chain with different content
        log.record(event="tool_call", decision="allow", tool="search_docs", args={"forged": i})
    assert verify_chain(log.path).ok
    report = verify_chain(log.path, anchor=anchor)
    assert not report.ok and "anchor" in report.reason


def test_arguments_are_stored_as_keyed_digest(tmp_path):
    keyed = AuditLog(tmp_path / "a.jsonl", hmac_key=b"k1", fsync=False)
    other = AuditLog(tmp_path / "b.jsonl", hmac_key=b"k2", fsync=False)
    r1 = keyed.record(event="tool_call", decision="allow", args={"query": "classified project name"})
    r2 = other.record(event="tool_call", decision="allow", args={"query": "classified project name"})
    assert "classified project name" not in keyed.path.read_text()
    assert r1["args_digest_alg"] == "hmac-sha256"
    assert r1["args_digest"] != r2["args_digest"]  # without the key a guess cannot be confirmed
    assert r1["args_digest"] == keyed.digest_args({"query": "classified project name"})  # with it, it can


def test_concurrent_writers_keep_one_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    writers = [AuditLog(path, fsync=False) for _ in range(4)]  # separate instances ~ separate processes

    def work(log: AuditLog) -> None:
        for i in range(50):
            log.record(event="tool_call", decision="allow", args={"i": i})

    threads = [threading.Thread(target=work, args=(w,)) for w in writers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    report = verify_chain(path)
    assert report.ok and report.records == 200


def test_tail_reads_from_the_end(tmp_path):
    log = _log(tmp_path, 30)
    assert [r["seq"] for r in log.tail(3)] == [28, 29, 30]
    assert log.tail(0) == []


def test_cli_exit_codes(tmp_path, capsys):
    log = _log(tmp_path, 4)
    assert audit_cli(["verify", str(log.path)]) == 0
    assert audit_cli(["head", str(log.path)]) == 0
    anchor_file = tmp_path / "anchor.json"
    anchor_file.write_text(capsys.readouterr().out.strip().splitlines()[-1])
    assert audit_cli(["verify", str(log.path), "--anchor", str(anchor_file)]) == 0

    _rewrite(log.path, lambda lines: lines.pop())
    assert audit_cli(["verify", str(log.path), "--anchor", str(anchor_file), "--json"]) == 1
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["ok"] is False and "truncated" in out["reason"]
    assert audit_cli(["verify", str(tmp_path / "missing.jsonl")]) == 2
