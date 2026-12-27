"""Tests for the NDJSON RPC sidecar (src/ai_sast/rpc.py) the desktop app talks to.

Everything runs in-process with the same fake-model pattern as test_scanner.py: the `scan`
command builds its own LocalLLM, so those tests use commands that need no model (render,
render-page, rules-*) or drive Rpc with a monkeypatched scan. Cancellation is a real subprocess
with SIGINT — the only honest way to test a signal path (same reason as the CLI's SIGINT test).
"""

from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ai_sast import custom_rules, rpc
from ai_sast.rpc import Rpc

SAMPLES = Path(__file__).parent.parent / "samples" / "vulnerable"


def drive(lines: list[str]) -> list[dict]:
    """Feed requests through a whole Rpc loop and collect every reply object."""
    out = io.StringIO()
    r = Rpc(stdin=io.StringIO("\n".join(lines) + "\n"), stdout=out)
    t = threading.Thread(target=r.run, daemon=True)
    t.start()
    t.join(timeout=30)
    assert not t.is_alive(), "rpc loop did not finish after stdin closed"
    return [json.loads(line) for line in out.getvalue().splitlines()]


def request(cmd: str, id=1, **params) -> str:
    return json.dumps({"id": id, "cmd": cmd, "params": params})


def test_render_formats_and_save(tmp_path):
    findings = [{"rule_id": "r", "title": "t", "severity": "high", "confidence": 0.9, "cwe": "CWE-89",
                 "file": "a.py", "start_line": 1, "end_line": 1, "explanation": "e", "data_flow": "",
                 "fix": "f", "source": "rule · r", "verdict": "true_positive"}]
    stats = {"model": "m", "files": 3, "files_with_findings": 1, "candidates": 2, "reviewed": 0, "seconds": 1}
    replies = drive([request("render", format="md", findings=findings, stats=stats),
                     request("render", id=2, format="sarif", findings=findings, stats=stats),
                     request("render", id=3, format="json", findings=findings, stats=stats)])
    assert all(r["event"] == "result" for r in replies)
    assert "AI SAST report" in replies[0]["result"]["text"]
    assert json.loads(replies[1]["result"]["text"])["runs"][0]["results"]
    assert json.loads(replies[2]["result"]["text"])["findings"]

    out = tmp_path / "r.md"
    (r,) = drive([request("render", format="md", findings=findings, stats=stats, path=str(out))])
    assert r["result"]["path"] == str(out) and out.is_file()


def test_render_markdown_tolerates_partial_stats():
    # The GUI may render a report whose stats came from JSON round-tripping; no key may crash it.
    (r,) = drive([request("render", format="md", findings=[], stats={"model": "m"})])
    assert r["event"] == "result" and "AI SAST report" in r["result"]["text"]


def test_render_page_serves_the_embedded_report_ui():
    (r,) = drive([request("render-page")])
    text = r["result"]["text"]
    assert "<script>" in text and "ai-sast report" in text


def test_rules_init_read_write_and_status(tmp_path):
    md = tmp_path / "ai-sast-rules.md"
    (init,) = drive([request("rules-init", file=str(md))])
    assert init["result"]["file"] == str(md) and md.is_file()
    assert [s["state"] for s in init["result"]["status"]] == ["pending", "pending"]

    text = md.read_text() + "\n## Flag dangerous eval\neval(user_input)\n"
    (written,) = drive([request("rules-write", id=2, file=str(md), text=text)])
    assert written["result"]["rules"] == 3

    # Simulate a completed translation: the generated YAML carries the rule's hash block.
    rule = custom_rules.parse_markdown(text)[-1]
    custom_rules.generated_path(md).write_text(
        "rules:\n" + custom_rules._wrap(rule, "  - id: x") + "\n")
    (read,) = drive([request("rules-read", id=3, file=str(md))])
    assert read["result"]["generated"]
    states = {s["title"]: s["state"] for s in read["result"]["status"]}
    assert states[rule.title] == "ready"
    assert len(states) == 3 and set(states.values()) == {"ready", "pending"}


def test_baseline_write_merges(tmp_path):
    from ai_sast.models import Finding

    f = Finding(rule_id="r", title="t", severity="high", confidence=0.9, cwe="", file="a.py",
                start_line=1, end_line=1, explanation="e", source="r", verdict="true_positive",
                fingerprint="abc")
    path = tmp_path / "baseline.json"
    (first,) = drive([request("baseline-write", path=str(path), findings=[f.model_dump()])])
    (second,) = drive([request("baseline-write", id=2, path=str(path), findings=[f.model_dump()])])
    assert first["result"]["total"] == 1
    assert second["result"]["total"] == 1  # fingerprints merge, no duplicates
    assert json.loads(path.read_text())["fingerprints"] == ["abc"]


def test_serve_report_embeds_the_read_only_server(tmp_path):
    import urllib.request

    (rendered,) = drive([request("render", format="json", findings=[],
                                 stats={"model": "m", "files": 1, "files_with_findings": 0,
                                        "candidates": 0, "reviewed": 0, "seconds": 1})])
    path = tmp_path / "ai-sast-report.json"
    path.write_text(rendered["result"]["text"])
    res = rpc._COMMANDS["serve-report"]({"path": str(path)}, lambda **e: None)
    try:
        body = urllib.request.urlopen(res["url"] + "api/report").read().decode()
        assert json.loads(body)["model"] == "m"
    finally:
        for httpd in rpc._SERVERS:
            httpd.shutdown()
            httpd.server_close()
        rpc._SERVERS.clear()


def test_bad_requests_answer_errors_and_the_loop_survives():
    replies = drive(["not json", request("nope", id=2),
                     request("render-page", id=3, format="md")])
    assert replies[0]["event"] == "error"
    assert replies[1]["event"] == "error" and "unknown command" in replies[1]["error"]
    assert replies[2]["event"] == "result"  # the loop kept serving after both errors


def test_command_errors_come_back_as_error_events(tmp_path):
    (r,) = drive([request("rules-read", file=str(tmp_path / "missing.md"))])
    assert r["event"] == "error" and "not found" in r["error"]


def test_cancel_without_scan_is_an_error():
    (r,) = drive([request("cancel")])
    assert r["event"] == "error" and "no scan" in r["error"]


def test_cancel_interrupts_a_running_scan(tmp_path):
    """Real subprocess + real SIGINT: cancel must stop a scan the way Ctrl+C does (no result)."""
    import socket

    def free_port() -> int:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Slow(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            time.sleep(8)  # outlives the cancel below
            try:
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")
            except (BrokenPipeError, ConnectionResetError):
                pass  # the scanner was cancelled mid-request; its socket is gone

    srv = HTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    scan = json.dumps({
        "id": 1, "cmd": "scan", "params": {
            "path": str(SAMPLES),
            "config": {"provider": "openai", "base_url": f"http://127.0.0.1:{srv.server_port}/v1",
                       "model": "fake", "workers": 2, "use_semgrep": False},
            "options": {"token_limit": 0},
        }})
    proc = subprocess.Popen(
        [sys.executable, "-c", "import sys; from ai_sast.cli import main; sys.exit(main(sys.argv[1:]))", "rpc"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=str(Path(__file__).parent.parent), env=dict(os.environ, AI_SAST_API_KEY="k"))
    try:
        proc.stdin.write(scan + "\n")
        proc.stdin.write(request("cancel", id=2) + "\n")
        proc.stdin.flush()
        # Cancel itself delivers the SIGINT once the scan is running; EOF then ends the loop.
        out, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
        srv.shutdown()
        srv.server_close()
    assert proc.returncode == 0  # the sidecar survives the interrupt: one cancelled scan, loop fine
    replies = [json.loads(line) for line in out.splitlines()]
    by_id = {r["id"]: r for r in replies}
    assert by_id[2]["event"] == "result"  # cancel was served while the scan was running
    assert by_id[1]["event"] == "interrupted"
    assert "Traceback" not in err
