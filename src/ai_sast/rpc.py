"""NDJSON request/response sidecar for frontends (the desktop app talks to this over stdio).

One JSON object per line on stdin; replies on stdout as one JSON object per line:

    -> {"id": 1, "cmd": "scan", "params": {"path": "/my/app", "config": {...}, "options": {...}}}}
    <- {"id": 1, "event": "status", "message": "..."}          # zero or more, while the command runs
    <- {"id": 1, "event": "result", "result": {...}}           # exactly one per request, or "error"

Commands: check, scan, cancel, rules-init, rules-read, rules-write, rules-compile, render,
baseline-write, render-page, serve-report.
`cancel` interrupts a running scan the way Ctrl+C does on the CLI (graceful stop, no partial
report) and answers immediately with its own id.

Failure contract matches the CLI: one bad request never ends the loop and never writes a
traceback — the error comes back as {"event": "error", "error": "..."} and the next request runs.
Privacy contract is unchanged: scans go through the same redact()/check_locality() paths as the
CLI, and this channel is stdio — nothing listens on a socket.
"""

from __future__ import annotations

import json
import queue
import signal
import sys
import threading
import time
from dataclasses import fields
from pathlib import Path

from ai_sast.config import Config
from ai_sast.models import Finding
from ai_sast.report import to_html, to_json, to_markdown, to_sarif
from ai_sast.scanner import ScanOptions, scan

_COMMANDS = {}


def command(name):
    def register(fn):
        _COMMANDS[name] = fn
        return fn
    return register


def _config(params: dict) -> Config:
    allowed = {f.name for f in fields(Config)}
    overrides = {k: v for k, v in (params or {}).items() if k in allowed and v is not None}
    return Config.from_env(**overrides)


def _options(params: dict) -> ScanOptions:
    p = dict(params or {})
    for key in ("baseline", "rules_md"):
        if p.get(key):
            p[key] = Path(p[key])
    # --focus-file resolves like cli.resolve_focus: inline text plus the file's contents.
    parts = []
    if (p.get("focus") or "").strip():
        parts.append(p["focus"].strip())
    if p.get("focus_file"):
        focus_path = Path(p["focus_file"])
        if not focus_path.is_file():
            raise ValueError(f"focus file {focus_path} not found")
        text = focus_path.read_text().strip()
        if text:
            parts.append(text)
    p["focus"] = "\n\n".join(parts)
    p.pop("focus_file", None)
    allowed = {f.name for f in fields(ScanOptions)} - {"on_event"}
    return ScanOptions(**{k: v for k, v in p.items() if k in allowed})


def _rule_status(md: Path) -> list[dict]:
    """Per-rule compile state read back from the generated YAML: ready, failed (with why), or pending."""
    from ai_sast import custom_rules

    rules = custom_rules.parse_markdown(md.read_text()) if md.is_file() else []
    out = custom_rules.generated_path(md)
    text = out.read_text() if out.is_file() else ""
    skipped: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("# not translated: "):
            rest = line[len("# not translated: "):]
            for r in rules:
                if rest.startswith(f"{r.title}: "):
                    skipped[r.title] = rest[len(r.title) + 2:]
    status = []
    for r in rules:
        if r.title in skipped:
            status.append({"title": r.title, "state": "failed", "error": skipped[r.title]})
        elif f"# >>> {r.source_hash}" in text:
            status.append({"title": r.title, "state": "ready"})
        else:
            status.append({"title": r.title, "state": "pending"})
    return status


@command("check")
def _check(params: dict, emit) -> dict:
    from ai_sast.llm import LocalLLM

    cfg = _config(params)
    cfg.check_locality()
    status = LocalLLM(cfg).check()
    emit(event="status", message=status)
    return {"status": status}


@command("scan")
def _scan(params: dict, emit) -> dict:
    cfg = _config(params.get("config") or {})
    opts = _options(params.get("options") or {})
    if cfg.uses_llm:
        cfg.check_locality()
    if not params.get("path"):
        raise ValueError("scan needs params.path")
    opts.on_event = lambda ev: emit(**ev)
    result = scan(Path(params["path"]), cfg, opts)
    return {"findings": [f.model_dump() for f in result.findings], "stats": result.stats}


@command("rules-init")
def _rules_init(params: dict, emit) -> dict:
    from ai_sast import custom_rules

    file = Path(params.get("file") or custom_rules.DEFAULT_RULES_FILE)
    if file.exists():
        raise ValueError(f"{file} already exists")
    file.write_text(custom_rules.TEMPLATE)
    return {"file": str(file), "text": custom_rules.TEMPLATE, "status": _rule_status(file)}


@command("rules-read")
def _rules_read(params: dict, emit) -> dict:
    from ai_sast import custom_rules

    file = Path(params.get("file") or custom_rules.DEFAULT_RULES_FILE)
    if not file.is_file():
        raise ValueError(f"{file} not found")
    generated = custom_rules.generated_path(file)
    return {
        "file": str(file),
        "text": file.read_text(),
        "generated": generated.read_text() if generated.is_file() else "",
        "status": _rule_status(file),
    }


@command("rules-write")
def _rules_write(params: dict, emit) -> dict:
    from ai_sast import custom_rules

    file = Path(params.get("file") or custom_rules.DEFAULT_RULES_FILE)
    file.write_text(params.get("text") or "")
    rules = custom_rules.parse_markdown(params.get("text") or "")
    return {"file": str(file), "rules": len(rules), "status": _rule_status(file)}


@command("rules-compile")
def _rules_compile(params: dict, emit) -> dict:
    from ai_sast import custom_rules
    from ai_sast.llm import LocalLLM
    from ai_sast.rules import semgrep_exe

    file = Path(params.get("file") or custom_rules.DEFAULT_RULES_FILE)
    if not file.is_file():
        raise ValueError(f"{file} not found")
    exe = semgrep_exe()
    if not exe:
        raise ValueError("Semgrep is needed to test the generated rules. Install it: uv tool install semgrep")
    cfg = _config(params)
    cfg.check_locality()
    llm = LocalLLM(cfg)
    emit(event="status", message=llm.check())
    out = custom_rules.compile_rules(file, llm, exe, force=bool(params.get("force")),
                                     log=lambda msg: emit(event="status", message=msg))
    return {"output": str(out) if out else None, "status": _rule_status(file)}


@command("render")
def _render(params: dict, emit) -> dict:
    findings = [Finding.model_validate(f) for f in params.get("findings") or []]
    stats = {"model": "", "files": 0, "files_with_findings": 0, "candidates": 0, "reviewed": 0,
             "seconds": 0.0, **(params.get("stats") or {})}
    fmt = params.get("format") or "md"
    path = Path(params["path"]) if params.get("path") else None

    if fmt == "pdf":
        return {"path": _render_pdf(findings, stats, path)}
    if fmt == "sarif":
        text = to_sarif(findings, stats.get("model", ""))
    elif fmt == "json":
        text = to_json(findings, stats)
    elif fmt == "html":
        text = to_html(findings, stats)
    else:
        text = to_markdown(findings, stats)
    if path:
        path.write_text(text + "\n")
        return {"path": str(path)}
    return {"text": text}


def _render_pdf(findings: list[Finding], stats: dict, path: Path | None) -> str:
    """Same PDF pipeline as the CLI: headless Chromium prints the HTML report, HTML fallback if none."""
    import subprocess
    import tempfile

    from ai_sast import cli

    html = to_html(findings, stats)
    out = path or Path("ai-sast-report.pdf")
    if out.suffix.lower() != ".pdf":
        out = out.with_suffix(".pdf")
    exe = cli._chrome_exe()
    if exe is None:
        fallback = out.with_suffix(".html")
        fallback.write_text(html)
        return str(fallback)
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp, "report.html")
        src.write_text(html)
        cmd = [exe, "--headless", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer",
               f"--print-to-pdf={out}", f"file://{src}"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if not out.is_file():
        raise ValueError(f"PDF generation failed: {proc.stderr[-500:]}")
    return str(out)


@command("baseline-write")
def _baseline_write(params: dict, emit) -> dict:
    from ai_sast.report import load_baseline, write_baseline

    if not params.get("path"):
        raise ValueError("baseline-write needs params.path")
    file = Path(params["path"])
    findings = [Finding.model_validate(f) for f in params.get("findings") or []]
    existing = load_baseline(file)
    new = [f for f in findings if f.fingerprint not in existing]
    write_baseline(file, new, existing)
    return {"path": str(file), "added": len(new), "total": len(existing) + len(new)}


@command("render-page")
def _render_page(params: dict, emit) -> dict:
    """The report page's HTML, so frontends can show the exact same report UI embedded."""
    from importlib.resources import files

    return {"text": files("ai_sast").joinpath("web/index.html").read_text(encoding="utf-8")}


@command("serve-report")
def _serve_report(params: dict, emit) -> dict:
    """Serve a saved JSON report with the existing read-only localhost server (no scanning over HTTP)
    and return its URL, so frontends can embed the report page in a webview."""
    import threading

    from ai_sast.server import DEFAULT_PORT, ReportFile, ReportServer

    if not params.get("path"):
        raise ValueError("serve-report needs params.path")
    report = ReportFile(Path(params["path"]))
    report.refresh()
    if report.error:
        raise ValueError(report.error)
    port = params.get("port")
    try:
        httpd = ReportServer(("127.0.0.1", port or DEFAULT_PORT), report)
    except OSError:
        httpd = ReportServer(("127.0.0.1", 0), report)  # requested port taken: any free one
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    _SERVERS.append(httpd)  # keep alive for the sidecar's lifetime
    return {"url": f"http://localhost:{httpd.server_port}/", "findings": len(report.findings)}


_SERVERS: list = []


class Rpc:
    """Dispatch loop. One bad request answers with an error event; the loop never exits.

    Requests run on the main thread so a `cancel` SIGINT lands exactly where Ctrl+C would on the
    CLI (the scan's own KeyboardInterrupt path). stdin is read on a side thread so `cancel` is
    served while a scan is in flight; every other request waits its turn.
    """

    def __init__(self, stdin=None, stdout=None):
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self._write_lock = threading.Lock()
        self._scanning = False

    def _write(self, obj: dict) -> None:
        with self._write_lock:
            self.stdout.write(json.dumps(obj) + "\n")
            self.stdout.flush()

    def _emit(self, id, **fields) -> None:
        self._write({"id": id, **fields})

    def run(self) -> None:
        # Ctrl+C during a scan must not tear the sidecar down: the scan answers its own request
        # with an interrupted result and the loop keeps serving the next request. (Handler
        # registration needs the main thread; tests may run the loop on a side thread.)
        try:
            signal.signal(signal.SIGINT, self._on_interrupt)
        except ValueError:
            pass
        requests: queue.Queue = queue.Queue()
        threading.Thread(target=self._read_loop, args=(requests,), daemon=True).start()
        while True:
            req = requests.get()
            if req is None:  # stdin closed
                return
            id, name, params = req
            self._scanning = name == "scan"
            try:
                self._run(id, name, params)
            finally:
                self._scanning = False

    def _read_loop(self, requests: queue.Queue) -> None:
        for line in self.stdin:
            line = line.strip()
            if not line:
                continue
            id = None
            try:
                req = json.loads(line)
                id = req.get("id")
                name = req.get("cmd")
                params = req.get("params") or {}
                if name not in _COMMANDS and name != "cancel":
                    raise ValueError(f"unknown command {name!r} (known: cancel, {', '.join(sorted(_COMMANDS))})")
            except (ValueError, TypeError) as exc:
                self._write({"id": id, "event": "error", "error": f"bad request: {exc}"})
                continue
            if name == "cancel":
                self._cancel(id)  # straight from the reader: a scan on the main thread must not block it
            else:
                requests.put((id, name, params))
        requests.put(None)

    def _run(self, id, name: str, params: dict) -> None:
        try:
            result = _COMMANDS[name](params, lambda **ev: self._emit(id, **ev))
            self._emit(id, event="result", result=result)
        except KeyboardInterrupt:
            self._emit(id, event="interrupted", error="cancelled; nothing was written")
        except Exception as exc:  # noqa: BLE001 - degrade, never crash the loop
            self._emit(id, event="error", error=str(exc))

    def _cancel(self, id) -> None:
        # The cancel line can beat the scan by a few microseconds (reader thread vs main loop),
        # so give the scan a moment to start before declaring there is nothing to cancel.
        deadline = time.monotonic() + 5
        while not self._scanning and time.monotonic() < deadline:
            time.sleep(0.01)
        if self._scanning:
            # SIGINT to the process: delivered to the main thread, where the scan's KeyboardInterrupt
            # handler aborts in-flight requests and unwinds without writing anything.
            signal.raise_signal(signal.SIGINT)
            self._emit(id, event="result", result={"status": "cancelling"})
        else:
            self._emit(id, event="error", error="no scan is running")

    def _on_interrupt(self, signum, frame) -> None:
        if self._scanning:
            raise KeyboardInterrupt  # the scan's own handler does the graceful shutdown
        # Outside a scan (e.g. a stray terminal Ctrl+C), stay alive; nothing to cancel.


def serve_forever() -> int:
    Rpc().run()
    return 0
