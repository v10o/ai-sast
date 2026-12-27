"""`ai-sast serve`: a read-only local web page that shows a saved JSON report. It never scans."""

from __future__ import annotations

import errno
import json
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from urllib.parse import urlparse

from pydantic import ValidationError

from ai_sast.config import LOCAL_HOSTS
from ai_sast.models import Finding
from ai_sast.report import to_html, to_json, to_markdown, to_sarif


class ReportFile:
    """A `scan --format json` report on disk, re-read whenever the file changes."""

    def __init__(self, path: Path):
        self.path = path.resolve()
        self.lock = threading.Lock()
        self.mtime: float | None = None
        self.findings: list[Finding] = []
        self.stats: dict = {}
        self.error = ""

    def refresh(self) -> None:
        with self.lock:
            try:
                mtime = self.path.stat().st_mtime
                if mtime == self.mtime:
                    return
                data = json.loads(self.path.read_text())
                findings = [Finding.model_validate(f) for f in data.get("findings", [])]
            except (OSError, ValueError, ValidationError) as exc:
                # Keep showing the last good report (e.g. while a scan is rewriting the file).
                self.error = f"cannot read {self.path}: {exc}"
                return
            self.findings, self.stats, self.mtime, self.error = findings, data.get("stats", {}), mtime, ""

    def snapshot(self) -> dict:
        self.refresh()
        with self.lock:
            return {
                "report": str(self.path),
                "target": self.stats.get("root", ""),
                "model": self.stats.get("model", ""),
                "error": self.error,
                "stats": self.stats,
                "findings": [f.model_dump() for f in self.findings],
            }


class Handler(BaseHTTPRequestHandler):
    server: "ReportServer"

    def log_message(self, fmt, *args):  # keep the terminal quiet
        pass

    def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _host_ok(self) -> bool:
        # Blocks DNS-rebinding: a hostile page that resolves its own name to 127.0.0.1 sends its own Host.
        if not self.server.local_only:
            return True
        host = urlparse(f"//{self.headers.get('Host', '')}").hostname or ""
        return host in LOCAL_HOSTS or host.endswith(".localhost")

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._send(HTTPStatus.FORBIDDEN, b"forbidden host", "text/plain")
        report = self.server.report
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            page = files("ai_sast").joinpath("web/index.html").read_bytes()
            return self._send(HTTPStatus.OK, page, "text/html; charset=utf-8")
        if path == "/api/report":
            return self._send(HTTPStatus.OK, json.dumps(report.snapshot()).encode(), "application/json")
        exports = {
            "/report.json": (lambda: to_json(report.findings, report.stats), "application/json"),
            "/report.sarif": (lambda: to_sarif(report.findings, report.stats.get("model", "")), "application/sarif+json"),
            "/report.md": (lambda: to_markdown(report.findings, report.stats), "text/markdown; charset=utf-8"),
            "/report.html": (lambda: to_html(report.findings, report.stats), "text/html; charset=utf-8"),
        }
        if path in exports:
            report.refresh()
            render, ctype = exports[path]
            name = f"ai-sast-report{Path(path).suffix}"
            return self._send(HTTPStatus.OK, render().encode(), ctype,
                              {"Content-Disposition": f'attachment; filename="{name}"'})
        self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")


class ReportServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], report: ReportFile):
        super().__init__(addr, Handler)
        self.report = report
        self.local_only = addr[0] in LOCAL_HOSTS


DEFAULT_PORT = 8765


def _bind(report: ReportFile, host: str, port: int | None) -> ReportServer:
    """Bind the requested port; with none requested, prefer DEFAULT_PORT and fall back to any free port."""
    try:
        return ReportServer((host, DEFAULT_PORT if port is None else port), report)
    except OSError as exc:
        if exc.errno != errno.EADDRINUSE:
            raise
        if port is not None:
            raise ValueError(f"port {port} is already in use; pick another with --port, "
                             "or leave --port out to use a free one") from exc
    print(f"ai-sast: port {DEFAULT_PORT} is in use, using a free port instead", file=sys.stderr)
    return ReportServer((host, 0), report)


def serve(report: ReportFile, host: str, port: int | None, open_browser: bool) -> None:
    report.refresh()
    if report.error:
        raise ValueError(report.error)
    httpd = _bind(report, host, port)
    url = f"http://{'localhost' if host in LOCAL_HOSTS else host}:{httpd.server_port}/"
    print(f"ai-sast: serving {report.path} ({len(report.findings)} findings) at {url}  (Ctrl+C to stop)",
          file=sys.stderr)
    if open_browser:
        import webbrowser

        threading.Timer(0.5, webbrowser.open, (url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
