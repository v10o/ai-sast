from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from ai_sast import __version__
from ai_sast.config import LOCAL_HOSTS, Config
from ai_sast.custom_rules import DEFAULT_RULES_FILE
from ai_sast.llm import LLMError, LocalLLM
from ai_sast.models import SEVERITY_ORDER
from ai_sast.report import load_baseline, to_html, to_json, to_markdown, to_sarif, write_baseline
from ai_sast.scanner import ScanOptions, scan
from ai_sast.tokens import DEFAULT_TOKEN_LIMIT

DEFAULT_REPORT = "ai-sast-report.json"


class _Formatter(argparse.RawDescriptionHelpFormatter):
    """Keeps hand-wrapped descriptions/examples and gives option help a readable width."""

    def __init__(self, prog: str) -> None:
        super().__init__(prog, max_help_position=34, width=100)


def _examples(*lines: str) -> str:
    return "examples:\n" + "\n".join(f"  {line}" for line in lines)


ENVIRONMENT = """environment:
  AI_SAST_MODEL       default for --model
  AI_SAST_PROVIDER    default for --provider
  AI_SAST_BASE_URL    default for --base-url
  AI_SAST_API_KEY     bearer token for an OpenAI-compatible server that needs one
  AI_SAST_TOKEN_LIMIT default for --token-limit"""


def _int_at_least(minimum: int):
    """argparse type that rejects values below `minimum`, so -5 workers or a 0-token limit cannot slip
    through argparse's type check and silently change behaviour."""
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"expected a whole number, got {text!r}") from None
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be {minimum} or more, got {value}")
        return value
    return parse


def _fraction(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a number between 0 and 1, got {text!r}") from None
    if not 0 <= value <= 1:
        raise argparse.ArgumentTypeError(f"must be between 0 and 1, got {value}")
    return value


def _port(text: str) -> int:
    value = _int_at_least(1)(text)
    if value > 65535:
        raise argparse.ArgumentTypeError(f"must be 65535 or less, got {value}")
    return value


def _model_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("model")
    g.add_argument("--model", metavar="NAME",
                   help="model to use (default qwen2.5-coder:7b; env AI_SAST_MODEL)")
    g.add_argument("--provider", choices=["ollama", "openai"],
                   help="ollama native API (default), or openai for llama.cpp server, LM Studio, vLLM")
    g.add_argument("--base-url", metavar="URL",
                   help="server URL (default http://localhost:11434, or http://localhost:8080/v1 for openai)")
    g.add_argument("--num-ctx", type=_int_at_least(512), metavar="TOKENS", help="context window to request from Ollama (default 16384)")
    g.add_argument("--think", action="store_true",
                   help="let thinking models reason first: more accurate, several times slower")
    g.add_argument("--allow-remote", action="store_true",
                   help="allow a non-localhost --base-url (your code leaves this machine)")


def _scan_args(s: argparse.ArgumentParser) -> None:
    out = s.add_argument_group("output")
    out.add_argument("--format", choices=["md", "json", "sarif", "html", "pdf"], default="md",
                     help="report format (default md; use json for `ai-sast serve`, sarif for GitHub)")
    out.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the report to FILE instead of stdout")
    out.add_argument("--fail-on", choices=list(SEVERITY_ORDER), metavar="SEVERITY",
                     help="exit 1 if any finding is at or above SEVERITY (critical, high, medium, low, info)")
    out.add_argument("--include-false-positives", action="store_true",
                     help="also report rule hits the model rejected")
    out.add_argument("-v", "--verbose", action="store_true", help="print each model request as it runs")

    scope = s.add_argument_group("scope")
    scope.add_argument("--diff", metavar="REF", help="only report on lines changed since git REF (e.g. origin/main)")
    scope.add_argument("--baseline", type=Path, metavar="FILE", help="suppress findings whose fingerprints are in FILE")
    scope.add_argument("--write-baseline", action="store_true",
                       help="add all current findings to --baseline FILE and exit 0")
    scope.add_argument("--exclude", action="append", metavar="PATTERN", default=[],
                       help="leave files or folders out of the scan; give it once per pattern "
                            "(e.g. docs/examples/, fixtures, *.spec.ts)")

    ai = s.add_argument_group("analysis")
    ai.add_argument("--rules-only", action="store_true", help="no model at all: report raw rule hits")
    ai.add_argument("--no-triage", action="store_true", help="don't ask the model to confirm rule hits")
    ai.add_argument("--no-review", action="store_true", help="don't have the model read high-risk files directly")
    ai.add_argument("--max-review-files", type=_int_at_least(0), metavar="N", help="files the model reads directly (default 20)")
    ai.add_argument("--min-confidence", type=_fraction, metavar="0-1",
                    help="drop model findings below this confidence (default 0.5)")
    ai.add_argument("--workers", type=_int_at_least(1), metavar="N",
                    help="parallel model requests (default 1; match OLLAMA_NUM_PARALLEL)")
    ai.add_argument("--no-redact", action="store_true", help="send secrets to the model instead of <REDACTED>")
    ai.add_argument("--token-limit", type=_int_at_least(0), default=None, metavar="TOKENS",
                    help=f"stop when the scan has sent or received this many tokens "
                         f"(default {DEFAULT_TOKEN_LIMIT:,}; 0 disables)")
    ai.add_argument("--live-tokens", action="store_true",
                    help="show a live token counter in the terminal while the scan runs")
    ai.add_argument("--focus", metavar="TEXT",
                    help="only look for issues matching this description, e.g. \"SSRF and auth bypass\"")
    ai.add_argument("--focus-file", type=Path, metavar="FILE",
                    help="read the review focus from FILE (longer instructions)")
    ai.add_argument("--include-tests", action="store_true",
                    help="also report findings in test files (hidden by default: fixtures dominate)")
    ai.add_argument("--include-untriaged", action="store_true",
                    help="also report rule hits the model never checked (hidden by default)")

    rules = s.add_argument_group("rules")
    rules.add_argument("--rules", type=Path, metavar="FILE.md",
                       help="plain-English rules to enforce (default: ai-sast-rules.md in the scanned folder, if any)")
    rules.add_argument("--semgrep-config", metavar="CONFIG",
                       help="Semgrep rules: a .yml file, a folder, or a registry pack like p/react (default p/default)")
    rules.add_argument("--no-semgrep", action="store_true", help="skip Semgrep even if it is installed")
    _model_args(s)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-sast",
        formatter_class=_Formatter,
        description="Static application security testing with a local LLM.\n\n"
                    "Rules find candidate vulnerabilities, a model running on your machine confirms\n"
                    "or rejects each one, and also reads the riskiest files for bugs rules miss.",
        epilog=_examples(
            "ai-sast check --model qwen2.5-coder:7b       # is the model ready?",
            "ai-sast scan .                               # Markdown report to stdout",
            "ai-sast scan . --format json -o ai-sast-report.json",
            "ai-sast serve --open                         # view that report in a browser",
            "ai-sast help scan                            # all options for one command",
        ) + "\n\n" + ENVIRONMENT,
    )
    parser.add_argument("-V", "--version", action="version", version=f"ai-sast {__version__}")
    sub = parser.add_subparsers(dest="command", title="commands", metavar="COMMAND")

    s = sub.add_parser(
        "scan", help="scan a directory and print or save a report", formatter_class=_Formatter,
        description="Scan a directory for security vulnerabilities.",
        epilog=_examples(
            "ai-sast scan                                          # current directory, Markdown",
            "ai-sast scan src --model deepseek-v4.1-flash:cloud",
            "ai-sast scan . --format json -o ai-sast-report.json   # for ai-sast serve",
            "ai-sast scan . --format sarif -o results.sarif        # for GitHub code scanning",
            "ai-sast scan . --diff origin/main --fail-on high      # CI gate on a pull request",
            "ai-sast scan . --rules-only                           # fast, no model",
            "ai-sast scan . --focus \"SSRF and missing auth checks\"  # look only for these issues",
            "ai-sast scan . --rules team-rules.md                  # your rules, in plain English",
            "ai-sast scan . --semgrep-config rules/                # your own Semgrep rules",
        ) + "\n\nexit status: 0 ok, 1 findings at or above --fail-on, 2 error",
    )
    s.add_argument("path", type=Path, nargs="?", default=Path("."), help="directory to scan (default .)")
    _scan_args(s)

    w = sub.add_parser(
        "serve", help="show a saved JSON report in your browser", formatter_class=_Formatter,
        description="Serve a saved JSON report as a web page on localhost. Does not scan.\n"
                    "The page picks up a newer report file on refresh.",
        epilog=_examples(
            "ai-sast scan . --format json -o ai-sast-report.json",
            "ai-sast serve --open",
            "ai-sast serve reports/app.json --port 9000",
        ),
    )
    w.add_argument("report", type=Path, nargs="?", default=Path(DEFAULT_REPORT),
                   help=f"report written by `scan --format json` (default {DEFAULT_REPORT})")
    w.add_argument("--port", type=_port, metavar="N", help="port (default 8765, or a free one if 8765 is taken)")
    w.add_argument("--host", default="127.0.0.1", metavar="ADDR",
                   help="address to listen on (default 127.0.0.1, this machine only)")
    w.add_argument("--open", action="store_true", help="open the page in your default browser")

    c = sub.add_parser(
        "check", help="check that the model server is up and the model is available", formatter_class=_Formatter,
        description="Check that the model server is reachable and the model is available.",
        epilog=_examples("ai-sast check", "ai-sast check --model gemma4:e2b",
                         "ai-sast check --provider openai --base-url http://localhost:1234/v1 --model local"),
    )
    _model_args(c)

    r = sub.add_parser(
        "rules", help="write security rules in plain English", formatter_class=_Formatter,
        description="Write rules as plain English in a Markdown file; ai-sast turns each one into a Semgrep\n"
                    "rule with the model, tests it, and uses it in every scan. One `## Heading` per rule.",
        epilog=_examples(
            "ai-sast rules init                       # create ai-sast-rules.md with two examples",
            "ai-sast rules compile                    # translate it now and check the generated YAML",
            "ai-sast rules compile --force            # re-translate every rule",
            "ai-sast scan                             # uses ./ai-sast-rules.md automatically",
        ),
    )
    rsub = r.add_subparsers(dest="rules_command", title="actions", metavar="ACTION")
    ri = rsub.add_parser("init", help="create a starter rules file", formatter_class=_Formatter,
                         description="Create a starter plain-English rules file with two example rules.")
    ri.add_argument("file", type=Path, nargs="?", default=Path(DEFAULT_RULES_FILE),
                    help=f"file to create (default {DEFAULT_RULES_FILE})")
    rc = rsub.add_parser("compile", help="translate the rules to Semgrep YAML now", formatter_class=_Formatter,
                         description="Translate plain-English rules into Semgrep rules and test each one.\n"
                                     "Writes FILE.generated.yml next to the Markdown file.")
    rc.add_argument("file", type=Path, nargs="?", default=Path(DEFAULT_RULES_FILE),
                    help=f"rules file (default {DEFAULT_RULES_FILE})")
    rc.add_argument("--force", action="store_true", help="re-translate every rule, ignoring the saved YAML")
    _model_args(rc)

    h = sub.add_parser("help", help="show help for a command", formatter_class=_Formatter,
                       description="Show help for ai-sast or one of its commands.")
    h.add_argument("topic", nargs="?", choices=["scan", "serve", "check", "rules"], metavar="COMMAND",
                   help="scan, serve, check or rules")
    x = sub.add_parser(
        "rpc", help="NDJSON sidecar for the desktop app (internal)", formatter_class=_Formatter,
        description="NDJSON request/response sidecar for frontends (the desktop app speaks this on stdio).",
    )
    g = sub.add_parser(
        "gui", help="open the desktop app", formatter_class=_Formatter,
        description="Open the ai-sast desktop app (Electron, from the desktop/ folder of this repo,\n"
                    "or AI_SAST_GUI if it is installed elsewhere).",
    )
    g.add_argument("path", type=Path, nargs="?", help="folder to preselect for scanning")
    parser.set_defaults(_subparsers={"scan": s, "serve": w, "check": c, "rules": r})
    # Reject abbreviated long options: `--live-token` would otherwise silently match --live-tokens,
    # and a typo that happens to be a unique prefix would quietly change behaviour.
    for p in (parser, s, w, c, r, x, g, *(r.choices.values() if hasattr(r, "choices") and r.choices else [])):
        p.allow_abbrev = False
    return parser


def _config(args: argparse.Namespace) -> Config:
    get = lambda name: getattr(args, name, None)  # noqa: E731
    rules_only = get("rules_only")
    return Config.from_env(
        provider=get("provider"), base_url=get("base_url"), model=get("model"), num_ctx=get("num_ctx"),
        allow_remote=get("allow_remote") or None, think=get("think") or None,
        triage=False if (rules_only or get("no_triage")) else None,
        review=False if (rules_only or get("no_review")) else None,
        max_review_files=get("max_review_files"), min_confidence=get("min_confidence"),
        workers=get("workers"), use_semgrep=False if get("no_semgrep") else None,
        semgrep_config=get("semgrep_config"), redact=False if get("no_redact") else None,
        include_false_positives=get("include_false_positives") or None, verbose=get("verbose") or None,
    )


def resolve_token_limit(args: argparse.Namespace) -> int:
    """--token-limit wins, then AI_SAST_TOKEN_LIMIT, then the 1,000,000 default."""
    from_env = os.environ.get("AI_SAST_TOKEN_LIMIT")
    value = args.token_limit
    if value is None and from_env:
        try:
            parsed = int(from_env)
            if parsed < 0:
                raise ValueError
            value = parsed
        except ValueError:
            print(f"ai-sast: warning: ignoring AI_SAST_TOKEN_LIMIT={from_env!r} "
                  "(expected a whole number of 0 or more)", file=sys.stderr)
    return value if value is not None else DEFAULT_TOKEN_LIMIT


def resolve_focus(args: argparse.Namespace) -> str:
    """--focus TEXT, or the contents of --focus-file. Both together are combined."""
    parts = []
    inline = (getattr(args, "focus", None) or "").strip()
    if inline:
        parts.append(inline)
    path = getattr(args, "focus_file", None)
    if path:
        if not path.is_file():
            raise ValueError(f"focus file {path} not found")
        text = path.read_text().strip()
        if text:
            parts.append(text)
    return "\n\n".join(parts)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in (None, "help"):
        topic = getattr(args, "topic", None)
        (args._subparsers[topic] if topic else parser).print_help()
        return 0
    try:
        cfg = _config(args)
        if args.command == "rpc":
            from ai_sast.rpc import serve_forever
            return serve_forever()
        if args.command == "gui":
            return _gui(args)
        if args.command == "serve":
            return _serve(args)
        if args.command == "rules":
            return _rules(args, cfg)
        if args.command == "check" or cfg.uses_llm:
            cfg.check_locality()
            status = LocalLLM(cfg).check()
            print(f"ai-sast: {status}", file=sys.stderr)
        if args.command == "check":
            return 0

        opts = ScanOptions(diff_base=args.diff, baseline=args.baseline, rules_md=args.rules,
                           token_limit=resolve_token_limit(args), live_tokens=bool(getattr(args, "live_tokens", False)),
                           focus=resolve_focus(args), include_tests=bool(getattr(args, "include_tests", False)),
                           # --rules-only is defined as "report raw rule hits", so its untriaged
                           # findings are the result, not noise: keep them, or the flag and the
                           # documented `--rules-only --fail-on high` CI gate would report nothing.
                           include_untriaged=bool(getattr(args, "rules_only", False)
                                                  or getattr(args, "include_untriaged", False)),
                           exclude=list(getattr(args, "exclude", None) or []))
        result = scan(args.path, cfg, opts)
    except KeyboardInterrupt:
        print("\nai-sast: interrupted; nothing was written", file=sys.stderr)
        return 130
    except (ValueError, LLMError, OSError) as exc:
        print(f"ai-sast: error: {exc}", file=sys.stderr)
        return 2

    if args.write_baseline:
        if not args.baseline:
            print("ai-sast: error: --write-baseline needs --baseline PATH", file=sys.stderr)
            return 2
        write_baseline(args.baseline, result.findings, load_baseline(args.baseline))
        print(f"ai-sast: baselined {len(result.findings)} findings in {args.baseline}", file=sys.stderr)
        return 0

    if args.format == "pdf":
        return _write_pdf(args, result, to_html)

    if args.format == "json":
        report = to_json(result.findings, result.stats)
    elif args.format == "sarif":
        report = to_sarif(result.findings, cfg.model)
    elif args.format == "html":
        report = to_html(result.findings, result.stats)
    else:
        report = to_markdown(result.findings, result.stats)
    if args.output:
        args.output.write_text(report + "\n")
        print(f"ai-sast: wrote {len(result.findings)} findings to {args.output}", file=sys.stderr)
    else:
        print(report)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in result.findings):
            return 1
    return 0


def _gui(args: argparse.Namespace) -> int:
    """Launch the desktop app (desktop/ of this repo, or AI_SAST_GUI pointing at an install)."""
    import os
    import shutil
    import subprocess

    app_dir = Path(__file__).resolve().parents[2] / "desktop"
    override = os.environ.get("AI_SAST_GUI")
    target = args.path.resolve() if args.path else None
    # AI_SAST_GUI is a ready-made app: it just takes the folder to scan. The repo's desktop/ needs
    # the Electron binary, which takes the app folder first.
    if override:
        cmd = [override] + ([str(target)] if target else [])
    else:
        electron = app_dir / "node_modules" / ".bin" / "electron"
        exe = str(electron) if electron.is_file() else shutil.which("ai-sast-gui")
        if not exe:
            raise ValueError(
                "the desktop app is not set up. Install it first:\n"
                "  cd desktop && npm install\n"
                "or point AI_SAST_GUI at an installed copy")
        cmd = [exe, str(app_dir)] + ([str(target)] if target else [])
    try:
        proc = subprocess.run(cmd)
    except OSError as exc:
        raise ValueError(f"cannot start the desktop app: {exc}") from exc
    return proc.returncode


def _chrome_exe() -> str | None:
    """A Chromium/Chrome binary that can print HTML to PDF, if one is installed."""
    import shutil

    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
                 "microsoft-edge", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    # Playwright keeps its own copy, which is not on PATH.
    cache = Path.home() / ".cache" / "ms-playwright"
    if cache.is_dir():
        for candidate in sorted(cache.glob("chromium-*/chrome-linux/chrome"), reverse=True):
            if candidate.is_file():
                return str(candidate)
    return None


def _write_pdf(args: argparse.Namespace, result, to_html) -> int:
    """Write the report as PDF via headless Chromium; fall back to HTML if no browser is available."""
    import subprocess
    import tempfile

    html = to_html(result.findings, result.stats)
    out = args.output or Path("ai-sast-report.pdf")
    if out.suffix.lower() != ".pdf":
        out = out.with_suffix(".pdf")
    exe = _chrome_exe()
    if exe is None:
        fallback = out.with_suffix(".html")
        fallback.write_text(html)
        print(f"ai-sast: no Chrome/Chromium found to make a PDF; wrote {fallback} instead.\n"
              f"ai-sast: open it and use the browser's Print → Save as PDF, or install chromium.",
              file=sys.stderr)
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp, "report.html")
        src.write_text(html)
        cmd = [exe, "--headless", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer",
               f"--print-to-pdf={out}", f"file://{src}"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if not out.is_file():
        print(f"ai-sast: error: PDF generation failed: {proc.stderr[-500:]}", file=sys.stderr)
        return 2
    print(f"ai-sast: wrote {len(result.findings)} findings to {out} ({out.stat().st_size // 1024} KB)",
          file=sys.stderr)
    return 0


def _serve(args: argparse.Namespace) -> int:
    from ai_sast.server import ReportFile, serve

    if args.host not in LOCAL_HOSTS:
        print(f"ai-sast: warning: serving on {args.host}; anyone who can reach it can read your findings",
              file=sys.stderr)
    if not args.report.is_file():
        raise ValueError(f"no report at {args.report}. Create one first:\n"
                         f"  ai-sast scan PATH --format json -o {args.report}")
    serve(ReportFile(args.report), args.host, args.port, args.open)
    return 0


def _rules(args: argparse.Namespace, cfg: Config) -> int:
    from ai_sast import custom_rules
    from ai_sast.rules import semgrep_exe

    if args.rules_command == "init":
        if args.file.exists():
            raise ValueError(f"{args.file} already exists")
        args.file.write_text(custom_rules.TEMPLATE)
        print(f"ai-sast: created {args.file}. Edit it, then run `ai-sast rules compile` or just `ai-sast scan`.",
              file=sys.stderr)
        return 0
    if args.rules_command != "compile":
        args._subparsers["rules"].print_help()
        return 0

    if not args.file.is_file():
        raise ValueError(f"{args.file} not found. Create it with `ai-sast rules init`.")
    exe = semgrep_exe()
    if not exe:
        raise ValueError("Semgrep is needed to test the generated rules. Install it: uv tool install semgrep")
    cfg.check_locality()
    llm = LocalLLM(cfg)
    print(f"ai-sast: {llm.check()}", file=sys.stderr)
    out = custom_rules.compile_rules(args.file, llm, exe, force=args.force)
    return 0 if out else 1
