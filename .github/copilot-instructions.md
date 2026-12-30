# Copilot instructions for ai-sast

ai-sast is a local-LLM static security scanner (Python, `uv`). It finds candidate vulnerabilities with
rules, asks a local model (Ollama / OpenAI-compatible) to confirm them, and has the model read risky
files to catch bugs rules can't express. Reports go to the terminal, files (MD/JSON/SARIF), or a local
web page.

## Commands

Always run through `uv` (manages the venv and the `ai-sast` entry point):

CI (`.github/workflows/`): `ci.yml` runs the test suite on Python 3.11 and 3.13 and smoke-tests the
Docker image on pull requests; `docker.yml` publishes it to `ghcr.io/<owner>/ai-sast`. Neither uses a
real model. `.github/actions/scan` is the composite action other repositories use to run a scan in
the published image. The image has no model server: with the `ollama-api-key` input the scan reaches a
model through Ollama's hosted API, so the scanned code goes to Ollama's servers. That key is a
secret of the repository that calls the action; this repository holds none, and its workflows never
use a model.

```bash
uv sync                                                        # install dependencies
uv run pytest                                                  # full test suite
uv run pytest tests/test_scanner.py                            # one file
uv run pytest tests/test_scanner.py::test_rules_find_expected_sinks   # one test
uv run ai-sast scan samples/vulnerable --rules-only --no-semgrep      # smoke-test the scanner quickly
cd desktop && npm install                                      # one-time: Electron for the desktop app
uv run ai-sast gui                                             # run the desktop app from this repo
docker build -t ai-sast .                                     # CLI image for CI/CD (code mounted at /src)
```

Token accounting (`src/ai_sast/tokens.py`): `TokenMeter` counts prompt/completion tokens from server
usage (`prompt_eval_count`/`eval_count` for Ollama, `usage.*` for OpenAI-compatible), estimates at
`CHARS_PER_TOKEN` when a server reports none, and its summary lands in `stats["tokens"]` of every
report. `--token-limit` (default 1,000,000, 0 = unlimited) makes `reserve()` return False before a
request that would exceed the budget; triage/review then degrade (skipped candidates/chunks,
`limit_reached` + `deferred` in stats) instead of failing. `MeteredLLM` wraps any injected
`JSONModel` so fakes count too; `LocalLLM` meters itself.

There is no linter or formatter configured.

Testing notes:
- Tests never call a real model: they inject fakes implementing the `JSONModel` protocol
  (`complete(system, user, schema) -> BaseModel`) into `scan(...)` / `compile_rules(...)`.
- CLI tests call `main([...])` in-process and assert on the return code and `capsys` stderr; only the
  SIGINT test and the rpc `cancel` test spawn a real subprocess (with a slow fake HTTP model server)
  because signals can't be tested in-process.
- `tests/test_rpc.py` drives the sidecar's `Rpc` loop in-process over `io.StringIO`s (monkeypatching
  is unnecessary for model-free commands like `render`, `rules-*`, `baseline-write`).
- The report page's JS is tested without a browser: `tests/page_harness.js` runs the inline `<script>`
  of `web/index.html` under node with a stub DOM (`needs_node` marker skips these when node is
  missing). Scenarios print `RESULT <json>`; a thrown error prints `PAGE_ERROR` and fails the test.
  Keep `web/index.html` free of external assets and DOM APIs the harness doesn't stub, or extend the
  stub.
- Tests that need Semgrep are skipped when `semgrep_exe()` returns `None`. Install it with
  `uv tool install semgrep` if the plain-English-rules tests should actually run.
- `samples/vulnerable/` is intentionally insecure (real bugs + deliberate false alarms) and is the
  fixture for most tests. Never "fix" or deploy it.
- If you change anything in the scan pipeline, run the suite from inside this repo with `uv run`
  — the system-wide `ai-sast` may be a different installed copy.
- Git repo history is empty (no commits yet), so `--diff` and baselines against refs won't work here;
  tests create their own throwaway git repos under `tmp_path` when they need diff mode.

## Architecture

Pipeline (all driven by `scan()` in `src/ai_sast/scanner.py`):

1. **Discovery** (`discovery.py`) — lists files via `git ls-files` (walk fallback outside git), skips
   deps/build/generated files, reads each into a `SourceFile` with language + optional
   `changed_lines` when `--diff REF` is given.
2. **Candidate generation** (`rules.py`) — fast, high-recall, *low precision*:
   `BUILTIN_RULES` are line regexes run inline, plus Semgrep subprocess (if installed) for built-in and
   generated configs. `CUSTOM_ID_PREFIX = "ai-sast-custom-"` marks rules generated from plain English.
3. **Custom rules** (`custom_rules.py`) — team rules written as `## Heading` sections in
   `ai-sast-rules.md`; each is translated by the model into Semgrep YAML, tested against its own
   example (`_check`), retried 3x, then cached in `ai-sast-rules.generated.yml`. Caching is keyed by a
   hash of rule text (`source_hash`, includes `TRANSLATOR_VERSION`); bump `TRANSLATOR_VERSION` when the
   prompt or YAML shape changes. Generated YAML block structure is built by `to_yaml` (model only fills
   the `SemgrepDraft`), so YAML is never model-authored.
4. **LLM stages** (`analyze.py`) — two independent stages, run in parallel threads (`--workers`):
   *triage* (per candidate, with code snippet from `context.py`) and *review* (riskiest files, scored by
   `RISKY_PATH`/`RISKY_CONTENT`, chunked with overlap by `chunks()`). `review()` also takes a `focus`
   string (`--focus` / `--focus-file`, resolved in `cli.resolve_focus`) that narrows the review prompt
   via `prompts.FOCUS`; it is echoed to stderr and stored in `stats["focus"]` so reports record it.
   Focus affects only the review stage, never rule generation or triage.
5. **Finalize** (`report.py`) — `finalize()` drops model-rejected findings, drops below
   `--min-confidence`, hides test-code and untriaged findings by default (both counted in stats as
   `hidden_in_tests` / `hidden_untriaged`; `--rules-only` keeps untriaged because that is its output),
   computes stable fingerprints (keyed on code text, not line numbers — keep stable
   for baselines), deduplicates overlapping findings, sorts by severity. Formats: `to_json`,
   `to_sarif`, `to_markdown`; `server.py` serves saved JSON reports read-only on localhost.

**Desktop app + sidecar** (layered on the pipeline, never replacing it):

- `src/ai_sast/rpc.py` is an NDJSON-over-stdio protocol (one JSON request per line, streamed
  `event` replies, exactly one `result`/`error`/`interrupted` per request). Commands: `check`,
  `scan`, `cancel`, `rules-init`/`rules-read`/`rules-write`/`rules-compile`, `render`,
  `baseline-write`, `render-page`, `serve-report`. `ai-sast rpc` runs it (hidden subcommand);
  `ai-sast gui` launches the Electron app in `desktop/`.
- `cancel` raises SIGINT to the process so a scan unwinds through the CLI's own KeyboardInterrupt
  path (graceful stop, no partial report) — don't replace this with a flag-checking loop.
  Scans run on the Rpc main thread and stdin is read on a side thread so `cancel` is served
  mid-scan; `ScanOptions.on_event` + `analyze`'s `on_progress`/`warn` callbacks feed live
  `status`/`progress`/`tokens` events (a failing listener must never crash the scan).
- `desktop/` (Electron, plain JS): `main.js` spawns the sidecar and relays lines to the renderer
  via `rpc-event` IPC; `renderer/` maps every CLI option group to a form field (the mapping table
  lives in `renderer/index.html`; keep it at CLI parity). The Results view is a native table/detail
  (the approved enterprise design); "Open in browser" uses `serve-report` + `openExternal` to show
  the full `web/index.html` report.
- The sidecar adds **no new network surface**: stdio only; `serve-report` reuses `server.py`
  unchanged (`/api/scan` still 501), and scan requests still pass `check_locality()` + `redact()`.
  During a scan the sidecar streams `progress`, `tokens`, `finding` and `review_queue` events so the
  desktop progress screen can show live findings/severity and the selected review files.
  `tests/test_rpc.py` covers the protocol (dispatch, error isolation, rules status, baselines,
  render, and a real-subprocess SIGINT cancel test).

Formats (`report.py`): `to_json`, `to_sarif`, `to_markdown`, `to_html` (self-contained, escaped,
print-ready; the source for `--format pdf`, which prints it through headless Chrome/Chromium via
`cli._write_pdf` and falls back to `.html` when no browser is installed).

Key data model (`models.py`): `Candidate` (rule lead) → `Finding` (triaged result with
`source` = engine name or `llm-review`, `verdict`, `fingerprint`). Model response schemas
(`TriageResult`, `ReviewResult`, `SemgrepDraft`) are pydantic `Lenient` subclasses — their
`_normalize` accepts the near-misses small models emit (worded confidence, `line` for `start_line`).

The LLM contract is `llm.JSONModel` (protocol): `complete(system, user, schema) -> BaseModel`.
`LocalLLM` implements it for Ollama's native API and any OpenAI-compatible server; schema is sent as
grammar-constrained `format` (Ollama) or `json_schema` response format (openai-compatible), plus
repeated inline in the prompt, with one JSON-repair retry. Prompts live in `prompts.py`.

## Conventions and constraints

- **Privacy guarantees are architectural, don't weaken them.**
  - `Config.check_locality()` rejects non-localhost `base_url` unless `--allow-remote`; code sent to
    the model is redacted first (`redact.py` replaces secrets with `<REDACTED>`) unless `--no-redact`.
    Any new path that sends code to the model must go through `redact` (see `analyze.py`) — including
    every rpc sidecar command.
  - The web report (`server.py`) is localhost-only, read-only, and loads nothing from the internet;
    `/api/scan` must keep returning 501 (no way to trigger work over HTTP). The desktop app's
    `serve-report` command is the same server instance; the app itself must stay stdio-only.
- **Failures degrade, never crash the scan**: triage/error on a candidate → `untriaged` finding;
  review error → skip the chunk; Semgrep failure → warning + no candidates. Keep this pattern in new
  stages.
- **CLI behavior contract**: exit codes `0` ok, `1` findings at/above `--fail-on`, `2` error, `130` on
  SIGINT (graceful message, no traceback, no partial report written). Status messages go to stderr
  (prefix `ai-sast:`), the report itself to stdout/file. New options must be documented in the README
  command reference, help epilog examples, and the environment-variable table if they map to
  `AI_SAST_*`.
- **argparse is deliberately strict** (`cli.py`): `allow_abbrev = False` (no prefix abbreviations) and
  range checks via custom types (`_int_at_least`, `_fraction`, `_port` in `cli.py`) because argparse
  checks types but not ranges — a negative `--workers` used to be accepted silently. Numeric options
  need both; there are tests for out-of-range and abbreviated arguments.
- No logging framework — `print(..., file=sys.stderr)` for status/warnings, verbose step logs only when
  `cfg.verbose`. Code style is compact: dataclasses for options, pydantic for model I/O, `Protocol` for
  the LLM seam, `from __future__ import annotations`.
- The version string is duplicated in `pyproject.toml` and `src/ai_sast/__init__.py` (`__version__`,
  which goes into every report); bump both together.
- Keep model-facing prompts and the response schemas small and flat (local models follow them more
  reliably); add leniency via `Lenient._normalize` rather than stricter prompts.
- `src/ai_sast/web/index.html` is a self-contained report page (no external assets).
- `genone-dev/` is an unrelated vendored project with its own git repo — not part of this package;
  don't scan, build, or commit it.
