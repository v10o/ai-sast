# AGENTS.md

`ai-sast` is a local-LLM static security scanner. Rules produce candidate vulnerabilities; a model
triages them and reads risky files for bugs rules can't express. Output goes to the terminal,
MD/JSON/SARIF/HTML/PDF, a localhost report page (`ai-sast serve`), or an Electron app (`ai-sast gui`).

`.github/copilot-instructions.md` holds the detailed pipeline/sidecar/LLM notes; keep it in sync when
behavior changes.

## Commands

All Python work goes through `uv` from the repo root — the system-wide `ai-sast` may be a different
copy.

```bash
uv sync --extra semgrep                                            # deps; plain `uv sync` REMOVES semgrep
uv run pytest                                                      # full suite, ~26s, no real model
uv run pytest tests/test_scanner.py                                # one file
uv run pytest tests/test_scanner.py::test_rules_find_expected_sinks  # one test
uv run ai-sast scan samples/vulnerable --rules-only --no-semgrep -v  # fast smoke test
cd desktop && npm install && cd ..                                 # one-time Electron deps
uv run ai-sast gui                                                 # desktop app from this repo
```

There is no CI, linter, formatter, or typechecker — `pytest` is the only gate. Match the surrounding
compact style (`from __future__ import annotations`, dataclasses, pydantic, `Protocol`).

## Layout

- `src/ai_sast/scanner.py` — `scan()` orchestrates discovery → rule candidates → plain-English rule
  compilation → LLM triage/review → `report.finalize()`. Console entrypoint is `ai_sast.cli:main`.
- `src/ai_sast/cli.py` — argparse is strict on purpose: `allow_abbrev=False` plus custom
  range-checking types (`_int_at_least`, `_fraction`, `_port`).
- `src/ai_sast/rpc.py` — NDJSON-over-stdio sidecar for the desktop app; `ai-sast rpc` is internal.
- `src/ai_sast/server.py` + `web/index.html` — report page is self-contained (no external assets).
  The server serves saved reports read-only on localhost; the desktop Results view is native, and
  this page is what "Open in browser" opens.
- `desktop/` — Electron/plain JS. Renderer form fields must stay at parity with CLI options. The
  renderer CSP forbids inline styles/scripts and external assets, so keep CSS in `renderer/style.css`
  and use the existing inline-SVG icon style. IBM Plex is bundled under `desktop/assets/fonts`
  (`font-src 'self'`). New IPC must stay behind `preload.js`. The detail pane has a persisted
  draggable splitter; history entries store the scan config without `api_key` so **Re-scan & verify**
  reuses the same settings and reports whether a finding is still present.
- `rules/frontend.yml` — example Semgrep config the README points at (`--semgrep-config rules/`);
  not packaged (`hatch` ships only `src/ai_sast`) and not loaded automatically.
- `install.sh` — user-facing installer (`--global`/`--scope`/`--with-semgrep`); keep its flags in
  sync with the README install docs.
- `samples/vulnerable/` — intentionally insecure fixture with real bugs and deliberate false
  alarms. Never "fix" or deploy it.
- `genone-dev/` — unrelated vendored project with its own `.git`. Do not modify, build, scan, or
  commit it.

## Testing

- Tests never call a real model: they inject fakes implementing the `JSONModel` protocol
  (`complete(system, user, schema) -> BaseModel`) into `scan()` / `compile_rules()`.
- CLI tests call `main([...])` in-process and assert return code plus `capsys` stderr. Only the
  SIGINT and RPC-cancel tests spawn a subprocess (against a slow fake HTTP model server).
- `tests/test_rpc.py` drives the sidecar `Rpc` loop in-process over `io.StringIO`s.
- `tests/page_harness.js` runs the report page's inline JS under Node with a stub DOM; scenarios
  print `RESULT <json>` and throw `PAGE_ERROR` on failure. Those tests skip without `node`; extend
  the stub rather than adding browser-only DOM APIs.
- Semgrep tests skip when `semgrep_exe()` returns `None`. `uv sync --extra semgrep` keeps it in
  `.venv/bin`; outside the venv use `uv tool install semgrep`.
- Diff/baseline tests create throwaway git repos under `tmp_path` (this repo has no commits).

## Invariants and gotchas

- **Privacy is architectural — don't weaken it.** Any path that sends code to a model must pass
  through `redact()`, and `Config.check_locality()` must reject non-localhost URLs unless
  `--allow-remote`. `server.py` is GET-only/read-only — POST `/api/scan` must stay `501` (tested;
  there is no `do_POST`, so don't add one). The desktop app stays stdio-only.
- **The default model is `deepseek-v4.1-flash:cloud`** (`config.py`) — a cloud model, so code leaves
  the machine. README/help still say `qwen2.5-coder:7b`. Pass `--model` explicitly in examples/tests.
- **Degrade, never crash:** a triage error becomes an `untriaged` finding; a review error skips the
  chunk; Semgrep failure is a warning; hitting `--token-limit` skips the remaining candidates/chunks
  (`limit_reached`/`deferred` in stats). Preserve this in new stages; new LLM paths must go through
  `MeteredLLM`/`TokenMeter` so they count.
- Exit codes: `0` ok, `1` findings at/above `--fail-on`, `2` error, `130` SIGINT (graceful, no
  partial report). Status/warnings go to stderr; the report goes to stdout or `-o`.
- The version is duplicated in `pyproject.toml` and `src/ai_sast/__init__.py`; bump both together.
- The custom-rule cache key includes `TRANSLATOR_VERSION` (`custom_rules.py`); bump it when the
  translation prompt or generated YAML shape changes.
- This checkout has **no git commits yet**, so `--diff REF` and baselines against refs do not work
  here.
- New CLI options should also be added to the README command reference and the env-var table
  (`AI_SAST_*`).
