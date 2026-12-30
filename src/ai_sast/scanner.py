from __future__ import annotations

import sys
import time
from collections.abc import Callable
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path

from ai_sast import analyze, custom_rules, rules
from ai_sast.config import Config
from ai_sast.discovery import LANGUAGES, discover, is_excluded
from ai_sast.llm import JSONModel, LocalLLM, MeteredLLM
from ai_sast.models import Finding
from ai_sast.report import finalize, load_baseline
from ai_sast.tokens import DEFAULT_TOKEN_LIMIT, TRIAGE_SHARE, TokenMeter


@dataclass
class ScanOptions:
    """Everything `scan()` needs that is not model configuration."""
    diff_base: str | None = None
    baseline: Path | None = None
    rules_md: Path | None = None
    token_limit: int = DEFAULT_TOKEN_LIMIT
    live_tokens: bool = False
    focus: str = ""
    include_tests: bool = False
    include_untriaged: bool = False
    exclude: list[str] = field(default_factory=list)  # patterns for paths to leave out
    # Live progress for frontends (the desktop app's sidecar): stage events as the scan runs.
    on_event: Callable[[dict], None] | None = None


def _status(msg: str) -> None:
    print(f"ai-sast: {msg}", file=sys.stderr)


def _emit(opts: ScanOptions, **fields) -> None:
    if opts.on_event:
        try:
            opts.on_event(fields)
        except Exception:  # noqa: BLE001 - a listener must never crash the scan
            pass


@dataclass
class ScanResult:
    findings: list[Finding]
    stats: dict


SEMGREP_NAMES = {"shell": "bash"}


def scan(root: Path, cfg: Config, opts: ScanOptions | None = None, diff_base: str | None = None,
         baseline: Path | None = None, llm: JSONModel | None = None,
         rules_md: Path | None = None) -> ScanResult:
    opts = opts or ScanOptions()
    diff_base = diff_base or opts.diff_base
    baseline = baseline or opts.baseline
    rules_md = rules_md or opts.rules_md
    meter = TokenMeter(limit=opts.token_limit) if cfg.uses_llm else None
    t0 = time.monotonic()
    ws = discover(root, diff_base)
    # Excluded paths are removed before any stage runs, so no rule engine, review or count sees them.
    if opts.exclude:
        ws.files = {path: src for path, src in ws.files.items() if not is_excluded(path, opts.exclude)}
    _status(f"{len(ws.files)} source files in scope")
    _emit(opts, event="status", message=f"{len(ws.files)} source files in scope")
    if not ws.files:
        raise ValueError(
            f"no scannable source files under {ws.root} (supported: {', '.join(sorted(set(LANGUAGES.values())))}). "
            "Check the path, or that the project uses one of those languages")

    if meter is None and cfg.uses_llm:
        meter = TokenMeter(limit=opts.token_limit)
    live = None
    if cfg.uses_llm and llm is None:
        llm = LocalLLM(cfg, meter=meter, live=opts.live_tokens)
        live = llm.live
    elif llm is not None and meter is not None and not isinstance(llm, MeteredLLM):
        llm = MeteredLLM(llm, meter)
    configs = [cfg.semgrep_config]
    team_rules: list[custom_rules.EnglishRule] = []
    if rules_md is None and (ws.root / custom_rules.DEFAULT_RULES_FILE).is_file():
        rules_md = ws.root / custom_rules.DEFAULT_RULES_FILE
    if rules_md is not None:
        if not rules_md.is_file():
            raise ValueError(f"rules file {rules_md} not found (create one with `ai-sast rules init`)")
        team_rules = custom_rules.parse_markdown(rules_md.read_text())
        _status(f"{len(team_rules)} plain-English rules from {rules_md}")
        _emit(opts, event="status", message=f"{len(team_rules)} plain-English rules from {rules_md}")
        exe = rules.semgrep_exe() if cfg.use_semgrep else None
        if exe is None:
            _status("warning: Semgrep is not available, so plain-English rules are only used in the AI review "
                    "(install it with `uv tool install semgrep`)")
        else:
            languages = sorted({SEMGREP_NAMES.get(f.language, f.language) for f in ws.files.values()})
            generated = custom_rules.compile_rules(rules_md, llm if cfg.uses_llm else None, exe, languages)
            if generated:
                configs.append(str(generated))

    candidates = rules.collect(ws, cfg.use_semgrep, configs)
    _status(f"{len(candidates)} rule candidates")
    _emit(opts, event="status", message=f"{len(candidates)} rule candidates")

    if meter and meter.limit and cfg.uses_llm:
        _check_budget(cfg, ws, candidates, meter)

    findings: list[Finding] = []
    stage, done = "triage", 0

    def warn(msg: str) -> None:
        # Same raw stderr text analyze.py always printed, plus a status event for frontends.
        _emit(opts, event="status", message=msg)
        print(msg, file=sys.stderr)

    if meter is not None:
        meter.on_update = lambda: _emit(opts, event="tokens", **meter.summary())
    try:
        if cfg.triage and candidates:
            if meter and cfg.review:
                # Triage sees every rule hit; without a cap it spends the whole budget and the review
                # stage -- the only one --focus affects -- never runs. Hold back a share for review.
                meter.phase_limit = int(meter.limit * TRIAGE_SHARE) if meter.limit else None
                if meter.phase_limit:
                    est = analyze.estimate_triage_tokens(ws, candidates, cfg)
                    _status(f"triage budget {meter.phase_limit:,} of {meter.limit:,} tokens "
                            f"(estimated need ~{est:,}; the rest is kept for review)")
            _emit(opts, event="progress", stage="triage", done=0, total=len(candidates))
            findings += analyze.triage(
                ws, candidates, llm, cfg, meter,
                on_progress=lambda d, t: _emit(opts, event="progress", stage="triage", done=d, total=t),
                warn=warn,
                on_finding=lambda f: _emit(opts, event="finding", finding=f.model_dump()))
            if meter:
                meter.phase_limit = None  # review gets the remaining budget
        else:
            findings += [analyze.untriaged(c) for c in candidates]
        done = len(candidates)

        reviewed = 0
        reviewed_paths: set[str] = set()
        stage = "review"
        if cfg.review:
            review_targets = analyze.select_for_review(ws, cfg.max_review_files)
            reviewed = len(review_targets)
            reviewed_paths = {f.path for f in review_targets}
            _status(f"reviewing {reviewed} high-risk files with {cfg.model}")
            if opts.focus.strip():
                _status(f"review focus: {' '.join(opts.focus.split())[:120]}")
            _emit(opts, event="review_queue", files=[f.path for f in review_targets], total=reviewed)
            _emit(opts, event="progress", stage="review", done=0, total=reviewed)
            findings += analyze.review(
                ws, llm, cfg, custom_rules.review_notes(team_rules), meter, opts.focus,
                on_progress=lambda d, t: _emit(opts, event="progress", stage="review", done=d, total=t),
                warn=warn,
                on_finding=lambda f: _emit(opts, event="finding", finding=f.model_dump()))
    except KeyboardInterrupt:
        # Finish the in-place token line, then say how far the scan got before Ctrl+C.
        abort = getattr(llm, "abort", None)
        if abort:
            abort()  # cancel in-flight HTTP so worker threads exit instead of holding the process open
        if live:
            live.interrupt()
        elapsed = time.monotonic() - t0
        used = f", {meter.total:,} tokens used" if meter else ""
        _status(f"interrupted during {stage} after {elapsed:.0f}s: "
                f"{done} of {len(candidates)} candidates triaged, {len(findings)} findings so far{used}")
        raise

    final, hide_stats = finalize(findings, ws, cfg.include_false_positives, cfg.min_confidence,
                                 load_baseline(baseline), opts.include_tests, opts.include_untriaged)
    files_with_findings = len({f.file for f in final})
    stats = {"model": cfg.model if cfg.uses_llm else "none", "root": str(ws.root), "files": len(ws.files),
             "files_with_findings": files_with_findings, "candidates": len(candidates), "reviewed": reviewed,
             "seconds": time.monotonic() - t0,
             "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    stats.update(hide_stats)
    stats["scanned"] = _file_index(ws, final, reviewed_paths)
    if opts.focus.strip():
        stats["focus"] = " ".join(opts.focus.split())
    stats["tokens"] = meter.summary() if meter else {"total": 0, "limit": 0, "calls": 0}
    if stats["tokens"].get("limit_reached"):
        n = stats["tokens"].get("deferred", 0)
        _status(f"warning: token limit {opts.token_limit:,} reached; {n} model request(s) skipped "
                "so some findings are untriaged")
    if live and live.meter.calls:
        live.finish()
    hidden_t, hidden_u = stats.get("hidden_in_tests", 0), stats.get("hidden_untriaged", 0)
    notes = []
    if hidden_u:
        notes.append(f"{hidden_u} unverified rule hit(s) hidden; pass --include-untriaged to show them")
    if hidden_t:
        notes.append(f"{hidden_t} in test code hidden; pass --include-tests to show them")
    note = f" ({'; '.join(notes)})" if notes else ""
    _status(f"scan finished: {len(final)} findings in {files_with_findings} of {len(ws.files)} files "
            f"in {stats['seconds']:.0f}s{note}")
    return ScanResult(final, stats)


def _file_index(ws, findings: list[Finding], reviewed: set[str]) -> list[dict]:
    """Every file that was scanned, with how many findings it has, so reports can list them."""
    per_file: dict[str, int] = {}
    for f in findings:
        per_file[f.file] = per_file.get(f.file, 0) + 1
    return [{"path": path, "language": src.language, "findings": per_file.get(path, 0),
             "reviewed": path in reviewed}
            for path, src in sorted(ws.files.items())]


def _check_budget(cfg: Config, ws, candidates, meter: TokenMeter) -> None:
    """Warn before a long run that cannot fit the token limit, instead of after it gets cut short."""
    triage_need = analyze.estimate_triage_tokens(ws, candidates, cfg) if (cfg.triage and candidates) else 0
    review_need = 0
    if cfg.review:
        review_files = analyze.select_for_review(ws, cfg.max_review_files)
        review_need = len(review_files) * 9_000  # roughly two chunks per file at the default context
    need = triage_need + review_need
    if need <= meter.limit:
        return
    _status(f"warning: this scan needs roughly {need:,} tokens but --token-limit is {meter.limit:,}; "
            "it will stop partway")
    if triage_need and cfg.review and cfg.triage:
        share = int(meter.limit * TRIAGE_SHARE)
        _status(f"warning: triage needs ~{triage_need:,} and is capped at {share:,}, leaving "
                f"{meter.limit - share:,} for review")
    if cfg.triage:
        _status("warning: --no-triage spends the whole budget on AI review (the stage --focus affects); "
                "or raise --token-limit")
