"""LLM stages: triage of rule candidates, and direct review of high-risk files."""

from __future__ import annotations

import re
import sys
import threading
from collections.abc import Callable, Iterable

from ai_sast import prompts
from ai_sast.config import Config
from ai_sast.context import imports, numbered, snippet
from ai_sast.discovery import SourceFile, Workspace
from ai_sast.llm import JSONModel, LLMError
from ai_sast.models import Candidate, Finding, ReviewResult, TriageResult
from ai_sast.redact import redact
from ai_sast.rules import CUSTOM_ID_PREFIX
from ai_sast.tokens import CHARS_PER_TOKEN, TYPICAL_COMPLETION_TOKENS, TokenMeter


def _log(cfg: Config, msg: str) -> None:
    if cfg.verbose:
        print(msg, file=sys.stderr)


def _parallel(cfg: Config, fn: Callable, items: Iterable, on_progress: Callable[[int, int], None] | None = None) -> list:
    items = list(items)
    if cfg.workers <= 1:
        results = [fn(i) for i in items]
        if on_progress:
            for n in range(1, len(items) + 1):
                on_progress(n, len(items))
        return results
    # Daemon threads: on Ctrl+C the process must exit immediately, even if a worker is blocked in a
    # model request that cannot be cancelled (ThreadPoolExecutor's non-daemon threads keep it alive).
    results: list = [None] * len(items)
    errors: list[BaseException] = []
    queue = iter(range(len(items)))
    lock = threading.Lock()
    stopped = threading.Event()

    def worker() -> None:
        while not stopped.is_set():
            with lock:
                n = next(queue, None)
            if n is None:
                return
            try:
                results[n] = fn(items[n])
            except KeyboardInterrupt:
                stopped.set()
                return
            except BaseException as exc:  # noqa: BLE001 - re-raised on the calling thread below
                with lock:
                    errors.append(exc)
                stopped.set()
                return
            if on_progress:
                with lock:
                    done = sum(r is not None for r in results)
                on_progress(done, len(items))

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(min(cfg.workers, len(items)))]
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        stopped.set()
        raise
    if errors:
        raise errors[0]
    return [r for r in results if r is not None]


def estimate_triage_tokens(ws: Workspace, candidates: list[Candidate], cfg: Config) -> int:
    """Rough token cost of triaging every candidate, so the CLI can warn before spending hours."""
    total = 0
    for c in candidates:
        src = ws.files[c.file]
        code, _, _ = snippet(src, c.start_line, c.end_line, cfg.context_lines)
        total += len(prompts.SYSTEM) + len(prompts.TRIAGE) + len(code) + len(imports(src)) + 600
    return (total // CHARS_PER_TOKEN) + len(candidates) * TYPICAL_COMPLETION_TOKENS


def untriaged(c: Candidate) -> Finding:
    return Finding(rule_id=c.rule_id, title=c.message, severity=c.severity, confidence=0.5, cwe=c.cwe,
                   file=c.file, start_line=c.start_line, end_line=c.end_line, explanation=c.message,
                   source=c.engine, verdict="untriaged")


def _warn(msg: str, warn: Callable[[str], None] | None) -> None:
    (warn or (lambda m: print(m, file=sys.stderr)))(msg)


def triage(ws: Workspace, candidates: list[Candidate], llm: JSONModel, cfg: Config,
           meter: TokenMeter | None = None,
           on_progress: Callable[[int, int], None] | None = None,
           warn: Callable[[str], None] | None = None,
           on_finding: Callable[[Finding], None] | None = None) -> list[Finding]:
    total = len(candidates)
    # Reserve the whole batch up front: once the limit is spent, skip the rest instead of making
    # requests that would already be over budget. Threads then contend on only their own candidate.
    if meter is not None:
        allowed = []
        for c in candidates:
            src = ws.files[c.file]
            snip, _, _ = snippet(src, c.start_line, c.end_line, cfg.context_lines)
            prompt_chars = len(prompts.TRIAGE) + len(snip) + len(imports(src)) + 400
            if meter.reserve(prompt_chars):
                allowed.append(c)
            else:
                findings_left = len(candidates) - len(allowed)
                _warn(f"warning: token limit reached, {findings_left} candidate(s) left untriaged", warn)
                break
        candidates = allowed

    def one(item: tuple[int, Candidate]) -> Finding:
        n, c = item
        src = ws.files[c.file]
        code, _, _ = snippet(src, c.start_line, c.end_line, cfg.context_lines)
        clean = redact if cfg.redact else (lambda s: s)
        policy = ("This is a team rule written in plain English. If the code does what the rule forbids, it is a\n"
                  "true_positive even when it is not directly exploitable; use the rule message as the policy.\n"
                  if c.rule_id.startswith(CUSTOM_ID_PREFIX) else "")
        prompt = prompts.TRIAGE.format(
            policy=policy, rule_id=c.rule_id, engine=c.engine, message=c.message, cwe=c.cwe or "unknown",
            file=c.file, language=src.language, start_line=c.start_line, end_line=c.end_line,
            imports=clean(imports(src)) or "(none)", code=clean(code),
        )
        _log(cfg, f"[triage {n}/{total}] {c.file}:{c.start_line} {c.rule_id}")
        try:
            r = llm.complete(prompts.SYSTEM, prompt, TriageResult)
        except LLMError as exc:
            _warn(f"warning: triage failed for {c.file}:{c.start_line}: {exc}", warn)
            return untriaged(c)
        finding = Finding(rule_id=c.rule_id, title=r.title or c.message, severity=r.severity,
                          confidence=r.confidence, cwe=_cwe(r.cwe) or c.cwe, file=c.file,
                          start_line=c.start_line, end_line=c.end_line, explanation=r.explanation,
                          data_flow=r.data_flow, fix=r.fix, source=c.engine, verdict=r.verdict)
        if on_finding is not None:
            on_finding(finding)
        return finding

    return _parallel(cfg, one, enumerate(candidates, 1), on_progress)


RISKY_PATH = re.compile(
    r"(auth|login|logout|session|token|oauth|jwt|password|admin|account|user|api|route|controller|handler|"
    r"view|endpoint|upload|download|file|payment|billing|crypto|secret|sql|query|db|repositor|serializ|"
    r"template|webhook|middleware|permission|acl|security)",
    re.I,
)
RISKY_CONTENT = re.compile(
    r"(@app\.(route|get|post)|@(Get|Post|Put|Delete|Request)Mapping|@RestController|router\.(get|post|put|delete)|"
    r"app\.(get|post|put|delete)\(|req\.(body|query|params)|request\.(args|form|json|GET|POST)|http\.HandleFunc|"
    r"\$_(GET|POST|REQUEST)|execute\(|jwt\.|bcrypt|hashlib|subprocess|child_process)"
)
# Test code is not production attack surface: its fixtures look exactly like hardcoded secrets, eval
# calls and unvalidated paths, so reviewing it wastes the budget and floods the report with noise.
TEST_PATH = re.compile(
    # Directories that only hold test material.
    r"(^|/)(tests?|__tests__|__mocks__|spec|specs|e2e|fixtures?|testdata|test-data|__snapshots__|"
    r"cypress|playwright|testing)/"
    # Test file conventions: foo.test.ts, foo.spec.ts, foo-e2e.mjs, foo.fixture.ts, foo.mock.js, ...
    r"|[._-](test|tests|spec|specs|e2e|fixture|fixtures|mock|mocks|stub|stubs|snap|snapshot)\.[a-z]+$"
    r"|(^|/)(test_|conftest)"
    r"|_test\.(py|go|rb)$|Test\.(java|kt|cs|php|scala|swift)$|\.stories\.[jt]sx?$",
    re.I,
)


def is_test_path(path: str) -> bool:
    return bool(TEST_PATH.search(path))


def risk_score(src: SourceFile) -> int:
    score = 2 * len(RISKY_PATH.findall(src.path))
    score += min(10, len(RISKY_CONTENT.findall(src.text)))
    return 0 if is_test_path(src.path) else score


def select_for_review(ws: Workspace, limit: int) -> list[SourceFile]:
    scored = [(risk_score(f), f.path, f) for f in ws.files.values()]
    return [f for s, _, f in sorted(scored, key=lambda t: (-t[0], t[1])) if s > 0][:limit]


def chunks(src: SourceFile, num_ctx: int) -> list[tuple[int, int]]:
    """Line ranges sized to leave room for the prompt and answer in the context window (~4 chars/token)."""
    lines = src.lines
    budget_chars = max(4000, int(num_ctx * 0.55) * 4)
    ranges, start, size = [], 1, 0
    for i, line in enumerate(lines, 1):
        size += len(line) + 8
        if size > budget_chars and i > start:
            ranges.append((start, i - 1))
            start = max(i - 15, start + 1)  # overlap so an issue spanning the boundary is seen whole
            size = sum(len(l) + 8 for l in lines[start - 1:i])
    if lines:
        ranges.append((start, len(lines)))
    return ranges


def review(ws: Workspace, llm: JSONModel, cfg: Config, team_rules: str = "",
           meter: TokenMeter | None = None, focus: str = "",
           on_progress: Callable[[int, int], None] | None = None,
           warn: Callable[[str], None] | None = None,
           on_finding: Callable[[Finding], None] | None = None) -> list[Finding]:
    jobs = [(f, a, b) for f in select_for_review(ws, cfg.max_review_files) for a, b in chunks(f, cfg.num_ctx)]
    focus_block = prompts.FOCUS.format(focus=focus.strip()) if focus.strip() else ""
    # In token-limit order, so an exhausted budget skips whole files instead of arbitrary chunks.
    if meter is not None:
        allowed = []
        for src, a, b in jobs:
            prompt_chars = len(prompts.REVIEW) + len(imports(src)) + b - a + len(team_rules) + len(focus_block) + 400
            if not meter.reserve(prompt_chars, max(200, (b - a) // 4)):
                if allowed:
                    _warn(f"warning: token limit reached, {len(jobs) - len(allowed)} review "
                          "chunk(s) skipped", warn)
                break
            allowed.append((src, a, b))
        jobs = allowed
    total = len(jobs)

    def one(item: tuple[int, tuple[SourceFile, int, int]]) -> list[Finding]:
        n, (src, start, end) = item
        clean = redact if cfg.redact else (lambda s: s)
        prompt = prompts.REVIEW.format(
            file=src.path, language=src.language, start=start, end=end, total=len(src.lines),
            imports=clean(imports(src)) or "(none)", code=clean(numbered(src.lines, start, end)),
            custom=team_rules, focus=focus_block,
        )
        _log(cfg, f"[review {n}/{total}] {src.path}:{start}-{end}")
        try:
            result = llm.complete(prompts.SYSTEM, prompt, ReviewResult)
        except LLMError as exc:
            _warn(f"warning: review failed for {src.path}:{start}-{end}: {exc}", warn)
            return []
        out = []
        for issue in result.issues:
            # Small models sometimes hallucinate line numbers; clamp and drop out-of-range ones.
            if not (start <= issue.start_line <= end):
                continue
            last = min(max(issue.end_line, issue.start_line), end)
            if src.changed_lines is not None and not any(n in src.changed_lines for n in range(issue.start_line, last + 1)):
                continue
            cwe = _cwe(issue.cwe)
            finding = Finding(rule_id=f"llm-review/{cwe or 'issue'}", title=issue.title, severity=issue.severity,
                              confidence=issue.confidence, cwe=cwe, file=src.path, start_line=issue.start_line,
                              end_line=last, explanation=issue.explanation, data_flow=issue.data_flow,
                              fix=issue.fix, source="llm-review", verdict="true_positive")
            out.append(finding)
            if on_finding is not None:
                on_finding(finding)
        return out

    return [f for batch in _parallel(cfg, one, enumerate(jobs, 1), on_progress) for f in batch]


def _cwe(value: str) -> str:
    m = re.search(r"CWE[-\s]?(\d+)", value or "", re.I)
    return f"CWE-{m.group(1)}" if m else ""
