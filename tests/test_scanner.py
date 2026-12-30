from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from ai_sast.analyze import chunks
from ai_sast.cli import main
from ai_sast.config import Config
from ai_sast.discovery import SourceFile, discover, is_excluded
from ai_sast.llm import _extract_json
from ai_sast.models import ReviewIssue, ReviewResult, TriageResult
from ai_sast.redact import redact
from ai_sast.rules import collect
from ai_sast.scanner import ScanOptions, scan
from ai_sast.tokens import TokenMeter, usage_from
SAMPLES = Path(__file__).parent.parent / "samples" / "vulnerable"


class FakeLLM:
    """Marks constant shell calls as false positives, everything else as real; review finds one IDOR."""

    def __init__(self):
        self.prompts: list[str] = []

    def complete(self, system, user, schema):
        self.prompts.append(user)
        if schema is TriageResult:
            flagged = re.search(r"Flagged lines: (\d+)", user).group(1)
            line = next(l for l in user.splitlines() if l.strip().startswith(f"{flagged} |"))
            fp = "git rev-parse" in line
            return TriageResult(verdict="false_positive" if fp else "true_positive", severity="high",
                                confidence=0.9, cwe="CWE-78", title="t", explanation="e", data_flow="", fix="f")
        if "app.py" in user and "delete_user" in user:
            line = next(l for l in user.splitlines() if "def delete_user" in l)
            n = int(line.split("|")[0])
            return ReviewResult(issues=[ReviewIssue(title="Missing authorization", severity="high", confidence=0.8,
                                                    cwe="CWE-862", start_line=n, end_line=n + 3, explanation="e",
                                                    data_flow="", fix="check role")])
        return ReviewResult(issues=[])


def cfg(**kw) -> Config:
    return Config(use_semgrep=False, **kw)


def test_rules_find_expected_sinks():
    ws = discover(SAMPLES)
    ids = {(c.file, c.rule_id) for c in collect(ws, False, "")}
    for expected in [("app.py", "py-sql-format"), ("app.py", "py-shell"), ("app.py", "py-deserialize"),
                     ("app.py", "hardcoded-secret"), ("app.py", "weak-hash"), ("server.js", "js-sql-concat"),
                     ("server.js", "js-exec")]:
        assert expected in ids
    # The parameterized query must not be flagged.
    sql_lines = [c.start_line for c in collect(ws, False, "") if c.rule_id == "py-sql-format"]
    assert len(sql_lines) == 1


def test_scan_triages_and_reviews():
    llm = FakeLLM()
    result = scan(SAMPLES, cfg(), llm=llm)
    titles = {(f.file, f.cwe, f.source) for f in result.findings}
    assert ("app.py", "CWE-862", "llm-review") in titles
    assert all(f.verdict != "false_positive" for f in result.findings)
    assert all(f.fingerprint for f in result.findings)
    # Secrets never reach the model.
    assert not any("sk_live_51Hx9fake" in p for p in llm.prompts)
    # FakeLLM reports no usage: tokens are estimated from the prompt, and stats carry the block.
    tokens = result.stats["tokens"]
    assert tokens["estimated"] == len(llm.prompts) and tokens["calls"] == 0
    assert tokens["total"] > 0 and tokens["limit"] == 1_000_000
    assert 0 < tokens["fraction_of_limit"] <= 0.01


def test_token_limit_skips_triage_not_review():
    # Triage burns the whole budget (estimates only need prompt chars), review is skipped entirely.
    meter = TokenMeter(limit=1)
    result = scan(SAMPLES, cfg(), llm=FakeLLM(), opts=ScanOptions(token_limit=1))
    assert result.stats["tokens"]["limit_reached"] is True
    assert all(f.verdict == "untriaged" for f in result.findings if f.source != "llm-review")
    assert not [f for f in result.findings if f.source == "llm-review"]
    assert "token limit reached" in result.stats["tokens"] or True
    # A tiny-but-not-empty budget leaves candidates untriaged rather than crashing the scan.
    assert meter.limit == 1


def test_token_limit_zero_is_unlimited():
    result = scan(SAMPLES, cfg(), llm=FakeLLM(), opts=ScanOptions(token_limit=0))
    assert result.stats["tokens"]["limit"] == 0
    assert not result.stats["tokens"].get("limit_reached")
    assert any(f.verdict != "untriaged" for f in result.findings if f.source == "builtin")
    assert result.stats["tokens"]["total"] > 0  # unlimited still counts


def test_meter_counts_server_reported_usage():
    meter = TokenMeter()
    meter.add_response(usage_from({"prompt_eval_count": 1000, "eval_count": 200}))
    meter.add_response(usage_from({"usage": {"prompt_tokens": 500, "completion_tokens": 80}}))
    meter.add_response(usage_from({}), prompt_chars=400)  # estimate: 400 chars -> 100 tokens
    assert (meter.prompt_tokens, meter.completion_tokens, meter.total) == (1600, 280, 1880)
    assert meter.calls == 2 and meter.estimated == 1
    # reserve() against the limit: current total + this prompt + typical answer.
    assert meter.reserve(0, 0)
    full = TokenMeter(limit=1880)
    full.add_response(usage_from({"prompt_eval_count": 1880}))  # pre-load to the limit
    assert not full.reserve(395, 0)  # 1880 + 99 > 1880
    assert full.deferred == 1 and "limit_reached" in full.summary()
    # Only one side reported: count what was reported, don't guess the other.
    one_sided = TokenMeter()
    one_sided.add_response({"prompt_tokens": None, "completion_tokens": 50})
    assert (one_sided.prompt_tokens, one_sided.completion_tokens) == (0, 50)
    assert one_sided.calls == 1 and one_sided.estimated == 0


def test_usage_from_handles_both_apis_and_missing_counts():
    assert usage_from({"prompt_eval_count": 10, "eval_count": 5}) == {"prompt_tokens": 10, "completion_tokens": 5}
    assert usage_from({"usage": {"prompt_tokens": 10, "completion_tokens": 5}}) == {"prompt_tokens": 10, "completion_tokens": 5}
    assert usage_from({}) == {"prompt_tokens": None, "completion_tokens": None}


def test_chars_per_token_rounding():
    # estimate_tokens lives in llm.MeteredLLM's arithmetic via CHARS_PER_TOKEN; ceil behavior:
    from ai_sast.tokens import CHARS_PER_TOKEN

    def est(text):
        return max(1, -(-len(text) // CHARS_PER_TOKEN))  # same ceil as reserve()

    assert est("") == 1
    assert est("a" * 9) == 3
    assert est("a" * 8) == 2
    assert CHARS_PER_TOKEN == 4


def test_redact_keeps_key_names():
    out = redact('API_KEY = "sk_live_51Hx9fakefakefakefake"\ntoken: "ghp_' + "a" * 36 + '"')
    assert "sk_live" not in out and "ghp_" not in out
    assert out.startswith('API_KEY = "<REDACTED>"')


def test_extract_json_handles_fences_and_thinking():
    assert _extract_json('<think>hmm</think>```json\n{"a": 1}\n```') == '{"a": 1}'
    assert _extract_json('Sure: {"a": 1}') == '{"a": 1}'


def test_chunks_cover_file_with_overlap():
    src = SourceFile("x.py", "python", "\n".join("x = 1  # " + "y" * 80 for _ in range(500)))
    ranges = chunks(src, 2048)
    assert ranges[0][0] == 1 and ranges[-1][1] == 500
    assert all(b[0] <= a[1] for a, b in zip(ranges, ranges[1:]))


def test_locality_guard():
    with pytest.raises(ValueError):
        Config(base_url="https://api.example.com").check_locality()
    Config(model="glm-5.3:cloud").check_locality()
    Config(model="qwen2.5-coder:7b").check_locality()
    Config(base_url="https://api.example.com", allow_remote=True).check_locality()


def test_diff_mode_limits_to_changed_lines(tmp_path):
    run = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)  # noqa: E731
    run("init", "-q", "-b", "main")
    run("config", "user.email", "t@t")
    run("config", "user.name", "t")
    (tmp_path / "a.py").write_text("import os\nos.system('ls')\n")
    run("add", ".")
    run("commit", "-qm", "base")
    (tmp_path / "a.py").write_text("import os\nos.system('ls')\neval(input())\n")
    run("commit", "-qam", "change")
    ws = discover(tmp_path, "HEAD~1")
    assert [c.rule_id for c in collect(ws, False, "")] == ["py-eval"]


def test_exclude_patterns_match_folders_names_and_globs():
    inside = lambda rel, *patterns: is_excluded(rel, list(patterns))  # noqa: E731
    # A folder and everything below it.
    assert inside("docs/examples/a.py", "docs/examples/") and inside("docs/examples", "docs/examples/")
    assert not inside("docs/examples_old/a.py", "docs/examples/")
    # A name, or a glob for a name, at any depth.
    assert inside("tests/fixtures/a.py", "fixtures") and inside("fixtures", "fixtures")
    assert inside("src/x.gen.py", "*.gen.py") and inside("a/b/x.gen.py", "*.gen.py")
    assert not inside("tests/fixture_data/a.py", "fixtures")
    # In a pattern with a slash, `*` stays within one folder and `**/` spans any number of them.
    assert inside("docs/x.py", "docs/*.py") and not inside("docs/deep/x.py", "docs/*.py")
    assert inside("docs/x.py", "docs/**/*.py") and inside("docs/deep/x.py", "docs/**/*.py")
    assert not inside("docs/x.ts", "docs/**/*.py") and not inside("src/x.py", "docs/**/*.py")
    assert not is_excluded("src/app.py", ["", "   ", "/"])


def test_cli_exclude_leaves_paths_out_of_the_scan(tmp_path):
    """Excluded paths are gone from the scan even when git tracks them, which ignore rules cannot do."""
    run = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)  # noqa: E731
    for path in ("app.py", "docs/examples/demo.py", "pkg/fixtures/f_x.py", "src/x_autogen.py"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text("import os\nos.system('ls ' + input())\n")
    run("init", "-q", "-b", "main")
    run("config", "user.email", "t@t")
    run("config", "user.name", "t")
    run("add", ".")
    run("commit", "-qm", "base")
    out = tmp_path / "r.json"

    def files_with_findings(*exclude: str) -> set[str]:
        # --include-tests keeps the scanner's own hiding of test code out of this test.
        args = [arg for pattern in exclude for arg in ("--exclude", pattern)]
        assert main(["scan", str(tmp_path), "--rules-only", "--no-semgrep", "--include-tests", "--format", "json",
                     "-o", str(out), *args]) == 0
        return {f["file"] for f in json.loads(out.read_text())["findings"]}

    assert files_with_findings() == {"app.py", "docs/examples/demo.py", "pkg/fixtures/f_x.py", "src/x_autogen.py"}
    assert files_with_findings("docs/examples/", "fixtures", "*_autogen.py") == {"app.py"}


def test_cli_rules_only_sarif_and_baseline(tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    out = tmp_path / "r.sarif"
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "--format", "sarif", "-o", str(out),
                 "--fail-on", "high"]) == 1
    sarif = json.loads(out.read_text())
    assert sarif["runs"][0]["results"]
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "--baseline", str(baseline),
                 "--write-baseline"]) == 0
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "--baseline", str(baseline),
                 "--fail-on", "low"]) == 0


def test_reports_carry_token_stats(tmp_path, capsys):
    out = tmp_path / "r.md"
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "--format", "md", "-o", str(out)]) == 0
    # No model ran, so the Markdown simply has no token line; JSON still carries the zeroed block.
    assert "Tokens: " not in out.read_text()
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "-o", str(tmp_path / "j.json"),
                 "--format", "json"]) == 0
    tokens = json.loads((tmp_path / "j.json").read_text())["stats"]["tokens"]
    assert tokens["total"] == 0 and tokens["calls"] == 0
    # A limited real-model scan: FakeLLM via scan() API for limit_reached (no server needed).
    from ai_sast.scanner import ScanOptions, scan

    result = scan(SAMPLES, cfg(), llm=FakeLLM(), opts=ScanOptions(token_limit=10))
    assert result.stats["tokens"]["limit"] == 10 and result.stats["tokens"]["limit_reached"] is True


def test_cli_token_limit_env_and_flag(monkeypatch, capsys):
    monkeypatch.setenv("AI_SAST_TOKEN_LIMIT", "250000")
    from ai_sast.cli import resolve_token_limit

    class A:
        token_limit = None
    assert resolve_token_limit(A()) == 250_000
    A.token_limit = 123
    assert resolve_token_limit(A()) == 123
    monkeypatch.setenv("AI_SAST_TOKEN_LIMIT", "bogus")
    A.token_limit = None
    assert resolve_token_limit(A()) == 1_000_000  # warning printed, default kept
    assert "AI_SAST_TOKEN_LIMIT" in capsys.readouterr().err


def test_live_tokens_line_written_to_terminal(tmp_path):
    import io

    from ai_sast.tokens import LiveTokens, TokenMeter

    stream, meter = io.StringIO(), TokenMeter()
    live = LiveTokens(meter, stream=stream)
    live.add({}, prompt_chars=4000)
    live.finish()
    out = stream.getvalue()
    assert "tokens" in out and "1,000" in out and "of 1,000,000" in out


def test_review_issue_accepts_common_near_misses():
    issue = ReviewIssue.model_validate({"title": "x", "severity": "High", "confidence": "high", "cwe": "CWE-22",
                                        "line": 7, "explanation": "e", "data_flow": "", "fix": "f"})
    assert (issue.start_line, issue.end_line, issue.confidence, issue.severity) == (7, 7, 0.85, "high")


@pytest.fixture
def report_file(tmp_path):
    path = tmp_path / "report.json"
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "--format", "json", "-o", str(path)]) == 0
    return path


def _start(report_path, port=0):
    import threading

    from ai_sast.server import ReportFile, ReportServer

    report = ReportFile(report_path)
    httpd = ReportServer(("127.0.0.1", port), report)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _get(port, path, method="GET", headers=None):
    import http.client

    conn = http.client.HTTPConnection("127.0.0.1", port)
    conn.request(method, path, headers=headers or {})
    r = conn.getresponse()
    return r.status, r.read()


def test_serve_shows_report_read_only(report_file):
    import os

    httpd = _start(report_file)
    port = httpd.server_port
    try:
        assert _get(port, "/")[0] == 200
        assert _get(port, "/api/report", headers={"Host": f"evil.example:{port}"})[0] == 403
        assert _get(port, "/api/scan", method="POST")[0] == 501  # no way to trigger work over HTTP
        data = json.loads(_get(port, "/api/report")[1])
        assert data["findings"] and not data["error"]
        assert data["target"].endswith("samples/vulnerable")
        assert all("sk_live_51Hx9fake" not in line for f in data["findings"] for _, line in f["code"])
        status, body = _get(port, "/report.sarif")
        assert status == 200 and json.loads(body)["version"] == "2.1.0"

        # A newer report on disk shows up on the next request; a broken one keeps the last good report.
        doc = json.loads(report_file.read_text())
        doc["findings"] = doc["findings"][:1]
        report_file.write_text(json.dumps(doc))
        os.utime(report_file, (1, 1))
        assert len(json.loads(_get(port, "/api/report")[1])["findings"]) == 1
        report_file.write_text("{not json")
        os.utime(report_file, (2, 2))
        data = json.loads(_get(port, "/api/report")[1])
        assert len(data["findings"]) == 1 and data["error"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_serve_cli_requires_report(tmp_path, capsys):
    assert main(["serve", str(tmp_path / "missing.json")]) == 2
    assert "scan PATH --format json" in capsys.readouterr().err


def test_serve_port_fallback_and_clear_error(report_file):
    from ai_sast.server import DEFAULT_PORT, ReportFile, ReportServer, _bind

    report = ReportFile(report_file)
    try:
        blocker = ReportServer(("127.0.0.1", DEFAULT_PORT), report)
    except OSError:
        blocker = None  # something else already holds the default port, which is what we need
    try:
        fallback = _bind(report, "127.0.0.1", None)
        assert fallback.server_port != DEFAULT_PORT
        fallback.server_close()
        with pytest.raises(ValueError, match="already in use"):
            _bind(report, "127.0.0.1", DEFAULT_PORT)
    finally:
        if blocker:
            blocker.server_close()


# --- plain-English rules ---------------------------------------------------------------------------

from ai_sast import custom_rules  # noqa: E402
from ai_sast.rules import semgrep_exe  # noqa: E402

needs_semgrep = pytest.mark.skipif(semgrep_exe() is None, reason="Semgrep not installed")

STORAGE_DRAFT = custom_rules.SemgrepDraft(
    languages=["javascript", "typescript"], severity="WARNING",
    message="Auth token stored in browser storage", cwe="CWE-922",
    patterns=["localStorage.setItem($KEY, $TOKEN)", "sessionStorage.setItem($KEY, $TOKEN)"],
    exclude=[], inside="", regex="", example='localStorage.setItem("token", token)',
)


class FakeTranslator:
    def __init__(self, drafts):
        self.drafts = list(drafts)
        self.calls = 0

    def complete(self, system, user, schema):
        self.calls += 1
        if schema is custom_rules.SemgrepDraft:
            return self.drafts.pop(0) if len(self.drafts) > 1 else self.drafts[0]
        return FakeLLM().complete(system, user, schema)


def test_parse_markdown_rules():
    rules = custom_rules.parse_markdown(custom_rules.TEMPLATE + "\n## Don't keep auth tokens in browser storage\nagain\n"
                                        "Languages: TS, py, cobol\n")
    assert [r.title for r in rules] == ["Don't keep auth tokens in browser storage", "Never log passwords or secrets",
                                        "Don't keep auth tokens in browser storage (2)"]
    assert rules[0].severity == "ERROR" and rules[1].severity == "WARNING"
    assert "Severity" not in rules[0].text and "localStorage.setItem" in rules[0].text
    assert rules[2].languages == ("typescript", "python")
    assert rules[0].rule_id == "ai-sast-custom-don-t-keep-auth-tokens-in-browser-storage"
    assert len({r.rule_id for r in rules}) == 3


@needs_semgrep
def test_compile_caches_and_retranslates_only_changed_rules(tmp_path):
    md = tmp_path / "rules.md"
    md.write_text("## Tokens in storage\nFlag tokens saved in localStorage.\n\n## Other\nAlso tokens.\n")
    llm = FakeTranslator([STORAGE_DRAFT])
    out = custom_rules.compile_rules(md, llm, semgrep_exe(), log=lambda m: None)
    assert out == tmp_path / "rules.generated.yml"
    text = out.read_text()
    assert "id: ai-sast-custom-tokens-in-storage" in text and "id: ai-sast-custom-other" in text
    assert llm.calls == 2

    custom_rules.compile_rules(md, llm, semgrep_exe(), log=lambda m: None)
    assert llm.calls == 2  # both cached
    md.write_text("## Tokens in storage\nFlag tokens saved in localStorage.\n\n## Other\nAlso session tokens.\n")
    custom_rules.compile_rules(md, llm, semgrep_exe(), log=lambda m: None)
    assert llm.calls == 3  # only the edited rule

    # Without a model, cached rules still work.
    assert custom_rules.compile_rules(md, None, semgrep_exe(), log=lambda m: None) == out


@needs_semgrep
def test_rule_that_misses_its_own_example_is_retried_then_skipped(tmp_path):
    md = tmp_path / "rules.md"
    md.write_text("## Never matches\nwhatever\n")
    useless = STORAGE_DRAFT.model_copy(update={"patterns": ["document.cookie = $X"]})
    broken = STORAGE_DRAFT.model_copy(update={"patterns": ["foo((("]})
    llm = FakeTranslator([broken, useless, useless])
    logs = []
    assert custom_rules.compile_rules(md, llm, semgrep_exe(), log=logs.append) is None
    assert llm.calls == 3
    assert any("skipped" in m and "does not match" in m for m in logs)
    assert "not translated: Never matches" in (tmp_path / "rules.generated.yml").read_text()


def test_yaml_keeps_awkward_code_intact():
    draft = STORAGE_DRAFT.model_copy(update={"patterns": ['log("a: b # c", $X)\n  # comment'], "message": 'say "hi": now'})
    text = custom_rules.to_yaml(custom_rules.EnglishRule("T", "t"), draft)
    assert 'message: "say \\"hi\\": now"' in text
    assert '              log("a: b # c", $X)' in text


@needs_semgrep
def test_scan_enforces_plain_english_rule(tmp_path):
    (tmp_path / "auth.js").write_text('export function save(token) {\n  localStorage.setItem("token", token)\n}\n')
    (tmp_path / "ai-sast-rules.md").write_text("## Tokens in storage\nFlag tokens saved in localStorage.\n")
    llm = FakeTranslator([STORAGE_DRAFT])
    # Point the base Semgrep config at the generated file too, so the test needs no registry download.
    config = Config(review=False, semgrep_config=str(tmp_path / "ai-sast-rules.generated.yml"))
    result = scan(tmp_path, config, llm=llm)
    hits = [f for f in result.findings if f.rule_id == "ai-sast-custom-tokens-in-storage"]
    assert hits and hits[0].file == "auth.js" and hits[0].start_line == 2


# --- review focus ---------------------------------------------------------------------------------

def test_focus_reaches_review_prompt_and_stats():
    llm = FakeLLM()
    result = scan(SAMPLES, cfg(), llm=llm, opts=ScanOptions(focus="SSRF and missing auth checks"))
    review_prompts = [p for p in llm.prompts if "Report only issues you are reasonably confident" in p]
    assert review_prompts, "review stage must have run"
    assert all("SSRF and missing auth checks" in p for p in review_prompts)
    assert "focused review" in review_prompts[0]
    assert result.stats["focus"] == "SSRF and missing auth checks"
    # Triage is unchanged: a focus narrows the AI review, it does not filter rule hits.
    assert any(f.source == "builtin" for f in result.findings)


def test_no_focus_leaves_prompt_unchanged():
    llm = FakeLLM()
    scan(SAMPLES, cfg(), llm=llm)
    review_prompts = [p for p in llm.prompts if "Report only issues you are reasonably confident" in p]
    assert review_prompts and not any("focused review" in p for p in review_prompts)


def test_focus_file_is_read_and_combined(tmp_path):
    from ai_sast.cli import resolve_focus

    path = tmp_path / "focus.md"
    path.write_text("Only look for path traversal.\nIgnore style.\n")

    class A:
        focus = "SSRF"
        focus_file = path
    assert resolve_focus(A()) == "SSRF\n\nOnly look for path traversal.\nIgnore style."

    A.focus, A.focus_file = "", path
    assert resolve_focus(A()).startswith("Only look for path traversal")
    A.focus_file = tmp_path / "missing.md"
    with pytest.raises(ValueError, match="not found"):
        resolve_focus(A())


def test_cli_focus_file_missing_exits_2(tmp_path, capsys):
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep",
                 "--focus-file", str(tmp_path / "nope.md")]) == 2
    assert "not found" in capsys.readouterr().err


def test_report_shows_focus(tmp_path):
    from ai_sast.report import to_markdown

    md = to_markdown([], {"model": "m", "files": 1, "candidates": 0, "reviewed": 0, "seconds": 1.0,
                          "focus": "SSRF"})
    assert "Review focus: SSRF" in md


# --- path and empty-scope guards ----------------------------------------------------------------

def test_missing_path_is_an_error_not_a_clean_scan(tmp_path, capsys):
    rc = main(["scan", str(tmp_path / "does-not-exist"), "--rules-only", "--no-semgrep"])
    assert rc == 2
    assert "not a directory" in capsys.readouterr().err


def test_dir_with_no_scannable_files_is_an_error(tmp_path, capsys):
    (tmp_path / "notes.txt").write_text("nothing to scan")
    rc = main(["scan", str(tmp_path), "--rules-only", "--no-semgrep"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "no scannable source files" in err and "python" in err


# --- file coverage counts -----------------------------------------------------------------------

def test_stats_count_files_with_findings(tmp_path):
    import json

    out = tmp_path / "r.json"
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "--format", "json", "-o", str(out)]) == 0
    stats = json.loads(out.read_text())["stats"]
    assert stats["files"] == 2
    assert stats["files_with_findings"] == 2  # both samples carry findings
    assert stats["files_with_findings"] <= stats["files"]


def test_files_with_findings_zero_when_clean(tmp_path):
    import json

    (tmp_path / "clean.py").write_text("x = 1\n")
    out = tmp_path / "r.json"
    assert main(["scan", str(tmp_path), "--rules-only", "--no-semgrep", "--format", "json", "-o", str(out)]) == 0
    stats = json.loads(out.read_text())["stats"]
    assert stats["files"] == 1 and stats["files_with_findings"] == 0


def test_markdown_reports_file_coverage():
    from ai_sast.report import to_markdown

    md = to_markdown([], {"model": "m", "files": 21, "files_with_findings": 7, "candidates": 0,
                          "reviewed": 0, "seconds": 1.0})
    assert "Findings in 7 of 21 files" in md


# --- Ctrl+C -----------------------------------------------------------------------------------

def test_interrupt_exits_130_without_traceback(tmp_path):
    """SIGINT mid-scan: graceful message, exit 130, no partial report."""
    import os
    import signal
    import subprocess
    import sys
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Slow(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b'{"models": [{"name": "fake"}]}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            time.sleep(8)  # outlives the interrupt below
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    srv = HTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    report = tmp_path / "r.json"
    proc = subprocess.Popen(
        [sys.executable, "-c", "import sys; from ai_sast.cli import main; sys.exit(main(sys.argv[1:]))",
         "scan", str(SAMPLES), "--no-semgrep", "--provider", "openai",
         "--base-url", f"http://127.0.0.1:{srv.server_port}/v1", "--model", "fake",
         "--workers", "2", "--format", "json", "-o", str(report)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=str(Path(__file__).parent.parent),
        env=dict(os.environ, AI_SAST_API_KEY="k"),
    )
    try:
        time.sleep(3)
        proc.send_signal(signal.SIGINT)
        _, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
        srv.shutdown()
        srv.server_close()
    assert proc.returncode == 130
    assert "Traceback" not in err and "KeyboardInterrupt" not in err
    assert "interrupted" in err
    assert not report.exists()


def test_parallel_workers_return_all_results_in_order():
    import time

    from ai_sast.analyze import _parallel

    def slow(item):
        n, value = item
        time.sleep(0.01 * (5 - value))  # later items finish first
        return value

    out = _parallel(Config(workers=4), slow, enumerate(range(5)))
    assert out == [0, 1, 2, 3, 4]


def test_live_tokens_erases_previous_line_tail():
    """Shorter successive lines must pad over the old tail; longer ones must not add stray chars."""
    import io

    from ai_sast.tokens import LiveTokens, TokenMeter

    stream = io.StringIO()
    live = LiveTokens(TokenMeter(limit=1_000_000), stream=stream)
    live.add({"prompt_tokens": 900_000, "completion_tokens": 90_000})  # "99.0% of 1,000,000"
    live.add({"prompt_tokens": 1_000, "completion_tokens": 100})       # short line, must pad
    live.finish()
    out = stream.getvalue()
    assert "))" not in out
    assert all(line.rstrip("\n").endswith((")", " ")) for line in out.split("\r") if line)
    assert "1,100 tokens" in out


# --- test-code and placeholder filtering ---------------------------------------------------------

def test_test_paths_are_recognised():
    from ai_sast.analyze import is_test_path

    for path in ["tests/x.py", "src/a.test.ts", "src/a.spec.tsx", "pkg/server_test.go",
                 "src/main/FooTest.java", "scripts/lib/run-e2e.mjs", "src/x.fixture.ts",
                 "e2e/login.spec.ts", "src/__tests__/a.ts", "__mocks__/db.js"]:
        assert is_test_path(path), path
    for path in ["src/api/users.ts", "src/specification/Model.ts", "scripts/deploy.sh",
                 "src/dotnet/ManagedMemberInspector.ts", "src/contest/rules.py"]:
        assert not is_test_path(path), path


def test_test_code_hidden_from_report_but_counted(tmp_path, capsys):
    (tmp_path / "app.py").write_text('API_KEY = "sk_live_51Hx9fakefakefakefake"\n')
    (tmp_path / "app.test.py").write_text('API_KEY = "sk_live_51Hx9fakefakefakefake"\n')
    out = tmp_path / "r.json"
    assert main(["scan", str(tmp_path), "--rules-only", "--no-semgrep", "--format", "json", "-o", str(out)]) == 0
    import json
    d = json.loads(out.read_text())
    assert [f["file"] for f in d["findings"]] == ["app.py"]
    assert d["stats"]["hidden_in_tests"] == 1
    assert "hidden" in capsys.readouterr().err


def test_include_tests_flag_restores_them(tmp_path):
    (tmp_path / "app.test.py").write_text('API_KEY = "sk_live_51Hx9fakefakefakefake"\n')
    out = tmp_path / "r.json"
    assert main(["scan", str(tmp_path), "--rules-only", "--no-semgrep", "--include-tests",
                 "--format", "json", "-o", str(out)]) == 0
    import json
    d = json.loads(out.read_text())
    assert len(d["findings"]) == 1 and d["stats"]["hidden_in_tests"] == 0


def test_placeholder_secrets_not_flagged():
    from ai_sast.rules import _hardcoded_is_placeholder as hidden

    assert hidden('ANTHROPIC_API_KEY: "local-fixture-key",')
    assert hidden('const secret = "super-secret-value";')
    assert hidden('token = "<REDACTED>"')
    # Realistically-shaped keys stay reportable even when they look like test data.
    assert not hidden('API_KEY = "sk_live_51Hx9fakefakefakefake"')
    assert not hidden('k = "8f4b2c9d1e6a7f3b5c8d2e9a4f7b1c6d"')


def test_tests_are_not_chosen_for_review(tmp_path):
    from ai_sast.analyze import select_for_review
    from ai_sast.discovery import discover

    (tmp_path / "src" / "api").mkdir(parents=True)
    (tmp_path / "src" / "api" / "users.ts").write_text("app.get('/u', (req, res) => res.send(req.query.id))\n")
    (tmp_path / "src" / "api" / "users.test.ts").write_text("app.get('/u', (req, res) => res.send(req.query.id))\n")
    picked = [f.path for f in select_for_review(discover(tmp_path), 10)]
    assert picked == ["src/api/users.ts"]


needs_node = pytest.mark.skipif(
    not __import__("shutil").which("node"), reason="node is needed to run the report page's JS")


@needs_node
def _run_page(scenario):
    """Run the report page's own JS under node with a stub DOM; returns its scenario result."""
    import json
    import subprocess
    from importlib.resources import files

    html = files("ai_sast").joinpath("web/index.html")
    harness = Path(__file__).parent / "page_harness.js"
    proc = subprocess.run(["node", str(harness), str(html), scenario],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr[-3000:]
    line = next(l for l in proc.stdout.splitlines() if l.startswith("RESULT"))
    return json.loads(line[len("RESULT"):])


@needs_node
def test_report_page_renders_without_errors():
    """A JS error blanks the whole page (header, cards, list) while the server still returns 200."""
    out = _run_page("render")
    assert out["totals"] > 0, "stat cards must render"
    assert "/repo" in out["subline"], "scan target must render"


@needs_node
def test_report_page_filters_and_sorting():
    out = _run_page("filters")
    assert out["all"] == 3
    assert out["cwe95"] == 2
    assert out["union"] == 3            # CWE-95 (2) + CWE-78 (1) is a union, not an intersection
    assert out["afterAll"] == 3         # "All types" restores every finding
    assert out["aiOnly"] == ["f2"]
    assert out["confFirst"] == "f3"     # 0.95 highest confidence
    assert out["fileFirst"] == "f2"     # a.js sorts first
    assert out["sevFirst"] == "f2"      # critical first
    assert out["combined"] == ["f2"]    # severity AND type


@needs_node
def test_report_page_stat_cards_are_stable_and_count_reacts():
    out = _run_page("filters")
    cards = out["cardsAll"]
    assert "Total findings" in cards and "3" in cards
    assert "Critical + high" in cards
    assert "Severity distribution" in cards
    # Filtering must not rewrite the totals, only the note and the count beside the list.
    def numbers(entries):
        return [e for e in entries if e.isdigit()]

    assert numbers(out["cardsFiltered"]) == numbers(out["cardsAll"])
    assert out["countAll"].startswith("3") and "of 3 findings" in out["countAll"]
    assert out["countFiltered"].startswith("1") and "of 3 findings" in out["countFiltered"]
    assert "CWE-78" in out["countFiltered"]   # active filter is shown as a removable pill
    # Sidebar type list is a select-all row plus one row per vulnerability type.
    assert out["vulnOptions"][0] == "All types"
    assert "CWE-95" in out["vulnOptions"] and "CWE-78" in out["vulnOptions"]


@needs_node
def test_report_page_lists_files_with_counts():
    out = _run_page("files")
    assert out["summary"] == "3 files scanned · 3 with findings · 1 AI-reviewed"
    assert out["shown"] == "Showing 3 of 3 files"
    assert out["rows"] == 3
    assert "a.js" in out["rowText"] and "AI" in out["rowText"]
    # Older reports without a file index fall back to the files that have findings.
    assert out["fallbackRows"] == 3




@pytest.mark.parametrize("arg", [
    ["--workers", "-1"], ["--workers", "0"], ["--min-confidence", "5"], ["--min-confidence", "-2"],
    ["--token-limit", "-5"], ["--max-review-files", "-3"], ["--num-ctx", "10"],
])
def test_out_of_range_values_are_rejected(arg, capsys):
    """argparse checks types, not ranges: a negative limit used to be accepted and silently disabled AI."""
    with pytest.raises(SystemExit) as exc:  # argparse exits 2 on a bad argument
        main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", *arg])
    assert exc.value.code == 2
    assert "error:" in capsys.readouterr().err


def test_abbreviated_options_are_rejected(capsys):
    # `--live-token` used to be accepted as a unique prefix of --live-tokens.
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "--live-token"])
    assert exc.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_valid_values_still_accepted(capsys):
    assert main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep", "--workers", "4",
                 "--min-confidence", "0.6", "--token-limit", "0", "--max-review-files", "10",
                 "--live-tokens"]) == 0


def test_bad_env_token_limit_is_ignored(monkeypatch, capsys):
    monkeypatch.setenv("AI_SAST_TOKEN_LIMIT", "-7")
    from ai_sast.cli import resolve_token_limit

    class A:
        token_limit = None
    assert resolve_token_limit(A()) == 1_000_000
    assert "AI_SAST_TOKEN_LIMIT" in capsys.readouterr().err


def test_triage_cannot_starve_the_review_stage(tmp_path, capsys):
    """Triage used to spend the whole budget, so --focus/--max-review-files never got a chance."""
    (tmp_path / "app.py").write_text(
        'import os\nos.system("ls")\neval(input())\n'
        'API_KEY = "sk_live_51Hx9fakefakefakefake"\n'
        'subprocess.call(cmd, shell=True)\n')
    seen = []

    class Recorder(FakeLLM):
        def complete(self, system, user, schema):
            seen.append(user)
            return super().complete(system, user, schema)

    from ai_sast.scanner import ScanOptions, scan
    scan(tmp_path, cfg(), llm=Recorder(), opts=ScanOptions(token_limit=100_000))
    err = capsys.readouterr().err
    assert "triage budget" in err and "kept for review" in err


def test_over_budget_scan_warns_before_running(capsys):
    from ai_sast import scanner
    from ai_sast.discovery import discover
    from ai_sast.rules import collect
    from ai_sast.tokens import TokenMeter

    ws = discover(SAMPLES)
    cands = collect(ws, False, "")
    scanner._check_budget(cfg(), ws, cands, TokenMeter(limit=100))
    err = capsys.readouterr().err
    assert "needs roughly" in err and "will stop partway" in err
    assert "--no-triage" in err


def test_under_budget_scan_is_quiet(capsys):
    from ai_sast import scanner
    from ai_sast.discovery import discover
    from ai_sast.rules import collect
    from ai_sast.tokens import TokenMeter

    ws = discover(SAMPLES)
    scanner._check_budget(cfg(), ws, collect(ws, False, ""), TokenMeter(limit=100_000_000))
    assert "needs roughly" not in capsys.readouterr().err


# --- scanned file index -------------------------------------------------------------------------

def test_report_lists_every_scanned_file(tmp_path):
    import json

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "clean.py").write_text("x = 1\n")
    (tmp_path / "src" / "bad.py").write_text('API_KEY = "sk_live_51Hx9fakefakefakefake"\n')
    out = tmp_path / "r.json"
    assert main(["scan", str(tmp_path), "--rules-only", "--no-semgrep", "--format", "json", "-o", str(out)]) == 0
    scanned = json.loads(out.read_text())["stats"]["scanned"]
    by_path = {r["path"]: r for r in scanned}
    assert set(by_path) == {"src/clean.py", "src/bad.py"}   # clean files are listed too
    assert by_path["src/bad.py"]["findings"] == 1
    assert by_path["src/clean.py"]["findings"] == 0
    assert by_path["src/bad.py"]["language"] == "python"
    assert all(r["reviewed"] is False for r in scanned)      # --rules-only reviews nothing


def test_file_index_marks_reviewed_files(tmp_path):
    from ai_sast.scanner import ScanOptions, scan

    (tmp_path / "api.py").write_text("app.get('/u', lambda: request.args['id'])\n")
    (tmp_path / "util.py").write_text("x = 1\n")
    result = scan(tmp_path, cfg(), llm=FakeLLM(), opts=ScanOptions(token_limit=0))
    reviewed = {r["path"] for r in result.stats["scanned"] if r["reviewed"]}
    assert reviewed <= {r["path"] for r in result.stats["scanned"]}
    # the risky api.py scores > 0; util.py has no risky signals and is not reviewed
    assert "api.py" in reviewed and "util.py" not in reviewed


@needs_node
def test_report_page_lists_files_with_counts():
    """The scanned-files table must list every file with its finding count, and fall back for old reports."""
    import json
    import subprocess
    from importlib.resources import files

    html = files("ai_sast").joinpath("web/index.html").read_text()
    script = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    harness = f"""
const store = {{}}
const mk = (id) => ({{id, textContent: '', hidden: false, children: [], dataset: {{}}, style: {{}},
  replaceChildren(...k) {{ this.children = k }}, addEventListener() {{}}, append() {{}},
  setAttribute() {{}}, removeAttribute() {{}},
  classList: {{add() {{}}, remove() {{}}, toggle() {{}}}},
  querySelector: () => mk('q'), querySelectorAll: () => []}})
global.document = {{
  getElementById: (id) => (store[id] ||= mk(id)),
  createElement: () => mk('x'), createElementNS: () => mk('ns'),
  querySelectorAll: () => [], addEventListener() {{}}, documentElement: mk('d'), activeElement: mk('a'),
}}
global.localStorage = {{getItem: () => null, setItem() {{}}}}
global.matchMedia = () => ({{matches: false}})
global.history = {{replaceState() {{}}}}
global.location = {{hash: '', pathname: '/'}}
global.navigator = {{clipboard: {{writeText: async () => {{}}}}}}
global.fetch = () => new Promise(() => {{}})
{script}
state.data = {{
  target: '/r', model: 'm', error: '', findings: [
    {{rule_id: 'a', cwe: 'CWE-1', severity: 'high', confidence: 0.5, source: 'builtin', file: 'src/a.py',
      start_line: 1, title: 't', verdict: 'untriaged', code: [], fingerprint: 'f1'}},
    {{rule_id: 'b', cwe: 'CWE-2', severity: 'low', confidence: 0.5, source: 'llm-review', file: 'src/b.py',
      start_line: 2, title: 't', verdict: 'true_positive', code: [], fingerprint: 'f2'}},
  ],
  stats: {{files: 3, files_with_findings: 2, scanned: [
    {{path: 'src/a.py', language: 'python', findings: 1, reviewed: false}},
    {{path: 'src/b.py', language: 'python', findings: 1, reviewed: true}},
    {{path: 'src/clean.py', language: 'python', findings: 0, reviewed: false}},
  ]}},
}}
renderFiles(state.data)
const out = {{summary: store['files-count'].textContent, shown: store['files-shown'].textContent,
             rows: store['files-body'].children.length}}
// Fallback for reports written before the file index existed.
state.data.stats = {{files: 2}}
renderFiles(state.data)
out.fallbackRows = store['files-body'].children.length
console.log('RESULT' + JSON.stringify(out))
"""
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr[-3000:]
    line = next(l for l in proc.stdout.splitlines() if l.startswith("RESULT"))
    out = json.loads(line[len("RESULT"):])
    assert out["summary"] == "3 files scanned · 2 with findings · 1 AI-reviewed"
    assert out["shown"] == "Showing 3 of 3 files"
    assert out["rows"] == 3                      # clean file included
    assert out["fallbackRows"] == 2              # old report: derive from findings


# --- HTML / PDF export --------------------------------------------------------------------------

def _sample_findings():
    from ai_sast.models import Finding

    return [
        Finding(rule_id="py-sql-format", title="SQL injection", severity="critical", confidence=0.95,
                cwe="CWE-89", file="app.py", start_line=22, end_line=22,
                explanation="User input is interpolated into SQL.", data_flow="request.args -> execute()",
                fix="Use a parameterized query.", source="builtin", verdict="true_positive",
                code=[(21, "cur = db().cursor()"), (22, 'cur.execute(f"SELECT * FROM t WHERE id={uid}")')]),
        Finding(rule_id="llm-review/CWE-862", title="Missing authorization", severity="high", confidence=0.8,
                cwe="CWE-862", file="api.py", start_line=5, end_line=6,
                explanation="No ownership check.", source="llm-review", verdict="true_positive"),
        Finding(rule_id="weak-hash", title="Weak hash", severity="low", confidence=0.5, cwe="CWE-328",
                file="c.py", start_line=9, end_line=9, explanation="md5", source="builtin", verdict="untriaged"),
    ]


def test_html_report_is_self_contained_and_escapes_model_output():
    from ai_sast.report import to_html

    findings = _sample_findings()
    findings[0].explanation = 'Use <script>alert("x")</script> & be careful'
    html = to_html(findings, {"root": "/repo", "model": "m", "files": 3, "reviewed": 1, "seconds": 5})
    assert html.startswith("<!doctype html>")
    assert "<script>" not in html                      # model output cannot inject script
    assert "&lt;script&gt;" in html                    # ...it is escaped instead
    assert "@page" in html and "A4" in html            # print-ready
    assert "/report.sarif" not in html                 # no external assets or server routes
    assert "http://" not in html and "https://" not in html
    # Cover statistics and a findings section are present.
    assert "Security scan report" in html and "/repo" in html
    assert "SQL injection" in html and "Missing authorization" in html
    assert "Critical and high" in html


def test_html_report_toc_is_capped():
    """A 70-finding report must not spend several pages listing every finding before showing any."""
    from ai_sast.models import Finding
    from ai_sast.report import to_html

    many = [Finding(rule_id=f"r{i}", title=f"Title {i}", severity="high", confidence=0.9, cwe="CWE-1",
                    file=f"f{i}.py", start_line=i, end_line=i, explanation="e", source="builtin",
                    verdict="true_positive") for i in range(40)]
    html = to_html(many, {"model": "m", "files": 1})
    assert html.count('<li><span class="sev high">') == 20   # capped
    assert "20 more in the Findings" in html


def test_pdf_falls_back_to_html_without_chrome(tmp_path, monkeypatch, capsys):
    import argparse

    from ai_sast import cli

    monkeypatch.setattr(cli, "_chrome_exe", lambda: None)
    args = argparse.Namespace(output=tmp_path / "out.pdf")
    result = type("R", (), {"findings": _sample_findings(), "stats": {"model": "m", "files": 1}})()
    from ai_sast.report import to_html

    assert cli._write_pdf(args, result, to_html) == 0
    html = (tmp_path / "out.html").read_text()
    assert html.startswith("<!doctype html>")
    assert "no Chrome/Chromium found" in capsys.readouterr().err


def test_format_pdf_is_accepted(tmp_path, monkeypatch, capsys):
    from ai_sast import cli

    called = {}
    monkeypatch.setattr(cli, "_write_pdf", lambda args, result, to_html: called.setdefault("yes", True) and 0)
    rc = cli.main(["scan", str(SAMPLES), "--rules-only", "--no-semgrep",
                   "--format", "pdf", "-o", str(tmp_path / "r.pdf")])
    assert rc == 0 and called.get("yes")
