from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from ai_sast import __version__
from ai_sast.analyze import is_test_path
from ai_sast.discovery import Workspace
from ai_sast.models import SEVERITY_ORDER, Finding
from ai_sast.redact import redact


def _fmt_tokens(stats: dict) -> str:
    t = stats.get("tokens") or {}
    if not t or not t.get("total"):
        return ""
    out = f"{t['total']:,} tokens"
    if t.get("limit"):
        out += f" ({t.get('fraction_of_limit', 0):.1%} of {t['limit']:,})"
    return out


def fingerprint(f: Finding, ws: Workspace) -> str:
    """Stable across unrelated edits: keyed on the flagged code text, not its line number."""
    lines = ws.files[f.file].lines
    code = " ".join(lines[f.start_line - 1:f.end_line]) if f.start_line <= len(lines) else ""
    code = re.sub(r"\s+", " ", code).strip()
    key = f"{f.file}|{f.cwe or f.rule_id}|{code}"
    return hashlib.sha256(key.encode()).hexdigest()[:20]


def finalize(findings: list[Finding], ws: Workspace, include_fp: bool, min_confidence: float,
             baseline: set[str], include_tests: bool = False,
             include_untriaged: bool = False) -> tuple[list[Finding], dict]:
    """Filter, dedupe and sort findings. Returns the report findings plus stats about what was hidden.

    Two kinds of noise are dropped by default, and both are counted so reports can state them instead
    of hiding them silently:

    - **Test code** (`include_tests=False`): fixtures like `API_KEY = "..."` and `eval(...)` in specs
      dominate rule output and bury real issues.
    - **Untriaged rule hits** (`include_untriaged=False`): findings the model never checked, which is
      every rule hit under `--rules-only`/`--no-triage` or after the token limit was hit. They carry a
      fixed 0.5 confidence and are leads, not results; a report of hundreds of them is unactionable.
    """
    kept = []
    hidden_tests: list[Finding] = []
    hidden_untriaged: list[Finding] = []
    for f in findings:
        f.fingerprint = fingerprint(f, ws)
        lines = ws.files[f.file].lines
        lo, hi = max(1, f.start_line - 3), min(len(lines), f.end_line + 3)
        f.code = [(n, redact(lines[n - 1])) for n in range(lo, hi + 1)]
        if f.fingerprint in baseline:
            continue
        if f.verdict == "false_positive" and not include_fp:
            continue
        if f.verdict != "false_positive" and f.confidence < min_confidence and f.verdict != "untriaged":
            continue
        if not include_tests and is_test_path(f.file):
            hidden_tests.append(f)
            continue
        if not include_untriaged and f.verdict == "untriaged":
            hidden_untriaged.append(f)
            continue
        kept.append(f)

    # Rule-backed and LLM-review findings often describe the same bug, and the model may pick a sibling
    # CWE (MD5: CWE-328 vs CWE-256). Overlapping lines count as one bug when the CWEs match or the two
    # findings come from different stages; keep the stronger one.
    kept.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], -f.confidence, f.source == "llm-review"))
    result: list[Finding] = []
    for f in kept:
        dup = any(
            g.file == f.file
            and g.start_line <= f.end_line + 2 and f.start_line <= g.end_line + 2
            and ((g.cwe or g.rule_id) == (f.cwe or f.rule_id) or (g.source == "llm-review") != (f.source == "llm-review"))
            for g in result
        )
        if not dup:
            result.append(f)
    result.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.start_line))
    return result, {"hidden_in_tests": len(hidden_tests), "hidden_untriaged": len(hidden_untriaged)}


def to_json(findings: list[Finding], stats: dict | None = None) -> str:
    return json.dumps({"version": __version__, "stats": stats or {},
                       "findings": [f.model_dump() for f in findings]}, indent=2)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def to_sarif(findings: list[Finding], model: str) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id,
            "shortDescription": {"text": f.title[:200]},
            "properties": {"tags": ["security"] + ([f.cwe] if f.cwe else []),
                           "security-severity": _SARIF_SCORE[f.severity]},
        })
        text = f.explanation + (f"\n\nData flow: {f.data_flow}" if f.data_flow else "") + (f"\n\nFix: {f.fix}" if f.fix else "")
        results.append({
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}\n\n{text}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file},
                "region": {"startLine": f.start_line, "endLine": f.end_line},
            }}],
            "partialFingerprints": {"aiSast/v1": f.fingerprint},
            "properties": {"confidence": f.confidence, "verdict": f.verdict, "source": f.source},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ai-sast", "version": __version__,
                                "informationUri": "https://github.com/", "rules": list(rules.values()),
                                "properties": {"model": model}}},
            "results": results,
        }],
    }, indent=2)


def to_markdown(findings: list[Finding], stats: dict) -> str:
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    out = [
        "# AI SAST report",
        "",
        f"Model `{stats['model']}` · {stats['files']} files · {stats['candidates']} rule hits triaged · "
        f"{stats['reviewed']} files reviewed directly · {stats['seconds']:.0f}s",
    ]
    if stats.get("files_with_findings") is not None:
        out += [f"Findings in {stats['files_with_findings']} of {stats['files']} files"]
    if stats.get("hidden_in_tests"):
        out += [f"{stats['hidden_in_tests']} findings in test code hidden (pass --include-tests to show them)"]
    if tok := _fmt_tokens(stats):
        out += [f"Tokens: {tok}"]
    if stats.get("focus"):
        out += [f"Review focus: {stats['focus']}"]
    out += ["", " · ".join(f"**{n}** {s}" for s, n in counts.items() if n) or "No findings.", ""]
    for i, f in enumerate(findings, 1):
        out += [
            f"## {i}. [{f.severity.upper()}] {f.title}",
            "",
            f"`{f.file}:{f.start_line}`" + (f" · {f.cwe}" if f.cwe else "")
            + f" · confidence {f.confidence:.2f} · {f.source} · {f.verdict}",
            "",
            f.explanation,
            "",
        ]
        if f.data_flow:
            out += [f"**Data flow:** {f.data_flow}", ""]
        if f.fix:
            out += [f"**Fix:** {f.fix}", ""]
    return "\n".join(out)


def load_baseline(path: Path | None) -> set[str]:
    if not path or not path.exists():
        return set()
    return set(json.loads(path.read_text()).get("fingerprints", []))


def write_baseline(path: Path, findings: list[Finding], existing: set[str]) -> None:
    prints = sorted(existing | {f.fingerprint for f in findings})
    path.write_text(json.dumps({"fingerprints": prints}, indent=2) + "\n")


def to_html(findings: list[Finding], stats: dict) -> str:
    """A self-contained, print-ready HTML document — the source for PDF export and for sharing.

    No scripts and no external assets: it opens the same in any browser, prints cleanly, and can be
    converted to PDF with `ai-sast scan --format pdf` (or the browser's own Print → Save as PDF).
    """
    import html as _html

    esc = _html.escape
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    st = stats or {}
    total = len(findings)
    ai = sum(f.source == "llm-review" for f in findings)
    crit_high = counts["critical"] + counts["high"]
    files = len({f.file for f in findings})

    def row(label, value):
        return f"<tr><th>{esc(label)}</th><td>{esc(str(value))}</td></tr>"

    meta_rows = "".join(filter(None, [
        row("Target", st.get("root", "")) if st.get("root") else "",
        row("Model", st.get("model", "")),
        row("Files scanned", st.get("files", "")),
        row("Files with findings", st.get("files_with_findings", "")),
        row("Rule hits triaged", st.get("candidates", "")),
        row("Files AI-reviewed", st.get("reviewed", "")),
        row("Scan time", f"{st.get('seconds', 0):.0f}s" if st.get("seconds") is not None else ""),
        row("Finished", st.get("finished_at", "")),
        row("Review focus", st.get("focus", "")) if st.get("focus") else "",
        row("Tokens", _fmt_tokens(st)) if _fmt_tokens(st) else "",
        row("Hidden", f"{st.get('hidden_untriaged', 0)} unverified rule hits, "
                      f"{st.get('hidden_in_tests', 0)} in test code") if (st.get("hidden_untriaged") or st.get("hidden_in_tests")) else "",
    ]))

    cards = "".join(
        f'<div class="card {s}"><div class="n">{counts[s]}</div><div class="l">{s}</div></div>'
        for s in SEVERITY_ORDER)

    def finding_block(i, f):
        code = ""
        if f.code:
            lines = "".join(
                f'<tr class="{"hit" if f.start_line <= n <= f.end_line else ""}">'
                f'<td class="ln">{n}</td><td>{esc(text or " ")}</td></tr>' for n, text in f.code)
            code = (f'<div class="code"><div class="codetitle">{esc(f.file)}:{f.start_line}</div>'
                    f'<table>{lines}</table></div>')
        parts = [
            f'<section class="finding {f.severity}">',
            f'<div class="fhead"><span class="sev">{esc(f.severity)}</span>'
            f'<h3>{i}. {esc(f.title)}</h3></div>',
            f'<div class="loc">{esc(f.file)}:{f.start_line}'
            + (f' · <span class="cwe">{esc(f.cwe)}</span>' if f.cwe else '')
            + f' · confidence {f.confidence:.2f} · {esc(f.source)} · {esc(f.verdict)}</div>',
            f'<p>{esc(f.explanation)}</p>' if f.explanation else "",
            f'<div class="box"><b>Data flow:</b> {esc(f.data_flow)}</div>' if f.data_flow else "",
            f'<div class="box fix"><b>Fix:</b> {esc(f.fix)}</div>' if f.fix else "",
            code,
            "</section>",
        ]
        return "".join(parts)

    body = "".join(finding_block(i, f) for i, f in enumerate(findings, 1))
    # A compact table of contents: only the findings worth opening first, in a dense two-column layout.
    # Listing all of them runs to several pages and buries the findings themselves.
    head = [(i, f) for i, f in enumerate(findings, 1)
            if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["high"]]
    TOC_LIMIT = 20
    shown = head[:TOC_LIMIT]
    toc_items = "".join(
        f'<li><span class="sev {f.severity}">{esc(f.severity)}</span>'
        f'<span class="tt">{esc(f.title)}</span>'
        f'<span class="mono">{esc(f.file)}:{f.start_line}</span></li>'
        for i, f in shown)
    rest = len(findings) - len(shown)
    toc_note = (f'<p class="tocnote">Top {len(shown)} by severity · '
                f'{rest} more in the Findings section.</p>') if rest else ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>ai-sast security report</title>
<style>
  @page {{ size: A4; margin: 18mm 16mm; }}
  * {{ box-sizing: border-box; }}
  body {{ font: 10.5pt/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         color: #14181f; background: #fff; margin: 0; }}
  h1 {{ font-size: 21pt; margin: 0 0 2mm; letter-spacing: -.02em; }}
  h2 {{ font-size: 12pt; margin: 9mm 0 3mm; padding-bottom: 1.5mm; border-bottom: 1px solid #d8dee6;
       text-transform: uppercase; letter-spacing: .08em; color: #59616e; }}
  h3 {{ font-size: 11pt; margin: 0; display: inline; }}
  .eyebrow {{ font-size: 8pt; letter-spacing: .14em; text-transform: uppercase; color: #7b8494; }}
  .sub {{ color: #59616e; font-size: 9pt; margin-top: 1mm; }}
  .mono {{ font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 8.5pt; }}
  .cards {{ display: flex; gap: 3mm; margin: 5mm 0 2mm; }}
  .card {{ flex: 1; border: 1px solid #dfe4ea; border-left: 3px solid #b9c1cc; border-radius: 2mm; padding: 3mm; }}
  .card.critical {{ border-left-color: #d00036; }} .card.high {{ border-left-color: #d4580a; }}
  .card.medium {{ border-left-color: #a77800; }} .card.low {{ border-left-color: #0a7fa8; }}
  .card.info {{ border-left-color: #66707e; }}
  .card .n {{ font-size: 20pt; font-weight: 700; line-height: 1; }}
  .card .l {{ font-size: 8pt; text-transform: uppercase; letter-spacing: .08em; color: #59616e; margin-top: 1mm; }}
  table.meta {{ border-collapse: collapse; width: 100%; font-size: 9pt; margin-top: 3mm; }}
  table.meta th {{ text-align: left; width: 40mm; color: #59616e; font-weight: 600; padding: 1.2mm 3mm 1.2mm 0;
                   vertical-align: top; }}
  table.meta td {{ padding: 1.2mm 0; word-break: break-word; }}
  .finding {{ border: 1px solid #dfe4ea; border-radius: 2mm; padding: 4mm; margin: 0 0 4mm;
              break-inside: avoid; page-break-inside: avoid; }}
  .fhead {{ display: flex; align-items: baseline; gap: 2.5mm; }}
  .sev {{ font-size: 7.5pt; font-weight: 700; text-transform: uppercase; letter-spacing: .07em;
         padding: .7mm 1.6mm; border-radius: 1mm; background: #eef1f5; color: #3d4653; white-space: nowrap; }}
  .sev.critical {{ background: #ffe3e9; color: #a8002a; }} .sev.high {{ background: #ffeade; color: #a3430a; }}
  .sev.medium {{ background: #fdf3d8; color: #7d5a00; }} .sev.low {{ background: #ddf4fb; color: #075a76; }}
  .loc {{ font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 8.5pt; color: #59616e;
         margin: 1.5mm 0 2mm; }}
  .cwe {{ color: #26489e; }}
  p {{ margin: 0 0 2mm; }}
  .box {{ background: #f7f9fb; border: 1px solid #e6eaf0; border-radius: 1.5mm; padding: 2mm 2.5mm;
         margin-bottom: 2mm; font-size: 9.5pt; }}
  .box.fix {{ border-left: 2px solid #1c9e68; }}
  .code {{ border: 1px solid #e6eaf0; border-radius: 1.5mm; overflow: hidden; margin-top: 2mm; }}
  .codetitle {{ background: #f2f5f8; padding: 1.2mm 2.5mm; font-family: ui-monospace, Menlo, monospace;
               font-size: 8pt; color: #59616e; border-bottom: 1px solid #e6eaf0; }}
  .code table {{ border-collapse: collapse; width: 100%; font-family: ui-monospace, Menlo, Consolas, monospace;
                font-size: 8pt; }}
  .code td {{ padding: 0 2.5mm; white-space: pre-wrap; vertical-align: top; }}
  .code td.ln {{ width: 1%; text-align: right; color: #9aa3b0; user-select: none; padding-right: 2mm; }}
  .code tr.hit {{ background: #fff4ec; }}
  .code tr.hit td.ln {{ box-shadow: inset 2px 0 0 #d4580a; color: #a3430a; font-weight: 600; }}
  ol.toc {{ padding-left: 0; margin: 0; font-size: 8.5pt; list-style: none; }}
  ol.toc li {{ display: grid; grid-template-columns: 15mm minmax(0, 1fr) auto; gap: 2mm;
               align-items: baseline; padding: .9mm 0; border-bottom: 1px dotted #e2e7ee; }}
  ol.toc .tt {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  ol.toc .mono {{ color: #59616e; }}
  .tocnote {{ color: #7b8494; font-size: 8.5pt; margin-top: 2mm; }}
  .footer {{ margin-top: 8mm; padding-top: 2mm; border-top: 1px solid #dfe4ea; color: #7b8494; font-size: 8pt; }}
  @media print {{ .finding, .card {{ break-inside: avoid; }} a {{ color: inherit; }} }}
</style></head><body>
<div class="eyebrow">Static analysis · findings</div>
<h1>Security scan report</h1>
<div class="sub">{esc(st.get('root', ''))}</div>

<div class="cards">{cards}</div>

<table class="meta">{meta_rows}</table>

<h2>Summary</h2>
<p><b>{total}</b> findings across <b>{files}</b> files. <b>{crit_high}</b> are critical or high.
<b>{ai}</b> were found by the AI review reading the code directly.</p>

{f'<h2>Critical and high</h2><ol class="toc">{toc_items}</ol>{toc_note}' if head else ''}

<h2>Findings</h2>
{body or '<p>No findings above the confidence threshold.</p>'}

<div class="footer">Generated by ai-sast {esc(__version__)}. Findings are leads to verify, not proof:
the model can be wrong in both directions.</div>
</body></html>
"""
