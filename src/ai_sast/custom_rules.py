"""Plain-English rules: `## Title` sections in a Markdown file, translated by the model into Semgrep rules.

The generated YAML is written next to the Markdown (rules.md -> rules.generated.yml) so people can read
and commit it. Each rule's block is keyed by a hash of its English text, so a rule is only re-translated
when someone edits it.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from ai_sast import prompts
from ai_sast.llm import JSONModel, LLMError
from ai_sast.rules import CUSTOM_ID_PREFIX

DEFAULT_RULES_FILE = "ai-sast-rules.md"
# Bump when the prompt or YAML shape changes, so cached translations are redone.
TRANSLATOR_VERSION = "1"

SEMGREP_LANGUAGES = {
    "python": ".py", "javascript": ".js", "typescript": ".ts", "java": ".java", "kotlin": ".kt", "go": ".go",
    "ruby": ".rb", "php": ".php", "csharp": ".cs", "c": ".c", "cpp": ".cpp", "rust": ".rs", "swift": ".swift",
    "scala": ".scala", "bash": ".sh",
}
_LANGUAGE_ALIASES = {"js": "javascript", "ts": "typescript", "tsx": "typescript", "jsx": "javascript", "py": "python",
                     "c#": "csharp", "c++": "cpp", "shell": "bash", "sh": "bash", "golang": "go"}
_SEVERITY_WORDS = {"critical": "ERROR", "high": "ERROR", "error": "ERROR", "medium": "WARNING", "warning": "WARNING",
                   "low": "INFO", "info": "INFO"}

TEMPLATE = """# Security rules for this project

Write each rule as a `##` heading followed by a plain-English description of what to catch.
ai-sast turns every rule into a Semgrep rule before scanning (saved in ai-sast-rules.generated.yml).
Optional lines in a rule: `Severity: high` (critical, high, medium, low) and `Languages: typescript, python`.

## Don't keep auth tokens in browser storage
Flag code that saves an access token, JWT, refresh token or session id with localStorage.setItem
or sessionStorage.setItem. Tokens there can be stolen by any XSS.
Severity: high

## Never log passwords or secrets
Flag logging calls (console.log, logger.info, print, log.debug and similar) whose arguments include
a variable or field named password, secret, token or apiKey.
Severity: medium
"""


@dataclass
class EnglishRule:
    title: str
    text: str
    severity: str = ""  # ERROR | WARNING | INFO, or empty to let the model choose
    languages: tuple[str, ...] = ()

    @property
    def slug(self) -> str:
        slug = re.sub(r"[^a-z0-9]+", "-", self.title.lower()).strip("-")[:60].strip("-")
        return slug or "rule"

    @property
    def rule_id(self) -> str:
        return CUSTOM_ID_PREFIX + self.slug

    @property
    def source_hash(self) -> str:
        key = json.dumps([TRANSLATOR_VERSION, self.title, self.text, self.severity, self.languages])
        return hashlib.sha256(key.encode()).hexdigest()[:16]


def parse_markdown(text: str) -> list[EnglishRule]:
    rules: list[EnglishRule] = []
    title, body = None, []

    def flush():
        if title is None:
            return
        severity, languages, lines = "", (), []
        for line in body:
            m = re.match(r"^\s*[-*]?\s*(severity|languages?)\s*:\s*(.+?)\s*$", line, re.I)
            if m and m.group(1).lower() == "severity":
                severity = _SEVERITY_WORDS.get(m.group(2).lower().strip("`*_ "), "")
            elif m:
                languages = tuple(lang for part in re.split(r"[,\s/]+", m.group(2).lower().strip("`*_ "))
                                  if (lang := _LANGUAGE_ALIASES.get(part, part)) in SEMGREP_LANGUAGES)
            else:
                lines.append(line)
        description = "\n".join(lines).strip() or title
        rules.append(EnglishRule(title, description, severity, languages))

    for line in text.splitlines():
        heading = re.match(r"^##\s+(.+?)\s*#*\s*$", line)
        if heading:
            flush()
            title, body = heading.group(1).strip(), []
        elif title is not None:
            body.append(line)
    flush()

    # Two headings with the same text would produce the same Semgrep id; number the repeats.
    seen: dict[str, int] = {}
    for rule in rules:
        n = seen.get(rule.slug, 0)
        seen[rule.slug] = n + 1
        if n:
            rule.title = f"{rule.title} ({n + 1})"
    return rules


class SemgrepDraft(BaseModel):
    """What the model returns; ai-sast builds the YAML from it, so the YAML structure is always valid."""

    languages: list[str] = Field(description="Semgrep language names, e.g. typescript, javascript, python")
    severity: Literal["ERROR", "WARNING", "INFO"]
    message: str = Field(description="One sentence shown to developers when the rule matches")
    cwe: str = Field(description="Closest CWE id such as CWE-922, or empty")
    patterns: list[str] = Field(description="Semgrep code patterns; the rule matches if ANY of them matches")
    exclude: list[str] = Field(description="Patterns that must NOT match (pattern-not); usually empty")
    inside: str = Field(description="Optional pattern the match must be inside (pattern-inside); usually empty")
    regex: str = Field(description="Only when no code pattern can express the rule: a regex; otherwise empty")
    example: str = Field(description="A short code snippet, in the first language, that this rule must flag")


@dataclass
class Translation:
    rule: EnglishRule
    yaml: str = ""
    error: str = ""


def _block(code: str, indent: int) -> str:
    """A YAML literal block (`|`) holding code exactly, whatever characters it contains."""
    code = textwrap.dedent(code).strip("\n")
    pad = " " * indent
    return "|\n" + "\n".join(pad + line if line.strip() else "" for line in code.splitlines())


def to_yaml(rule: EnglishRule, draft: SemgrepDraft) -> str:
    q = json.dumps  # JSON strings are valid YAML double-quoted scalars
    languages = [lang for lang in (_LANGUAGE_ALIASES.get(x.lower(), x.lower()) for x in draft.languages)
                 if lang in SEMGREP_LANGUAGES] or ["generic"]
    cwe = m.group(0).upper() if (m := re.search(r"CWE-\d+", draft.cwe, re.I)) else ""
    lines = [
        f"  - id: {rule.rule_id}",
        f"    languages: [{', '.join(languages)}]",
        f"    severity: {rule.severity or draft.severity}",
        f"    message: {q(draft.message.strip() or rule.title)}",
        "    metadata:",
        f"      cwe: {q(cwe)}",
        f"      ai-sast-rule: {q(rule.title)}",
        "    patterns:",
    ]
    codes = [p for p in draft.patterns if p.strip()]
    if codes:
        lines.append("      - pattern-either:")
        lines += [f"          - pattern: {_block(p, 14)}" for p in codes]
    elif draft.regex.strip():
        lines.append(f"      - pattern-regex: {q(draft.regex.strip())}")
    else:
        raise ValueError("the model returned no pattern")
    if draft.inside.strip():
        lines.append(f"      - pattern-inside: {_block(draft.inside, 10)}")
    lines += [f"      - pattern-not: {_block(p, 10)}" for p in draft.exclude if p.strip()]
    return "\n".join(lines)


def _wrap(rule: EnglishRule, body: str) -> str:
    return f"  # >>> {rule.source_hash} {rule.title}\n{body}\n  # <<< {rule.source_hash}"


def _cached_blocks(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    text = path.read_text()
    return {m.group(1): m.group(0) for m in re.finditer(r"  # >>> (\w+) .*?\n.*?  # <<< \1", text, re.S)}


def _check(semgrep: str, rule_yaml: str, draft: SemgrepDraft) -> str:
    """Empty if the rule parses and flags its own example; otherwise the problem, for the model to fix."""
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp, "rule.yml")
        config.write_text("rules:\n" + rule_yaml + "\n")
        lang = next((x for x in draft.languages if x.lower() in SEMGREP_LANGUAGES), "")
        sample = Path(tmp, "example" + SEMGREP_LANGUAGES.get(lang.lower(), ".txt"))
        sample.write_text(textwrap.dedent(draft.example).strip() + "\n")
        try:
            proc = subprocess.run([semgrep, "scan", "--json", "--quiet", "--metrics=off", "--config", str(config),
                                   str(sample)], capture_output=True, text=True, timeout=120)
            data = json.loads(proc.stdout or "{}")
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            return f"semgrep could not run the rule: {exc}"
    errors = [e.get("message", "").strip()[:600] for e in data.get("errors", [])]
    if errors:
        return "Semgrep rejected the rule:\n" + "\n".join(errors)
    if not data.get("results"):
        return "The rule is valid but does not match your own example, so it would never fire. " \
               "Make the patterns match code like the example (use $VARS and ... for the parts that vary)."
    return ""


def translate(rule: EnglishRule, llm: JSONModel, semgrep: str, project_languages: list[str]) -> Translation:
    prompt = prompts.TRANSLATE_RULE.format(
        title=rule.title, text=rule.text,
        severity=rule.severity or "choose ERROR, WARNING or INFO",
        languages=", ".join(rule.languages) or ", ".join(project_languages) or "choose the relevant ones",
    )
    problem = ""
    for _ in range(3):
        try:
            draft = llm.complete(prompts.TRANSLATE_SYSTEM,
                                 prompt + (f"\n\nYour previous attempt failed:\n{problem}\nFix it." if problem else ""),
                                 SemgrepDraft)
            body = to_yaml(rule, draft)
        except (LLMError, ValueError) as exc:
            problem = str(exc)
            continue
        problem = _check(semgrep, body, draft)
        if not problem:
            return Translation(rule, yaml=body)
    return Translation(rule, error=problem.splitlines()[0][:200] if problem else "translation failed")


def generated_path(md: Path) -> Path:
    return md.with_name(md.stem + ".generated.yml")


def compile_rules(md: Path, llm: JSONModel | None, semgrep: str | None, project_languages: list[str] = (),
                  force: bool = False, log=lambda msg: print(f"ai-sast: {msg}", file=sys.stderr)) -> Path | None:
    """Translate every rule in `md` (reusing cached ones) and return the YAML path, or None if no rule is usable."""
    rules = parse_markdown(md.read_text())
    out = generated_path(md)
    cached = {} if force else _cached_blocks(out)
    blocks, failed, translated = [], [], 0
    for rule in rules:
        if rule.source_hash in cached:
            blocks.append(cached[rule.source_hash])
            continue
        if llm is None or semgrep is None:
            failed.append((rule, "not translated yet (needs the model and Semgrep)"))
            continue
        log(f"translating rule \"{rule.title}\"")
        result = translate(rule, llm, semgrep, list(project_languages))
        if result.error:
            failed.append((rule, result.error))
        else:
            blocks.append(_wrap(rule, result.yaml))
            translated += 1

    for rule, why in failed:
        log(f"warning: rule \"{rule.title}\" skipped: {why}")
    header = (f"# Generated by ai-sast from {md.name}. Edit {md.name}, not this file.\n"
              "# Rules are re-translated only when their text changes; `ai-sast rules compile --force` redoes all.\n")
    skipped = "".join(f"# not translated: {rule.title}: {why}\n" for rule, why in failed)
    content = header + skipped + "rules:\n" + ("\n".join(blocks) + "\n" if blocks else "  []\n")
    # Only touch the file when something changed, so it doesn't churn in git.
    if not out.exists() or out.read_text() != content:
        out.write_text(content)
    log(f"{len(blocks)} of {len(rules)} plain-English rules ready in {out}"
        + (f" ({translated} newly translated)" if translated else ""))
    return out if blocks else None


def review_notes(rules: list[EnglishRule]) -> str:
    """The rules as review instructions, for issues a code pattern cannot capture."""
    if not rules:
        return ""
    items = "\n".join(f"- {r.title}: {' '.join(r.text.split())}" for r in rules)
    return f"\nAlso check these project-specific rules written by the team:\n{items}\n"
