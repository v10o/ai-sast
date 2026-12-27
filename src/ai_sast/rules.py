"""Candidate generation: fast, high-recall rules whose hits the LLM later triages."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from ai_sast.discovery import Workspace
from ai_sast.models import Candidate

ALL = None  # rule applies to every language
CUSTOM_ID_PREFIX = "ai-sast-custom-"  # ids of rules generated from plain English (custom_rules.py)


@dataclass(frozen=True)
class Rule:
    id: str
    languages: frozenset[str] | None
    pattern: re.Pattern
    message: str
    severity: str
    cwe: str


def _r(id, langs, pattern, message, severity, cwe):
    return Rule(id, frozenset(langs) if langs else None, re.compile(pattern), message, severity, cwe)


JS = {"javascript", "typescript"}

BUILTIN_RULES = [
    # Injection
    _r("py-eval", {"python"}, r"\b(eval|exec)\s*\(", "Dynamic code execution", "high", "CWE-95"),
    _r("py-shell", {"python"}, r"subprocess\.\w+\(.*shell\s*=\s*True|os\.(system|popen)\s*\(",
       "Shell command execution", "high", "CWE-78"),
    _r("py-sql-format", {"python"}, r"\.execute(many)?\s*\(\s*(f[\"']|[\"'].*[\"']\s*(%|\.format|\+))",
       "SQL built with string formatting", "high", "CWE-89"),
    _r("js-eval", JS, r"\b(eval|new Function)\s*\(", "Dynamic code execution", "high", "CWE-95"),
    _r("js-exec", JS, r"\b(child_process\.)?(exec|execSync)\s*\(\s*(`|[^,)]*\+)", "Shell command built from strings",
       "high", "CWE-78"),
    _r("js-sql-concat", JS, r"\.(query|raw|execute)\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)",
       "SQL built with string interpolation", "high", "CWE-89"),
    _r("java-sql-concat", {"java", "kotlin"}, r"\.(executeQuery|executeUpdate|execute|prepareStatement)\s*\(\s*\"[^\"]*\"\s*\+",
       "SQL built with string concatenation", "high", "CWE-89"),
    _r("java-exec", {"java", "kotlin"}, r"Runtime\.getRuntime\(\)\.exec\s*\(|new ProcessBuilder\s*\(",
       "OS command execution", "medium", "CWE-78"),
    _r("go-sql-sprintf", {"go"}, r"\.(Query|Exec|QueryRow)(Context)?\s*\([^)]*fmt\.Sprintf",
       "SQL built with fmt.Sprintf", "high", "CWE-89"),
    _r("php-injection", {"php"}, r"\b(eval|system|shell_exec|passthru|exec)\s*\(\s*\$", "Code/command injection",
       "high", "CWE-78"),
    # XSS
    _r("js-dom-xss", JS, r"\.(innerHTML|outerHTML)\s*=|document\.write\s*\(|dangerouslySetInnerHTML",
       "HTML sink that can cause XSS", "medium", "CWE-79"),
    _r("py-template-xss", {"python"}, r"(Markup|mark_safe|render_template_string)\s*\(|\|\s*safe\b",
       "Template output marked safe", "medium", "CWE-79"),
    # Deserialization
    _r("py-deserialize", {"python"}, r"\b(pickle|cPickle|marshal|shelve)\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)",
       "Unsafe deserialization", "high", "CWE-502"),
    _r("java-deserialize", {"java", "kotlin"}, r"new ObjectInputStream\s*\(|\.readObject\s*\(", "Java deserialization",
       "high", "CWE-502"),
    # Path traversal / SSRF
    _r("path-join-input", ALL, r"(open|readFile|readFileSync|sendFile|send_file|File)\s*\([^)]*(req\.|request\.|params|query|args)",
       "File access with request-controlled path", "high", "CWE-22"),
    _r("ssrf", ALL, r"(requests\.(get|post)|fetch|axios\.(get|post)|urlopen|http\.Get)\s*\([^)]*(req\.|request\.|params|query|args)",
       "Outbound request to request-controlled URL", "medium", "CWE-918"),
    # Crypto / TLS
    _r("weak-hash", ALL, r"\b(md5|sha1)\b\s*\(|MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"|createHash\(\s*['\"](md5|sha1)",
       "Weak hash algorithm", "low", "CWE-328"),
    _r("tls-disabled", ALL, r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true",
       "TLS certificate verification disabled", "medium", "CWE-295"),
    _r("insecure-random", JS | {"python"}, r"Math\.random\(\)|\brandom\.(random|randint|choice)\(",
       "Non-cryptographic RNG (check if used for secrets)", "low", "CWE-338"),
    # Secrets / config
    _r("hardcoded-secret", ALL,
       r"""(?i)(api[_-]?key|secret|token|passw(or)?d)\w*["']?\s*[:=]\s*["'][^"'\s]{8,}["']""",
       "Hardcoded credential", "high", "CWE-798"),
    _r("debug-enabled", {"python"}, r"\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True", "Debug mode enabled", "low", "CWE-489"),
    _r("cors-wildcard", ALL, r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*|origin\s*:\s*['\"]\*['\"]",
       "Wildcard CORS", "low", "CWE-942"),
]


# Values that are obviously not real credentials: fixtures, placeholders, env indirection.
# Flagging these buries the handful of genuine hardcoded secrets in a wall of test noise.
PLACEHOLDER_SECRET = re.compile(
    r"""(?ix)^(?:
        <[^>]*>                                   # <REDACTED>, <your-key>, <token>
      | \$\{[^}]*\}                              # ${API_KEY}
      | \{\{[^}]*\}\}                            # {{ api_key }}
      | %\(?\w+\)?s?                             # %s, %(key)s
      | (?:x{4,}|\*{3,}|\.{3,}|-{3,}|0{6,})       # xxxxxxxx, ****, ...
      | (?:[\w.-]*[-_.])?(?:your|my|insert|replace|change|changeme|redacted|placeholder|example|sample|
            dummy|fixture|mock|stub|todo|fixme)[-_\w.]*
      | (?:super[-_.])?(?:secret|token|password|passwd|pass|apikey|api[-_.]key|key|value|credential)
        (?:[-_.](?:value|here|goes|key|token|secret))*   # secret, super-secret-value, key-here
    )$"""
)


def _looks_like_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_SECRET.match(value.strip()))


def _hardcoded_is_placeholder(line: str) -> bool:
    """True when every quoted value `hardcoded-secret` could have matched is a fixture, not a credential.

    Known key prefixes (sk_live_, AKIA, ghp_, ...) always count as real: a realistically-shaped key is
    worth reporting even if it turns out to be a test value, since that is what triage is for.
    """
    values = re.findall(r"""["']([^"'\s]{8,})["']""", line)
    if not values:
        return False
    if any(REAL_KEY_PREFIX.match(v) for v in values):
        return False
    return all(_looks_like_placeholder(v) for v in values)


REAL_KEY_PREFIX = re.compile(r"(?i)^(sk[-_]|pk[-_]|rk[-_]|AKIA|ASIA|gh[pousr]_|xox[abprs]-|AIza|eyJ|glpat-|npm_|"
                             r"SG\.|-----BEGIN)")


def run_builtin(ws: Workspace) -> list[Candidate]:
    out = []
    for src in ws.files.values():
        for lineno, line in enumerate(src.lines, 1):
            if len(line) > 1000:
                continue
            for rule in BUILTIN_RULES:
                if rule.languages and src.language not in rule.languages:
                    continue
                m = rule.pattern.search(line)
                if not m:
                    continue
                if rule.id == "hardcoded-secret" and _hardcoded_is_placeholder(line):
                    continue
                out.append(Candidate(rule_id=rule.id, file=src.path, start_line=lineno, end_line=lineno,
                                     message=rule.message, severity=rule.severity, cwe=rule.cwe))
    return out


_SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def semgrep_exe() -> str | None:
    # Also look beside our own interpreter: `uv tool install` and scoped installs keep Semgrep in
    # ai-sast's private environment, which is not on PATH.
    return shutil.which("semgrep") or shutil.which("semgrep", path=str(Path(sys.executable).parent))


def run_semgrep(ws: Workspace, configs: list[str]) -> list[Candidate]:
    exe = semgrep_exe()
    if not exe:
        return []
    cmd = [exe, "scan", "--json", "--quiet", "--metrics=off"]
    for config in configs:
        cmd += ["--config", config]
    cmd.append(str(ws.root))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        data = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        print(f"warning: semgrep failed: {exc}", file=sys.stderr)
        return []
    out = []
    for r in data.get("results", []):
        try:
            rel = Path(r["path"]).resolve().relative_to(ws.root).as_posix()
        except ValueError:
            rel = r["path"]
        if rel not in ws.files:
            continue
        extra = r.get("extra", {})
        cwe = extra.get("metadata", {}).get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        m = re.match(r"CWE-\d+", cwe or "")
        check_id = r.get("check_id", "semgrep")
        # Semgrep prefixes local rule ids with their file path; keep just our id for plain-English rules.
        if CUSTOM_ID_PREFIX in check_id:
            check_id = check_id[check_id.index(CUSTOM_ID_PREFIX):]
        out.append(Candidate(
            rule_id=check_id, file=rel,
            start_line=r["start"]["line"], end_line=r["end"]["line"],
            message=extra.get("message", "")[:500],
            severity=_SEMGREP_SEVERITY.get(extra.get("severity", ""), "medium"),
            cwe=m.group(0) if m else "", engine="semgrep",
        ))
    return out


def collect(ws: Workspace, use_semgrep: bool, semgrep_configs: list[str]) -> list[Candidate]:
    candidates = run_builtin(ws)
    if use_semgrep:
        candidates += run_semgrep(ws, semgrep_configs)
    # Restrict to changed lines in diff mode.
    scoped = []
    for c in candidates:
        changed = ws.files[c.file].changed_lines
        if changed is None or any(n in changed for n in range(c.start_line, c.end_line + 1)):
            scoped.append(c)
    # Several rules can fire on one line; triage it once per (line, CWE).
    seen, unique = set(), []
    for c in sorted(scoped, key=lambda c: (c.engine != "semgrep", c.file, c.start_line)):
        key = (c.file, c.start_line, c.cwe or c.rule_id)
        if key not in seen:
            seen.add(key)
            unique.append(c)
    return unique
