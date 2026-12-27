from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".kt": "kotlin",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".rs": "rust",
    ".swift": "swift",
    ".scala": "scala",
    ".sh": "shell",
    ".bash": "shell",
}

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "third_party", "dist", "build", "out", "target",
    ".venv", "venv", "__pycache__", ".next", ".nuxt", "coverage", ".tox", ".mypy_cache",
}
SKIP_FILE = re.compile(r"(\.min\.(js|css)$|\.bundle\.js$|\.gen\.\w+$|_pb2\.py$|\.d\.ts$)")
MAX_BYTES = 200_000


@dataclass
class SourceFile:
    path: str  # relative to the scan root, forward slashes
    language: str
    text: str
    changed_lines: set[int] | None = None  # None means the whole file is in scope

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass
class Workspace:
    root: Path
    files: dict[str, SourceFile] = field(default_factory=dict)


def _git(root: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout


def _candidate_paths(root: Path) -> list[str]:
    listed = _git(root, "ls-files", "-co", "--exclude-standard")
    if listed is not None:
        return [p for p in listed.splitlines() if p]
    paths = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            paths.append(Path(dirpath, name).relative_to(root).as_posix())
    return paths


def changed_lines(root: Path, base: str) -> dict[str, set[int]]:
    """Map each file changed since `base` to the line numbers added or modified."""
    diff = _git(root, "diff", "-U0", "--diff-filter=ACMR", "--relative", f"{base}...HEAD")
    if diff is None:
        raise ValueError(f"git diff against {base!r} failed; is {root} a git repo with that ref?")
    result: dict[str, set[int]] = {}
    current = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current = line[6:] if line.startswith("+++ b/") else None
            if current:
                result.setdefault(current, set())
        elif line.startswith("@@") and current:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start, count = int(m.group(1)), int(m.group(2) or 1)
                result[current].update(range(start, start + count))
    return result


def discover(root: Path, diff_base: str | None = None) -> Workspace:
    root = root.resolve()
    if not root.is_dir():
        # A typo'd path otherwise scans nothing and reports "no findings", which reads like a clean bill
        # of health. Fail loudly instead.
        raise ValueError(f"{root} is not a directory")
    ws = Workspace(root=root)
    scope = changed_lines(root, diff_base) if diff_base else None
    for rel in _candidate_paths(root):
        if scope is not None and rel not in scope:
            continue
        p = Path(rel)
        if any(part in SKIP_DIRS for part in p.parts) or SKIP_FILE.search(p.name):
            continue
        language = LANGUAGES.get(p.suffix.lower())
        if not language:
            continue
        full = root / p
        try:
            if full.stat().st_size > MAX_BYTES:
                continue
            text = full.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        ws.files[rel] = SourceFile(rel, language, text, scope.get(rel) if scope else None)
    return ws
