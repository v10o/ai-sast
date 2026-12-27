from __future__ import annotations

import re

from ai_sast.discovery import SourceFile

_IMPORT = re.compile(r"^\s*(import |from \S+ import |#include|using |require\(|const \w+ = require\(|package )")


def numbered(lines: list[str], start: int, end: int) -> str:
    """Render lines[start-1:end] with 1-based line numbers, the format every prompt uses."""
    width = len(str(end))
    return "\n".join(f"{i:>{width}} | {lines[i - 1]}" for i in range(start, end + 1))


def imports(src: SourceFile, limit: int = 25) -> str:
    found = [line for line in src.lines[:200] if _IMPORT.match(line)]
    return "\n".join(found[:limit])


def snippet(src: SourceFile, start_line: int, end_line: int, radius: int) -> tuple[str, int, int]:
    """A window around the flagged lines, widened to the enclosing indentation block when cheap."""
    lines = src.lines
    if not lines:
        return "", 1, 1
    start = max(1, start_line - radius)
    end = min(len(lines), end_line + radius)

    # Walk up to the nearest less-indented header line (def/function/method) so the model sees the signature.
    target = lines[start_line - 1] if start_line <= len(lines) else ""
    indent = len(target) - len(target.lstrip())
    for i in range(start_line - 1, max(0, start_line - 1 - radius * 3), -1):
        line = lines[i - 1]
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            if re.search(r"\b(def|function|func|fn|class|public|private|protected|static)\b|=>", line):
                start = min(start, i)
                break
    return numbered(lines, start, end), start, end
