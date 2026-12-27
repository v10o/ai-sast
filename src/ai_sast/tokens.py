"""Accounting of tokens sent to and received from the model.

Ollama reports usage as `prompt_eval_count` / `eval_count` on each chat response; OpenAI-compatible
servers use `usage.prompt_tokens` / `usage.completion_tokens`. Servers that report nothing get an
estimate at `CHARS_PER_TOKEN`.

The totals feed the live progress display, the `tokens` block in the report stats, and the token
limit: `reserve()` is called before a request with the tokens the call is expected to use, and
returns False when the scan is at or above `limit`. Callers then degrade the way they handle model
failures — untriaged candidates, unreviewed chunks — instead of crashing. A limit of 0 (the arg
`--token-limit 0`) means unlimited.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable

CHARS_PER_TOKEN = 4
DEFAULT_TOKEN_LIMIT = 1_000_000

# Output side assumed for a call whose answer size cannot be known up front. Thinking models
# (`--think`) can answer at many times this size; the count is corrected on the real response.
TYPICAL_COMPLETION_TOKENS = 300

# Share of the total budget triage may spend when a review stage follows. Triage sees every rule hit,
# so without a share it consumes the whole budget and the review (the part that finds bugs rules
# cannot express, and the only stage --focus affects) never runs.
TRIAGE_SHARE = 0.4


class TokenMeter:

    def __init__(self, limit: int = DEFAULT_TOKEN_LIMIT):
        self.limit = limit
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.calls = 0
        self.estimated = 0  # responses that reported no usage counts
        self.deferred = 0  # requests skipped because the limit was already spent
        self.phase_limit: int | None = None  # extra cap for the current stage, or None
        # Called after every recorded response (outside the lock), e.g. to push live totals to a UI.
        self.on_update: Callable[[], None] | None = None
        self._lock = threading.Lock()

    @property
    def total(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def add_response(self, usage: dict, prompt_chars: int = 0) -> None:
        """Record one model response. `usage` comes from usage_from(); empty means estimate."""
        with self._lock:
            prompt, completion = usage.get("prompt_tokens"), usage.get("completion_tokens")
            if prompt is None and completion is None:
                self.estimated += 1
                self.prompt_tokens += max(1, prompt_chars // CHARS_PER_TOKEN)
            else:
                self.prompt_tokens += prompt or 0
                self.completion_tokens += completion or 0
                self.calls += 1
        if self.on_update:
            self.on_update()  # outside the lock: listeners may read summary()

    def reserve(self, prompt_chars: int, completion: int = TYPICAL_COMPLETION_TOKENS) -> bool:
        """Claim before a model request. False: this call would push the scan over `limit`, so
        skip it and degrade (untriaged candidate, unreviewed chunk) instead of crashing."""
        caps = [cap for cap in (self.limit, self.phase_limit) if cap]
        if not caps:
            return True
        ceiling = min(caps)
        prompt = max(1, (prompt_chars + CHARS_PER_TOKEN - 1) // CHARS_PER_TOKEN)
        with self._lock:
            allowed = self.total + prompt + completion <= ceiling
            if not allowed:
                self.deferred += 1
        return allowed

    def budget(self) -> int:
        """The effective ceiling right now: the tighter of the total limit and the current phase cap."""
        caps = [cap for cap in (self.limit, self.phase_limit) if cap]
        return min(caps) if caps else 0

    def summary(self) -> dict:
        with self._lock:
            out = {"prompt": self.prompt_tokens, "completion": self.completion_tokens,
                   "total": self.total, "calls": self.calls, "limit": self.limit}
            if self.phase_limit:
                out["triage_share"] = self.phase_limit
            if self.limit:
                out["fraction_of_limit"] = round(self.total / self.limit, 3)
                if self.total >= self.limit or self.deferred:
                    out["limit_reached"] = True
            if self.estimated:
                out["estimated"] = self.estimated
            if self.deferred:
                out["deferred"] = self.deferred
            return out


class LiveTokens:
    """One status line, rewritten in place on the terminal while the scan runs."""

    def __init__(self, meter: TokenMeter, stream=sys.stderr):
        self.stream = stream
        self.meter = meter
        self._last = ""
        self._lock = threading.Lock()

    def _line(self) -> str:
        if self.meter.limit:
            pct = 100 * self.meter.total / self.meter.limit
            return f"{self.meter.total:,} tokens ({min(pct, 999.9):.1f}% of {self.meter.limit:,})"
        return f"{self.meter.total:,} tokens (no limit)"

    def update(self) -> None:
        with self._lock:
            line = f"ai-sast: tokens {self._line()}"
            # Pad only when the new line is shorter, to erase the tail of the previous one.
            self.stream.write(f"\r{line}{' ' * max(len(self._last) - len(line), 0)}")
            self._last = line

    def add(self, usage: dict, prompt_chars: int = 0) -> None:
        self.meter.add_response(usage, prompt_chars)
        self.update()

    def finish(self) -> None:
        with self._lock:
            line = f"ai-sast: usage {self._line()}"
            self.stream.write(f"\r{line}{' ' * max(len(self._last) - len(line), 0)}\n")
            self._last = ""

    def interrupt(self) -> None:
        """Finish the in-place line so the next message (and the shell prompt) starts on its own row."""
        with self._lock:
            if not self._last:
                return
            self.stream.write("\n")
            self._last = ""


def usage_from(payload: dict) -> dict:
    """The usage counts of one chat response, or None on a side the server reported no count for."""
    # Ollama: prompt_eval_count / eval_count at the top level.
    # OpenAI-compatible: usage.prompt_tokens / usage.completion_tokens.
    openai = payload.get("usage") or {}
    prompt = payload.get("prompt_eval_count", openai.get("prompt_tokens"))
    completion = payload.get("eval_count", openai.get("completion_tokens"))
    return {"prompt_tokens": prompt, "completion_tokens": completion}
