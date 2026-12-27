"""Local model client. Talks to Ollama's native API or any OpenAI-compatible local server."""

from __future__ import annotations

import json
import re
import threading
from typing import Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from ai_sast.config import Config
from ai_sast.tokens import LiveTokens, TokenMeter, usage_from

T = TypeVar("T", bound=BaseModel)


class LLMError(RuntimeError):
    pass


class JSONModel(Protocol):
    def complete(self, system: str, user: str, schema: type[T]) -> T: ...


class MeteredLLM:
    """Wraps any JSONModel so its requests count against the TokenMeter.

    LocalLLM meters itself; this covers injected models (tests, custom adapters) so limit and
    totals behave the same regardless of the transport."""

    def __init__(self, inner: JSONModel, meter: TokenMeter):
        self.inner = inner
        self.meter = meter

    def complete(self, system: str, user: str, schema: type[T]) -> T:
        prompt_chars = len(system) + len(user)
        if not self.meter.reserve(prompt_chars):
            raise LLMError(f"token limit reached ({self.meter.total:,} of {self.meter.limit:,} tokens)")
        result = self.inner.complete(system, user, schema)
        self.meter.add_response({}, prompt_chars)
        return result

    def abort(self) -> None:
        abort = getattr(self.inner, "abort", None)
        if abort:
            abort()


def _extract_json(text: str) -> str:
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    fenced = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fenced:
        return fenced.group(1).strip()
    start = min((i for i in (text.find("{"), text.find("[")) if i >= 0), default=-1)
    return text[start:] if start >= 0 else text


class LocalLLM:
    def __init__(self, cfg: Config, meter: TokenMeter | None = None, live: bool = False):
        self.cfg = cfg
        self.meter = meter if meter is not None else TokenMeter()
        self.live = LiveTokens(self.meter) if live else None
        headers = {"Authorization": f"Bearer {cfg.api_key}"} if cfg.api_key else {}
        self.http = httpx.Client(timeout=cfg.timeout, headers=headers)
        self._thinks: bool | None = None
        self._closed = threading.Event()

    def abort(self) -> None:
        """Stop in-flight requests so worker threads finish instead of blocking process exit."""
        self._closed.set()
        self.http.close()

    def _ollama_thinks(self) -> bool:
        # Thinking models spend minutes reasoning per call and can leave `content` empty under a format
        # constraint, so thinking is off unless --think; only send the flag to models that support it.
        if self._thinks is None:
            try:
                show = self.http.post(f"{self.cfg.base_url}/api/show", json={"model": self.cfg.model}).json()
                self._thinks = "thinking" in show.get("capabilities", [])
            except (httpx.HTTPError, ValueError):
                self._thinks = False
        return self._thinks

    def _chat(self, messages: list[dict], schema: dict) -> str:
        cfg = self.cfg
        if self._closed.is_set():
            raise LLMError("scan interrupted")
        try:
            if cfg.provider == "ollama":
                body = {
                    "model": cfg.model,
                    "messages": messages,
                    "stream": False,
                    "format": schema,  # grammar-constrained decoding
                    "options": {"temperature": 0, "num_ctx": cfg.num_ctx},
                }
                if self._ollama_thinks():
                    body["think"] = cfg.think
                resp = self.http.post(f"{cfg.base_url}/api/chat", json=body)
                resp.raise_for_status()
                data = resp.json()
                return data["message"]["content"], usage_from(data)
            resp = self.http.post(f"{cfg.base_url}/chat/completions", json={
                "model": cfg.model,
                "messages": messages,
                "temperature": 0,
                "response_format": {"type": "json_schema", "json_schema": {"name": "result", "schema": schema}},
            })
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"], usage_from(data)
        except httpx.HTTPStatusError as exc:
            raise LLMError(f"{exc.response.status_code} from {cfg.base_url}: {exc.response.text[:300]}") from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"cannot reach {cfg.base_url}: {exc}") from exc

    def complete(self, system: str, user: str, schema: type[T]) -> T:
        json_schema = schema.model_json_schema()
        # Some models served through Ollama (notably :cloud ones) ignore `format`, so state the schema too.
        user = f"{user}\n\nRespond with a single JSON object matching this JSON Schema exactly:\n{json.dumps(json_schema)}"
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        last_error = ""
        for _ in range(2):
            prompt_chars = sum(len(m["content"]) for m in messages)
            if not self.meter.reserve(prompt_chars):
                raise LLMError(
                    f"token limit reached ({self.meter.total:,} of {self.meter.limit:,} tokens)")
            raw, usage = self._chat(messages, json_schema)
            if self.live:
                self.live.add(usage, prompt_chars)
            else:
                self.meter.add_response(usage, prompt_chars)
            try:
                return schema.model_validate(json.loads(_extract_json(raw)))
            except (json.JSONDecodeError, ValidationError) as exc:
                last_error = str(exc)[:500]
                messages += [
                    {"role": "assistant", "content": raw},
                    {"role": "user", "content": f"That was not valid JSON for the schema: {last_error}\nReply with only the corrected JSON."},
                ]
        raise LLMError(f"model returned invalid JSON twice: {last_error}")

    def check(self) -> str:
        """Confirm the server is up and the model is available; returns a short status line."""
        cfg = self.cfg
        try:
            if cfg.provider == "ollama":
                tags = self.http.get(f"{cfg.base_url}/api/tags").json().get("models", [])
                names = {m["name"] for m in tags} | {m["name"].removesuffix(":latest") for m in tags}
                if cfg.model not in names:
                    raise LLMError(f"model {cfg.model!r} is not pulled. Run: ollama pull {cfg.model}")
            else:
                self.http.get(f"{cfg.base_url}/models").raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(f"cannot reach {cfg.base_url}: {exc}") from exc
        return f"{cfg.provider} at {cfg.base_url}, model {cfg.model}"
