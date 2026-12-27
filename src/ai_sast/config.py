from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

DEFAULT_BASE_URLS = {
    "ollama": "http://localhost:11434",
    # llama.cpp server, LM Studio, vLLM and other OpenAI-compatible local servers.
    "openai": "http://localhost:8080/v1",
}

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


@dataclass
class Config:
    provider: str = "ollama"
    base_url: str = ""
    model: str = "deepseek-v4.1-flash:cloud"
    api_key: str = ""
    num_ctx: int = 16384
    timeout: float = 600.0
    workers: int = 1
    allow_remote: bool = False
    think: bool = False
    redact: bool = True

    triage: bool = True
    review: bool = True
    max_review_files: int = 20
    min_confidence: float = 0.5
    context_lines: int = 40

    use_semgrep: bool = True
    semgrep_config: str = "p/default"
    include_false_positives: bool = False
    verbose: bool = False

    def __post_init__(self) -> None:
        if not self.base_url:
            self.base_url = DEFAULT_BASE_URLS[self.provider]
        self.base_url = self.base_url.rstrip("/")

    @classmethod
    def from_env(cls, **overrides) -> Config:
        env = {
            "provider": os.environ.get("AI_SAST_PROVIDER"),
            "base_url": os.environ.get("AI_SAST_BASE_URL"),
            "model": os.environ.get("AI_SAST_MODEL"),
            "api_key": os.environ.get("AI_SAST_API_KEY"),
        }
        values = {k: v for k, v in env.items() if v}
        values.update({k: v for k, v in overrides.items() if v is not None})
        return cls(**values)

    @property
    def uses_llm(self) -> bool:
        return self.triage or self.review

    def check_locality(self) -> None:
        """Code must not leave the machine unless the user opts in."""
        if self.allow_remote:
            return
        host = urlparse(self.base_url).hostname or ""
        if host not in LOCAL_HOSTS and not host.endswith(".localhost"):
            raise ValueError(
                f"{self.base_url} is not a local endpoint; source code would leave this machine. "
                "Pass --allow-remote to permit it."
            )
