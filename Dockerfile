# syntax=docker/dockerfile:1
# CLI image for CI/CD: `docker run --rm -v "$PWD:/src" ai-sast scan . ...`
# The image contains only the scanner; the code to scan is mounted at /src at run time.
# A model is reached over the network: Ollama's hosted API with an API key, or a server you run.

# Same uv release as the one the lock file is maintained with; keep them in step.
FROM ghcr.io/astral-sh/uv:0.11.6 AS uv

FROM python:3.13-slim-bookworm

# git: file discovery lists the checkout with `git ls-files` and --diff reads its history.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
# The container runs as root, so a checkout owned by the CI user would otherwise be rejected by
# git ("dubious ownership") and discovery would silently fall back to a plain walk that ignores
# .gitignore. This setting lives only inside the image.
RUN git config --system --add safe.directory '*'

COPY --from=uv /uv /uvx /usr/local/bin/
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PATH="/app/.venv/bin:$PATH" \
    # The scanner already passes --metrics=off; this also stops Semgrep's version check, so a
    # scan makes no network call that the user did not ask for.
    SEMGREP_ENABLE_VERSION_CHECK=0

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# --extra semgrep is required: a plain `uv sync` removes Semgrep from the environment.
# The cache mount keeps uv's download cache (about a third of the image) out of the layer.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --extra semgrep

# Mount the project here. WORKDIR /src makes `ai-sast scan .` scan the checkout.
WORKDIR /src
ENTRYPOINT ["ai-sast"]
CMD ["--help"]
