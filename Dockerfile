# Multi-stage production image for the stateless Korgi APNs push relay.
# Build: docker build -t korgi-push-relay .

# ---------- Build stage ----------
FROM python:3.12-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.12.5 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY pyproject.toml uv.lock .python-version ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev

COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev

# ---------- Runner stage ----------
FROM python:3.12-slim-bookworm AS runner

ARG KORGI_VERSION=""

LABEL org.opencontainers.image.title="Korgi Push Relay" \
      org.opencontainers.image.description="Stateless APNs push notification relay for self-hosted Korgi servers" \
      org.opencontainers.image.source="https://github.com/korgisi/push-relay" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${KORGI_VERSION}"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 1001 app && \
    useradd --system --uid 1001 --gid app appuser

WORKDIR /app

COPY --from=builder --chown=appuser:app /app /app

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT="8080"

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import os, sys, urllib.request; port = os.environ.get('PORT', '8080'); sys.exit(0 if urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=3).status == 200 else 1)"]

CMD ["python", "-m", "src.main"]
