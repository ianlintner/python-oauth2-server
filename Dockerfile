# syntax=docker/dockerfile:1
# `python:3.12-slim` pinned to the reviewed OCI manifest digest.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

LABEL org.opencontainers.image.title="python-oauth2-server" \
      org.opencontainers.image.description="OAuth 2.0 and OpenID Connect server" \
      org.opencontainers.image.source="https://github.com/ianlintner/python-oauth2-server" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OAUTH2_WORKERS=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

RUN groupadd --gid 10001 oauth2 \
    && useradd --uid 10001 --gid oauth2 --create-home --home-dir /app oauth2

WORKDIR /app

# Install locked production dependencies before application source to retain
# Docker's dependency-layer cache across source-only builds.
# The `mongo` extra is required: production runs against Azure Cosmos DB for
# MongoDB, and `MongoStorage` imports `motor` lazily at startup.
COPY pyproject.toml uv.lock ./
COPY --from=ghcr.io/astral-sh/uv:0.10.12@sha256:72ab0aeb448090480ccabb99fb5f52b0dc3c71923bffb5e2e26517a1c27b7fec /uv /usr/local/bin/uv
RUN uv sync --frozen --no-dev --extra mongo --extra otel --no-install-project

COPY README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --extra mongo --extra otel \
    && chown -R oauth2:oauth2 /app

USER oauth2

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"OAUTH2_PORT\", \"8080\")}/health', timeout=3)"]

# Production settings must include OAUTH2_JWT_SECRET and OAUTH2_PUBLIC_URL.
# The app validates insecure JWT secrets before binding its listener.
CMD ["python", "-m", "oauth2_server"]
