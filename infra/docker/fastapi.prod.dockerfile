# ©AngelaMos | 2026
# fastapi.prod.dockerfile
#
# Multi-stage production Dockerfile for the FastAPI backend
#
# Builder stage: python:3.14-slim with uv, compiles
# requirements from pyproject.toml with ml extras and
# installs to /app/deps. Runtime stage: python:3.14-slim
# with libpq5 and curl, copies the dependency tree to a
# non-root appuser site-packages path, copies backend source
# and entrypoint, creates model directory, and runs uvicorn
# without --reload. Includes a HEALTHCHECK on /health.
# Connects to compose.yml, entrypoint.sh

FROM python:3.14-slim AS builder

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev && \
    rm -rf /var/lib/apt/lists/*

COPY backend/pyproject.toml backend/uv.lock ./
ENV UV_PROJECT_ENVIRONMENT=/app/venv
RUN uv sync --locked --no-dev --extra ml --no-install-project

FROM python:3.14-slim

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    libpq5 \
    curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -m -u 1000 appuser

COPY --from=builder /app/venv /app/venv
ENV PATH="/app/venv/bin:$PATH"

COPY backend/ .
COPY infra/docker/entrypoint.sh /app/entrypoint.sh

RUN mkdir -p /app/data/models && \
    chmod +x /app/entrypoint.sh && \
    chown appuser:appuser /app /app/data /app/data/models
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=180s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["uvicorn", "app.factory:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
