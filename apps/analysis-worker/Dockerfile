FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.11.32 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /workspace
# uv reads every workspace member's pyproject.toml, even for members it does not install.
COPY pyproject.toml uv.lock ./
COPY apps/backend/pyproject.toml apps/backend/
COPY apps/code-worker/pyproject.toml apps/code-worker/
COPY libs/sade-common libs/sade-common
COPY apps/analysis-worker apps/analysis-worker
RUN uv sync --frozen --no-dev --no-editable --package sade-analysis-worker

# The image keeps only the installed environment: not uv, its download cache or the source tree.
FROM python:3.12-slim
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1
COPY --from=build /opt/venv /opt/venv
WORKDIR /workspace
CMD ["sade-analysis-worker"]
