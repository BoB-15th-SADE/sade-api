FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.11.32 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /workspace
# uv reads every workspace member's pyproject.toml, even for members it does not install.
COPY pyproject.toml uv.lock ./
COPY apps/code-worker/pyproject.toml apps/code-worker/
COPY apps/analysis-worker/pyproject.toml apps/analysis-worker/
COPY libs/sade-common libs/sade-common
COPY apps/backend apps/backend
RUN uv sync --frozen --no-dev --no-editable --package sade-backend

# The image keeps only the installed environment: not uv, its download cache or the source tree.
FROM python:3.12-slim
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1
COPY --from=build /opt/venv /opt/venv
WORKDIR /workspace
# The migrate service runs this image on these files.
COPY db/postgres/migrations db/postgres/migrations
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=6 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"
CMD ["uvicorn", "sade_backend.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
