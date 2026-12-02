# syntax=docker/dockerfile:1
FROM node:24.22.2-alpine AS ui
WORKDIR /ui
COPY apps/frontend/package*.json apps/frontend/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY apps/frontend/ ./
RUN VITE_PUBLIC_BANK_DEMO=true SADE_UI_MOCKS=false npm run build && npm run check:offline

FROM python:3.12-slim AS generator
COPY --from=ghcr.io/astral-sh/uv:0.11.32 /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/venv UV_LINK_MODE=copy PATH="/opt/venv/bin:$PATH"
WORKDIR /workspace
COPY pyproject.toml uv.lock ./
COPY apps/code-worker/ apps/code-worker/
COPY apps/analysis-worker/ apps/analysis-worker/
COPY apps/backend/ apps/backend/
COPY libs/sade-common/ libs/sade-common/
COPY docs/contracts/ docs/contracts/
COPY packages/ packages/
RUN uv sync --frozen --no-dev --all-packages
RUN UV_PROJECT_ENVIRONMENT=/opt/server uv sync --frozen --no-dev --no-editable --package sade-backend
COPY deploy/public-bank/data/ deploy/public-bank/data/
COPY deploy/public-bank/snapshot.py deploy/public-bank/evidence.py deploy/public-bank/native_seed.py deploy/public-bank/
COPY deploy/public-bank/dataset/ /release-data/
RUN mkdir -p /image-data \
 && gzip -dc /release-data/native.json.gz > /image-data/native.json \
 && gzip -dc /release-data/bank.json.gz > /image-data/bank.json \
 && cd /image-data && sha256sum -c /release-data/SHA256SUMS

FROM generator AS seed
COPY db/postgres/migrations/ db/postgres/migrations/
COPY deploy/public-bank/operator_init.py deploy/public-bank/
CMD ["python", "deploy/public-bank/operator_init.py"]

FROM python:3.12-slim
ENV PATH="/opt/server/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 \
    SADE_DEMO_SNAPSHOT=/app/data/bank.json SADE_DEMO_UI=/app/ui SADE_DEMO_COUNTER_FILE=/quota/requests.sqlite
COPY --from=generator /opt/server /opt/server
COPY --from=generator /image-data/bank.json /app/data/bank.json
COPY --from=ui /ui/dist/ /app/ui/
WORKDIR /app
COPY deploy/public-bank/server.py deploy/public-bank/public_chat.py deploy/public-bank/native_reads.py deploy/public-bank/snapshot.py ./
RUN chmod 0755 /app /app/data \
 && chmod 0444 /app/data/bank.json \
 && mkdir /quota && chown 10001:10001 /quota
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health',timeout=4).close()"]
CMD ["uvicorn","server:create_app","--factory","--host","0.0.0.0","--port","8080","--no-access-log","--no-proxy-headers"]
