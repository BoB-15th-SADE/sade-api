# Build context is the repository root (compose.yaml). Dockerfile.dockerignore next to this file limits it
# to apps/frontend and deploy/nginx, so local node_modules never reach the image.

# Exact patch release: 24.22.1+ fixes CVE-2026-111497 (Brotli decoder). Bump only to releases at least 7 days old.
FROM node:24.22.2-alpine AS build
WORKDIR /app
COPY apps/frontend/package.json apps/frontend/package-lock.json apps/frontend/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY apps/frontend/ ./
# true bakes the fake API into the image (demo without backend v1). Default: off.
ARG SADE_UI_MOCKS=false
ARG VITE_PUBLIC_BANK_DEMO=false
RUN SADE_UI_MOCKS=$SADE_UI_MOCKS VITE_PUBLIC_BANK_DEMO=$VITE_PUBLIC_BANK_DEMO npm run build \
 && if [ "$SADE_UI_MOCKS" != "true" ]; then npm run check:offline; fi

FROM nginx:1.27-alpine
RUN apk add --no-cache openssl
COPY deploy/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY deploy/nginx/10-dev-cert.sh /docker-entrypoint.d/10-dev-cert.sh
RUN chmod +x /docker-entrypoint.d/10-dev-cert.sh
COPY --from=build /app/dist/ /usr/share/nginx/html/
EXPOSE 443
