#!/usr/bin/env bash
set -euo pipefail
test "$(basename "$SADE_OUTPUT")" = 'sade-build-evidence.json'
mkdir -p "$(dirname "$SADE_OUTPUT")"
project="${SADE_TOOL_ROOT:?Set SADE_TOOL_ROOT}"
runner=(uv run --frozen --no-dev --project "$project" --package sade-code-worker)
options=(--environment "$SADE_ENVIRONMENT" --deployment-version "$SADE_VERSION"
         --revision "${SADE_REVISION:-$(git rev-parse HEAD)}" --out "$SADE_OUTPUT")
if [[ -n "$SADE_PROFILE" ]]; then options+=(--profile "$SADE_PROFILE"); fi
if [[ -n "$SADE_CONTEXT_PATH" ]]; then options+=(--context-path "$SADE_CONTEXT_PATH"); fi
if [[ -n "$SADE_TARGET_HOST" ]]; then options+=(--target-host "$SADE_TARGET_HOST"); fi
if [[ -n "$SADE_TARGET_PORT" ]]; then options+=(--target-port "$SADE_TARGET_PORT"); fi
if [[ -n "$SADE_NAMESPACE" ]]; then options+=(--namespace "$SADE_NAMESPACE"); fi
if [[ -n "$SADE_CONFIG_REVISION" ]]; then options+=(--config-revision "$SADE_CONFIG_REVISION"); fi
if [[ -n "$SADE_CONTAINER" ]]; then
  if [[ -n "$SADE_JAR$SADE_SERVICE$SADE_MAPPINGS_URL$SADE_IMAGE_DIGEST$SADE_OBSERVED_AT$SADE_GATEWAY_ROUTES" ]]; then
    echo 'Provide either container-mode or URL-mode inputs' >&2
    exit 1
  fi
  options+=(--container "$SADE_CONTAINER" --ci-release "${SADE_CI_RELEASE:?Set ci-release in container mode}"
            --ci-build-id "${SADE_CI_BUILD_ID:?Set ci-build-id in container mode}")
  : "${SADE_CONFIG_REVISION:?Set config-revision in container mode}"
  if [[ -n "$SADE_RELEASE_IMAGE" ]]; then options+=(--release-image "$SADE_RELEASE_IMAGE"); fi
  if [[ -n "$SADE_CONTAINER_JAR_PATH" ]]; then options+=(--container-jar-path "$SADE_CONTAINER_JAR_PATH"); fi
  if [[ -n "$SADE_MAPPINGS_PORT" ]]; then options+=(--mappings-port "$SADE_MAPPINGS_PORT"); fi
  if [[ -n "$SADE_MAPPINGS_PATH" ]]; then options+=(--mappings-path "$SADE_MAPPINGS_PATH"); fi
  if [[ -n "$SADE_GATEWAY_EXPORT" ]]; then options+=(--gateway-export "$SADE_GATEWAY_EXPORT"); fi
  "${runner[@]}" python "$project/deploy/integrations/spring/collect_deployment.py" "${options[@]}"
else
  if [[ -n "$SADE_CI_RELEASE$SADE_CI_BUILD_ID$SADE_RELEASE_IMAGE$SADE_CONTAINER_JAR_PATH$SADE_MAPPINGS_PORT$SADE_MAPPINGS_PATH$SADE_GATEWAY_EXPORT" ]]; then
    echo 'Set container to use container-mode inputs' >&2
    exit 1
  fi
  options+=(--jar "${SADE_JAR:?Set jar in URL mode}" --service "${SADE_SERVICE:?Set service in URL mode}"
            --mappings-url "${SADE_MAPPINGS_URL:?Set mappings-url in URL mode}")
  if [[ -n "$SADE_IMAGE_DIGEST" ]]; then options+=(--image-digest "$SADE_IMAGE_DIGEST"); fi
  if [[ -n "$SADE_OBSERVED_AT" ]]; then options+=(--observed-at "$SADE_OBSERVED_AT"); fi
  if [[ -n "$SADE_GATEWAY_ROUTES" ]]; then options+=(--gateway-routes "$SADE_GATEWAY_ROUTES"); fi
  "${runner[@]}" python -m sade_code_worker.scan.build_evidence "${options[@]}"
fi
