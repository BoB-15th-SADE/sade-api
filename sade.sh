#!/usr/bin/env bash
# SADE: prepare .env and start everything with one command.
#   ./sade.sh            start. In a checkout it builds the images from the source (needs internet the first time);
#                        in an offline bundle folder it runs the images loaded from the bundle
#   ./sade.sh images     pull the images CI built instead (SADE_IMAGE_TAG picks the tag, default main)
#   ./sade.sh bundle [version]
#                        build every image and pack an offline bundle into dist/ (version default: git describe)
#   ./sade.sh load       in an unpacked bundle folder: load the images from images.tar.gz, then start (no internet)
#   ./sade.sh status     show the containers
#   ./sade.sh logs       follow the logs (Ctrl+C to leave)
#   ./sade.sh down       stop (the data is kept)
set -euo pipefail
cd "$(dirname "$0")"

die() { echo "ERROR: $*" >&2; exit 1; }
env_value() { sed -n "s/^$1=//p" .env 2>/dev/null | tail -n 1 | tr -d '\r'; }

command -v docker >/dev/null 2>&1 || die "docker was not found. Install Docker Desktop (or Docker Engine) first."

# Docker Desktop installed but not running (Windows Git Bash, macOS): start it and wait, instead of failing.
start_docker() {
  docker info >/dev/null 2>&1 && return 0
  local exe="/c/Program Files/Docker/Docker/Docker Desktop.exe" started=0
  case "$(uname -s)" in
    Darwin) open -a Docker >/dev/null 2>&1 && started=1 ;;
    MINGW*|MSYS*|CYGWIN*) if [ -f "$exe" ]; then ("$exe" >/dev/null 2>&1 &); started=1; fi ;;
  esac
  [ "$started" = 1 ] || die "Docker is not running. Start Docker and try again."
  echo "Docker is not running: starting Docker Desktop (up to 3 minutes)"
  for _ in $(seq 1 90); do docker info >/dev/null 2>&1 && return 0; sleep 2; done
  die "Docker Desktop did not start within 3 minutes. Start it by hand and run this again."
}
start_docker
docker compose version >/dev/null 2>&1 || die "'docker compose' (v2) is not available."

# An unpacked offline bundle has a VERSION file and no source tree: it runs the bundled images and never builds.
if [ -f VERSION ] && [ ! -d apps ]; then
  BUNDLE=1
  export SADE_VERSION="$(tr -d '\r\n' < VERSION)"
  COMPOSE=(docker compose -f compose.yaml -f compose.bundle.yaml)
else
  BUNDLE=0
  COMPOSE=(docker compose)
fi

random_token() {  # 24 url-safe characters
  if command -v openssl >/dev/null 2>&1; then openssl rand -base64 24 | tr -d '\r\n=+/' | cut -c1-24
  else LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24; fi
}
fernet_key() {  # url-safe base64 of 32 random bytes (the SADE_SECRET_KEY format)
  if command -v openssl >/dev/null 2>&1; then openssl rand -base64 32 | tr -d '\r\n' | tr '+/' '-_'
  else head -c 32 /dev/urandom | base64 | tr -d '\r\n' | tr '+/' '-_'; fi
}
set_env() {  # replaces the line NAME=..., or adds it when .env has none
  if grep -q "^$1=" .env; then sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak
  else [ -z "$(tail -c 1 .env)" ] || echo >> .env; echo "$1=$2" >> .env; fi
}
# The compose project: COMPOSE_PROJECT_NAME from the environment or .env, else the name in compose.yaml.
project_name() { local name="${COMPOSE_PROJECT_NAME:-$(env_value COMPOSE_PROJECT_NAME)}"; echo "${name:-sade}"; }

# Fill only what is still an example value, so an existing .env (and the data encrypted with its key) is kept.
# NEW_ENV=1 when this run made the database passwords, so data an earlier install left cannot match them.
NEW_ENV=0
MADE_PASSWORDS=""
prepare_env() {
  [ -f .env ] || { cp .env.example .env; echo ".env was created from .env.example."; }
  for name in POSTGRES_PASSWORD CLICKHOUSE_PASSWORD; do
    if [ "$(env_value "$name")" = "change-me" ]; then
      set_env "$name" "$(random_token)"; NEW_ENV=1; MADE_PASSWORDS="$MADE_PASSWORDS $name"
      echo "$name: a new random value was set."
    fi
  done
  if [ -z "$(env_value SADE_SECRET_KEY)" ]; then
    set_env SADE_SECRET_KEY "$(fernet_key)"
    echo "SADE_SECRET_KEY: a new key was set. Keep .env: saved tokens can only be read with this key."
  fi
  set_url
}
set_url() {
  HTTPS_PORT="$(env_value SADE_HTTPS_PORT)"; HTTPS_PORT="${HTTPS_PORT:-8443}"
  if [ "$HTTPS_PORT" = "443" ]; then URL="https://localhost/"; else URL="https://localhost:${HTTPS_PORT}/"; fi
}

# Data an earlier install left under the same project name was made with other passwords: the database would refuse
# this .env and migrate would fail. Stop before starting and say how to go on; never delete the data here.
check_earlier_data() {
  [ "$NEW_ENV" = 1 ] || return 0
  local project n=2; project="$(project_name)"
  docker volume inspect "${project}_postgres-data" >/dev/null 2>&1 || return 0
  while docker volume inspect "${project}-${n}_postgres-data" >/dev/null 2>&1; do n=$((n + 1)); done
  # Back to the example values, so running again without a choice stops here again instead of failing in migrate.
  for name in $MADE_PASSWORDS; do set_env "$name" change-me; done
  cat >&2 <<EOF
ERROR: Data from an earlier SADE install (Docker volumes ${project}_*) is on this computer, but this .env is new,
so its database passwords do not match that data. Choose one and run this command again:
  - Keep using the earlier data: copy the .env of the earlier install folder over this folder's .env.
  - Start fresh and leave the earlier data as it is:
      echo COMPOSE_PROJECT_NAME=${project}-${n} >> .env
  - Delete the earlier data for good (cannot be undone):
      docker compose -p ${project} down -v
EOF
  exit 1
}

# A port another program holds makes compose fail halfway. On a new .env pick the next free port and say so; a port
# set by hand is the user's choice, so stop and say which one. Skipped while this install runs (it holds them itself).
port_busy() { local host="$1"; [ "$host" = 0.0.0.0 ] && host=127.0.0.1; (exec 3<>"/dev/tcp/$host/$2") 2>/dev/null; }
check_port() {  # NAME BIND DEFAULT LABEL
  local port free; port="$(env_value "$1")"; port="${port:-$3}"
  port_busy "$2" "$port" || return 0
  [ "$NEW_ENV" = 1 ] || die "Port $port ($4) is used by another program. Stop that program, or set another port in .env ($1=...), and run again."
  free=$((port + 1))
  while port_busy "$2" "$free"; do free=$((free + 1)); [ "$free" -lt $((port + 50)) ] || die "Port $port ($4) is used by another program and no free port was found. Set $1 in .env."; done
  set_env "$1" "$free"
  echo "Port $port ($4) is used by another program: $1=$free was set in .env."
}
check_ports() {
  [ -z "$("${COMPOSE[@]}" ps -q --status running 2>/dev/null)" ] || return 0
  local bind plain; bind="$(env_value SADE_HTTPS_BIND)"; plain="$(env_value SADE_SYSLOG_PLAIN_BIND)"
  check_port SADE_HTTPS_PORT "${bind:-127.0.0.1}" 8443 "dashboard"
  check_port SADE_SYSLOG_PORT 127.0.0.1 6514 "syslog over TLS"
  check_port SADE_SYSLOG_PLAIN_PORT "${plain:-127.0.0.1}" 1514 "plain syslog"
  set_url
}

warn_memory() {
  local mem; mem="$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)"
  [ "${mem:-0}" -ge 6000000000 ] || [ "${mem:-0}" = 0 ] || echo "WARNING: Docker has about $((mem / 1000000000)) GB of memory. SADE needs 6 GB or more (Docker Desktop: Settings > Resources)."
}

# Before starting: what would otherwise fail halfway.
preflight() { prepare_env; check_earlier_data; check_ports; warn_memory; }

# Which services failed, their last log lines, and the usual cause.
explain_failure() {
  local bad service
  bad="$("${COMPOSE[@]}" ps -a --format '{{.Service}} {{.State}} {{.ExitCode}}' 2>/dev/null | awk '($2 == "exited" && $3 != 0) || $2 == "restarting" { print $1 }')"
  for service in $bad; do echo >&2; echo "--- $service: last lines of its log" >&2; "${COMPOSE[@]}" logs --no-log-prefix --tail 8 "$service" >&2 || true; done
  # shellcheck disable=SC2086
  if [ -n "$bad" ] && "${COMPOSE[@]}" logs --no-log-prefix $bad 2>/dev/null | grep -qiE 'password authentication failed|authentication failed|wrong password'; then
    echo >&2; echo "The database refused the password in .env: its data was made by an earlier install with another .env." >&2
    echo "Copy that install's .env here, or set COMPOSE_PROJECT_NAME to a new name in .env, and run again." >&2
  fi
}
start_services() {  # compose up arguments
  "${COMPOSE[@]}" up -d "$@" || { explain_failure; die "SADE did not start. See the lines above, or: ./sade.sh logs"; }
}

wait_for_dashboard() {
  echo "Waiting for the dashboard (the first start takes a few minutes)"
  for _ in $(seq 1 100); do
    if curl -ksf -o /dev/null "$URL"; then
      "${COMPOSE[@]}" ps
      echo; echo "SADE is running: $URL  (self-signed certificate: accept the browser warning)"
      return 0
    fi
    sleep 3
  done
  "${COMPOSE[@]}" ps
  explain_failure
  die "The dashboard did not answer within 5 minutes. Check: ./sade.sh logs"
}

# Images already loaded (a second load, or a restart) are not loaded again: that takes minutes.
load_images() {
  local images image missing=0
  images="$("${COMPOSE[@]}" config --images 2>/dev/null | sort -u)"
  [ -n "$images" ] || missing=1
  for image in $images; do docker image inspect "$image" >/dev/null 2>&1 || missing=1; done
  if [ "$missing" = 0 ]; then echo "The images are already loaded."; return 0; fi
  echo "Loading the images (this takes a few minutes)"
  gunzip -c images.tar.gz | docker load || die "Loading images.tar.gz failed. The download may be damaged or incomplete: compare its SHA-256 with SHA256.txt and download it again."
}

sha256_file() {  # writes "<hash>  <name>" next to the file
  local dir name; dir="$(dirname "$1")"; name="$(basename "$1")"
  if command -v sha256sum >/dev/null 2>&1; then (cd "$dir" && sha256sum "$name" > "$name.sha256")
  else (cd "$dir" && shasum -a 256 "$name" > "$name.sha256"); fi
}

bundle() {
  [ "$BUNDLE" = 0 ] || die "Run bundle in a source checkout, not in a bundle folder."
  local version="${1:-$(git describe --tags --always 2>/dev/null || echo dev)}"
  [[ "$version" =~ ^[A-Za-z0-9._-]+$ ]] || die "The version may hold letters, digits, '.', '_' and '-' only."
  export SADE_VERSION="$version"
  # compose.yaml requires these to be set; the bundle carries no .env, so placeholders are enough to build.
  export SADE_SECRET_KEY="${SADE_SECRET_KEY:-bundle-build}"
  local b=(docker compose -f compose.yaml -f compose.bundle.yaml)
  local out="dist/sade-$version"
  echo "[1/4] Building the SADE images ($version)"
  "${b[@]}" build
  echo "[2/4] Pulling PostgreSQL, ClickHouse and Vector"
  local images; images="$("${b[@]}" config --images | sort -u)"
  for image in $images; do case "$image" in sade-*) ;; *) docker pull -q "$image" >/dev/null ;; esac; done
  echo "[3/4] Saving the images (this takes a few minutes)"
  rm -rf "$out"; mkdir -p "$out/deploy" "$out/db/clickhouse"
  # shellcheck disable=SC2086
  docker save $images | gzip > "$out/images.tar.gz"
  cp compose.yaml compose.bundle.yaml .env.example sade.sh sade.ps1 sade.cmd "$out/"
  cp -r deploy/scripts deploy/vector "$out/deploy/"
  cp -r db/clickhouse/migrations "$out/db/clickhouse/"
  echo "$version" > "$out/VERSION"
  cat > "$out/INSTALL.txt" <<EOF
SADE $version 오프라인 설치

필요한 것: Linux(amd64) 서버, Docker Engine, Docker Compose v2. 인터넷은 필요 없습니다.
Windows PC에서는 Docker Desktop을 실행해 두고, 아래 ./sade.sh 대신 PowerShell이나 명령 프롬프트에서 .\sade.cmd 를 씁니다.

1. 이 폴더를 서버에 복사합니다.
2. 다른 PC에서 대시보드를 열려면 .env.example을 .env로 복사하고 SADE_HTTPS_BIND=0.0.0.0으로 바꿉니다.
   다른 서버가 syslog를 보낼 거면 SADE_SYSLOG_HOST에 이 서버의 IP나 이름을 넣습니다.
3. ./sade.sh load   (이미지를 불러오고 실행합니다. 처음 한 번만. Windows: .\sade.cmd load)
4. 브라우저에서 https://<서버 주소>:8443/ 를 엽니다. 자체 서명 인증서라 경고가 뜹니다.

이후: ./sade.sh (시작), ./sade.sh status, ./sade.sh logs, ./sade.sh down (종료, 데이터 유지)
.env는 지우지 마세요. 저장한 토큰은 그 안의 SADE_SECRET_KEY로만 읽을 수 있습니다.
EOF
  echo "[4/4] Packing $out.tar"
  tar -C dist -cf "dist/sade-$version.tar" "sade-$version"
  sha256_file "dist/sade-$version.tar"
  rm -rf "$out"
  ls -lh "dist/sade-$version.tar"
  echo "Bundle: dist/sade-$version.tar (checksum in dist/sade-$version.tar.sha256)"
  echo "On the server: tar -xf sade-$version.tar && cd sade-$version && ./sade.sh load"
}

case "${1:-up}" in
  up)
    preflight
    if [ "$BUNDLE" = 1 ]; then load_images; start_services --no-build; else start_services --build; fi
    wait_for_dashboard ;;
  images)
    [ "$BUNDLE" = 0 ] || die "This is an offline bundle: use ./sade.sh load or ./sade.sh"
    COMPOSE=(docker compose -f compose.yaml -f compose.images.yaml)
    preflight
    "${COMPOSE[@]}" pull
    start_services
    wait_for_dashboard ;;
  bundle) bundle "${2:-}" ;;
  load)
    [ "$BUNDLE" = 1 ] || die "load runs in an unpacked bundle folder (made by ./sade.sh bundle)."
    [ -f images.tar.gz ] || die "images.tar.gz is not in this folder."
    preflight
    load_images
    start_services --no-build
    wait_for_dashboard ;;
  status) "${COMPOSE[@]}" ps ;;
  logs)   "${COMPOSE[@]}" logs -f --tail 100 ;;
  down)   "${COMPOSE[@]}" down ;;
  *) die "Unknown command '$1'. Use: up | images | bundle | load | status | logs | down" ;;
esac
