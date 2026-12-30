#!/usr/bin/env bash
# Fast ThreatX deploy to Komodo (docker_platform):
#   1. Builds Next.js static export locally on Apple Silicon with Bun.
#   2. Cross-compiles linux/amd64 Go binaries locally (CGO_ENABLED=0).
#   3. Uploads only the compiled binary (+ optional runner/egress) over SSH.
#   4. Wraps the binary onto pre-baked threatx-base:0.8.0 (~10s Docker export).
#   5. Recreates only the updated service(s), preserving .env, proxy, DB, tasks.
#
# Usage:
#   ./scripts/deploy-komodo.sh [--skip-web] [--with-runner] [--with-egress] [--no-restart]
#
# Env overrides:
#   KOMODO_HOST=platformadmin@192.168.0.216
#   KOMODO_STACK_DIR=/srv/volumes/komodo/stacks/threatx
#   BASE_IMAGE=threatx-base:0.8.0
#   THREATX_VERSION=<git describe>
set -euo pipefail

KOMODO_HOST="${KOMODO_HOST:-platformadmin@192.168.0.216}"
KOMODO_STACK_DIR="${KOMODO_STACK_DIR:-/srv/volumes/komodo/stacks/threatx}"
BASE_IMAGE="${BASE_IMAGE:-threatx-base:0.8.0}"

SKIP_WEB=0
WITH_RUNNER=0
WITH_EGRESS=0
NO_RESTART=0

for arg in "$@"; do
  case "$arg" in
    --skip-web)    SKIP_WEB=1 ;;
    --with-runner) WITH_RUNNER=1 ;;
    --with-egress) WITH_EGRESS=1 ;;
    --no-restart)  NO_RESTART=1 ;;
    -h|--help)
      sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown flag: $arg" >&2
      exit 2
      ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="${THREATX_VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
VERSION="${VERSION#v}"
OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/threatx-deploy.XXXXXX")"
trap 'rm -rf "$OUT_DIR"' EXIT

T0=$(date +%s)
step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# 1. Frontend static export (local Bun)
if [ "$SKIP_WEB" -eq 0 ]; then
  step "Building Next.js static export with Bun"
  (
    cd "$ROOT/web"
    if [ ! -d node_modules ] || [ bun.lock -nt node_modules ]; then
      bun install --frozen-lockfile
    fi
    NEXT_TELEMETRY_DISABLED=1 NEXT_EXPORT=1 bun --bun run build:static
  )
  rm -rf "$ROOT/server/webui/dist"
  mkdir -p "$ROOT/server/webui/dist"
  cp -R "$ROOT/web/out/." "$ROOT/server/webui/dist/"
else
  step "Skipping web build (--skip-web)"
  if [ ! -f "$ROOT/server/webui/dist/index.html" ]; then
    echo "ERROR: server/webui/dist/index.html missing; run without --skip-web first." >&2
    exit 1
  fi
fi

# 2. Cross-compile linux/amd64 Go binaries locally
step "Cross-compiling threatx (${VERSION}) for linux/amd64"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
  -tags embedui \
  -trimpath \
  -ldflags="-s -w -X main.version=${VERSION}" \
  -o "$OUT_DIR/threatx" ./cmd/threatx

if [ "$WITH_RUNNER" -eq 1 ]; then
  step "Cross-compiling threatx-runner for linux/amd64"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o "$OUT_DIR/threatx-runner" ./cmd/threatx-runner
fi

if [ "$WITH_EGRESS" -eq 1 ]; then
  step "Cross-compiling threatx-egress-proxy for linux/amd64"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -trimpath \
    -ldflags="-s -w" \
    -o "$OUT_DIR/threatx-egress-proxy" ./cmd/threatx-egress-proxy
fi

cp "$ROOT/start.sh" "$OUT_DIR/start.sh"
chmod +x "$OUT_DIR/threatx" "$OUT_DIR/start.sh"
ls -lh "$OUT_DIR"

# 3. Upload compiled artifacts to Komodo host
step "Uploading artifacts to ${KOMODO_HOST}"
ssh "$KOMODO_HOST" "rm -rf /tmp/threatx-deploy-bin && mkdir -p /tmp/threatx-deploy-bin"
scp -q "$OUT_DIR"/* "${KOMODO_HOST}:/tmp/threatx-deploy-bin/"

# 4. Wrap binaries into thin images on Komodo host (no compilation on VM!)
step "Packaging images on ${KOMODO_HOST}"
ssh "$KOMODO_HOST" sudo -n bash -s -- "$KOMODO_STACK_DIR" "$BASE_IMAGE" "$VERSION" "$WITH_RUNNER" "$WITH_EGRESS" "$NO_RESTART" <<'REMOTE'
set -euo pipefail
STACK_DIR="$1"
BASE_IMAGE="$2"
VERSION="$3"
WITH_RUNNER="$4"
WITH_EGRESS="$5"
NO_RESTART="$6"
STAGE="$STACK_DIR/.deploy-bin"

rm -rf "$STAGE"
mkdir -p "$STAGE"
mv /tmp/threatx-deploy-bin/* "$STAGE/"
rmdir /tmp/threatx-deploy-bin 2>/dev/null || true

cd "$STACK_DIR"
if ! docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
  echo "Tagging current threatx:local as $BASE_IMAGE"
  docker tag threatx:local "$BASE_IMAGE"
fi

cat > "$STAGE/Dockerfile.threatx" <<EOF
FROM ${BASE_IMAGE}
ARG THREATX_VERSION=${VERSION}
LABEL org.opencontainers.image.title="ThreatX" org.opencontainers.image.version="\${THREATX_VERSION}"
COPY threatx /app/threatx
COPY start.sh /app/start.sh
RUN chmod +x /app/threatx /app/start.sh
EOF

docker build -f "$STAGE/Dockerfile.threatx" -t threatx:local "$STAGE"

SERVICES=("threatx")

if [ "$WITH_RUNNER" -eq 1 ]; then
  cat > "$STAGE/Dockerfile.runner" <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY threatx-runner /usr/local/bin/threatx-runner
RUN chmod +x /usr/local/bin/threatx-runner
EXPOSE 8789
ENTRYPOINT ["/usr/local/bin/threatx-runner"]
EOF
  docker build -f "$STAGE/Dockerfile.runner" -t threatx-runner:local "$STAGE"
  SERVICES=("threatx-runner" "threatx")
fi

if [ "$WITH_EGRESS" -eq 1 ]; then
  cat > "$STAGE/Dockerfile.egress" <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 exec && useradd -u 10001 -g 10001 -d /nonexistent -s /usr/sbin/nologin exec
COPY threatx-egress-proxy /usr/local/bin/threatx-egress-proxy
RUN chmod +x /usr/local/bin/threatx-egress-proxy
ENTRYPOINT ["/usr/local/bin/threatx-egress-proxy"]
EOF
  docker build -f "$STAGE/Dockerfile.egress" -t threatx-egress-proxy:local "$STAGE"
fi

rm -rf "$STAGE"

if [ "$NO_RESTART" -eq 0 ]; then
  sed -i "s/^THREATX_VERSION=.*/THREATX_VERSION=v${VERSION}/" .env 2>/dev/null || true
  docker compose up -d --no-build "${SERVICES[@]}"
  for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8787/api/health >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  echo "Health: $(curl -fsS http://127.0.0.1:8787/api/health)"
  docker compose ps
fi
REMOTE

T1=$(date +%s)
printf '\n\033[1;32mDone in %ds!\033[0m\n' "$((T1 - T0))"
