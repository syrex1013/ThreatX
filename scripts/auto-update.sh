#!/usr/bin/env bash
# Automatically fetch, pull, and deploy the newest ThreatX commit/release to Komodo.
#
# Usage:
#   ./scripts/auto-update.sh [--once] [--watch [SECONDS]] [--force] [--resume]
#
# Env overrides:
#   REMOTE=myrepo
#   BRANCH=main
#   KOMODO_HOST=platformadmin@192.168.0.216
#   BASE_IMAGE=threatx-base:0.12.0-camoufox
#   HEALTH_URL=https://threatx.home.arpa/api/health
#   HEALTH_TIMEOUT=150
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

REMOTE="${REMOTE:-myrepo}"
BRANCH="${BRANCH:-main}"
KOMODO_HOST="${KOMODO_HOST:-platformadmin@192.168.0.216}"
BASE_IMAGE="${BASE_IMAGE:-threatx-base:0.12.0-camoufox}"
HEALTH_URL="${HEALTH_URL:-https://threatx.home.arpa/api/health}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-150}"

WATCH=0
INTERVAL=300
FORCE=0
RESUME=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --once)
      WATCH=0
      ;;
    --watch)
      WATCH=1
      if [ "${2:-}" != "" ] && [[ "${2:-}" =~ ^[0-9]+$ ]]; then
        INTERVAL="$2"
        shift
      fi
      ;;
    --force)
      FORCE=1
      ;;
    --resume)
      RESUME=1
      ;;
    -h|--help)
      sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown flag: $1" >&2
      exit 2
      ;;
  esac
  shift
done

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"; }

running_version() {
  ssh -o ConnectTimeout=5 "$KOMODO_HOST" \
    "sudo -n docker logs threatx-threatx-1 2>&1 | grep 'ThreatX backend listening' | tail -n 1 | sed -n 's/.*version=\([^ ]*\).*/\1/p'" \
    2>/dev/null || true
}

wait_health() {
  local i
  for i in $(seq 1 "$HEALTH_TIMEOUT"); do
    if curl -sfk --max-time 3 "$HEALTH_URL" >/dev/null 2>&1; then
      log "Health OK after ${i}s"
      return 0
    fi
    sleep 1
  done
  log "ERROR: health check timed out after ${HEALTH_TIMEOUT}s (${HEALTH_URL})"
  return 1
}

resume_paused_tasks() {
  log "Resuming paused tasks on ${KOMODO_HOST}"
  ssh "$KOMODO_HOST" sudo -n bash -s <<'REMOTE'
set -euo pipefail
docker stop threatx-threatx-1 >/dev/null
docker exec threatx-postgres-1 psql -U threatx -d threatx -v ON_ERROR_STOP=1 -c "
UPDATE tasks
   SET status = 'running',
       paused = false,
       paused_at = NULL,
       queued = false,
       queued_at = NULL,
       queue_mode = '',
       llm_profile_id = COALESCE(llm_profile_id, 1),
       active_llm_profile_id = COALESCE(active_llm_profile_id, 1)
 WHERE status = 'paused' OR paused = true;
"
docker start threatx-threatx-1 >/dev/null
REMOTE
  wait_health
}

check_and_update() {
  git fetch "$REMOTE" --tags -q

  local local_sha remote_sha remote_desc cur_ver
  local_sha="$(git rev-parse HEAD)"
  remote_sha="$(git rev-parse "${REMOTE}/${BRANCH}")"
  remote_desc="$(git describe --tags --always "${REMOTE}/${BRANCH}")"
  remote_desc="${remote_desc#v}"
  cur_ver="$(running_version)"

  if [ "$FORCE" -eq 0 ] && [ "$local_sha" = "$remote_sha" ] && [ "$cur_ver" = "$remote_desc" ]; then
    log "Up to date: ${remote_desc} (${local_sha:0:8})"
    return 0
  fi

  log "Update check: local=${local_sha:0:8} remote=${remote_sha:0:8} (${remote_desc}) running=${cur_ver:-unknown}"

  if [ "$local_sha" != "$remote_sha" ]; then
    if ! git diff --quiet || ! git diff --cached --quiet; then
      log "ABORT: working tree has uncommitted tracked changes; refusing to pull."
      return 1
    fi
    git pull --ff-only "$REMOTE" "$BRANCH"
  fi

  local flags=()
  local diff_base="$local_sha"
  if [ "$diff_base" = "$remote_sha" ]; then
    # Re-deploying current commit: check full build unless dist already exists.
    if [ -f "$ROOT/server/webui/dist/index.html" ]; then
      flags+=(--skip-web)
    fi
  else
    local changed
    changed="$(git diff --name-only "$diff_base" "$remote_sha")"
    if ! echo "$changed" | grep -q '^web/' && [ -f "$ROOT/server/webui/dist/index.html" ]; then
      flags+=(--skip-web)
    fi
    if echo "$changed" | grep -qE '^(cmd/threatx-runner/|sandbox/|Dockerfile\.runner)'; then
      flags+=(--with-runner)
    fi
    if echo "$changed" | grep -qE '^(cmd/threatx-egress-proxy/|Dockerfile\.egress-proxy)'; then
      flags+=(--with-egress)
    fi
  fi

  log "Deploying ${remote_desc} (BASE_IMAGE=${BASE_IMAGE} flags=${flags[*]:-none})"
  BASE_IMAGE="$BASE_IMAGE" "$ROOT/scripts/deploy-komodo.sh" "${flags[@]}"

  wait_health

  if [ "$RESUME" -eq 1 ]; then
    resume_paused_tasks
  fi

  log "Updated successfully to ${remote_desc}"
  FORCE=0
}

if [ "$WATCH" -eq 0 ]; then
  check_and_update
else
  log "Watching ${REMOTE}/${BRANCH} every ${INTERVAL}s (Ctrl+C to stop)"
  while true; do
    check_and_update || log "WARN: update attempt failed; retrying in ${INTERVAL}s"
    sleep "$INTERVAL"
  done
fi
