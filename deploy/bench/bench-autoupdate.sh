#!/usr/bin/env bash
# artwork-autopsy bench auto-updater -- keep the dev bench a MIRROR of origin/main.
#
# POLICY (always-main, ON DEMAND): the bench mirrors main, but ONLY when triggered -- there is no
#   recurring timer (a 5-min mirror used to recreate the fleet mid-run and cancel in-flight analysis
#   jobs). Trigger an update with `sudo systemctl start bench-autoupdate.service`. Every update
#   HARD-RESETS both
#   ~/vmctl/artwork-autopsy AND ~/vmctl/vmctl-core to origin/main -- any local commits, edits or
#   untracked dirt on those two trees are DISCARDED without warning. That is intentional: the bench
#   is a throwaway mirror. Do real dev work in a git worktree/branch, NEVER in the bench checkout.
#
# Each update run (--now) does, idempotently:
#   1. git fetch + reset --hard origin/main   (artwork-autopsy + vmctl-core)
#   2. rsync vmctl-core INTO the build context -- docker/Dockerfile does `COPY vmctl-core /vmctl-core`
#      but the context is `.`, so the sibling repo must be vendored in or the build fails "not found".
#   3. change-gate: if neither SHA moved since the last successful build (and no --force), log
#      "up to date" and stop -- no build, no recreate.
#   4. docker compose build (app image + deep-read side-cars; docker layer cache makes an
#      unchanged image a fast no-op).
#   5. docker compose up -d --remove-orphans  (whole fleet reconciled to the current compose).
#   6. poll /health until ok (bounded). On failure: log LOUDLY, leave the fleet as-is for
#      diagnosis, and do NOT advance the state file (so the next run retries).
#   7. record the built SHAs in the state file.
#
# Modes / flags:
#   (no args)    install the script to /usr/local/bin + the systemd service, then run once.
#   --now        run one update now (this is what `systemctl start bench-autoupdate` calls).
#   --no-timer   alias of --now (kept for back-compat): run one update now, install nothing.
#   --install    install script + service only; do not run an update.
#   --force      build + recreate even if the SHAs are unchanged.
#   -h|--help    this help.
#
# Trigger (MANUAL, on demand -- no recurring timer): update the bench to current origin/main with
#   sudo systemctl start bench-autoupdate.service      # or: bench-autoupdate.sh --now
# There is deliberately NO timer: the bench updates ONLY when someone asks. An in-flight analysis
# job survives, because nothing recreates the fleet underneath it unasked.
set -euo pipefail

REPO_DIR="${AUTOPSY_REPO_DIR:-$HOME/vmctl/artwork-autopsy}"
CORE_DIR="${AUTOPSY_CORE_DIR:-$HOME/vmctl/vmctl-core}"
PROFILES="${AUTOPSY_PROFILES:-re,sidecars}"
HEALTH_URL="${AUTOPSY_HEALTH_URL:-http://127.0.0.1:8099/health}"
HEALTH_TIMEOUT="${AUTOPSY_HEALTH_TIMEOUT:-300}"
STATE_FILE="${AUTOPSY_STATE_FILE:-$HOME/.autopsy-bench-updater.state}"
LOG_FILE="${AUTOPSY_LOG_FILE:-$HOME/.autopsy-bench-updater.log}"
LOCK_FILE="${AUTOPSY_LOCK_FILE:-$HOME/.autopsy-bench-updater.lock}"
LOG_MAX=$((5 * 1024 * 1024))
INSTALL_PATH="/usr/local/bin/bench-autoupdate.sh"
# artwork-autopsy-owned buildable services. wayback-mcp builds from a SIBLING repo (../wayback-mcp)
# and is version-pinned/rarely-changed -- left out here; `up -d` reuses its existing image.
BUILD_SERVICES="api runner director-deep-read java-deep-read flash-deep-read dotnet-deep-read unity-deep-read"

# --profile re --profile sidecars ...
IFS=',' read -ra _profs <<< "$PROFILES"
PROFILE_FLAGS=()
for _p in "${_profs[@]}"; do PROFILE_FLAGS+=(--profile "$_p"); done

log() { printf '%s %s\n' "$(date -Is)" "$*" | tee -a "$LOG_FILE" >&2; }
trap 'log "ERROR: updater aborted (line $LINENO, exit $?)"' ERR

rotate_log() {
  if [ -f "$LOG_FILE" ] && [ "$(stat -c%s "$LOG_FILE" 2>/dev/null || echo 0)" -gt "$LOG_MAX" ]; then
    mv -f "$LOG_FILE" "$LOG_FILE.1"
  fi
  return 0
}

health_ok() {
  local deadline=$((SECONDS + HEALTH_TIMEOUT))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if curl -sf "$HEALTH_URL" 2>/dev/null | grep -q '"status":"ok"'; then return 0; fi
    sleep 3
  done
  return 1
}

update() {
  local force="$1"

  log "sync: artwork-autopsy -> origin/main (hard reset, local changes discarded)"
  git -C "$REPO_DIR" fetch --quiet origin
  git -C "$REPO_DIR" reset --hard --quiet origin/main
  git -C "$REPO_DIR" clean -fd -e vmctl-core >/dev/null   # drop untracked dirt; keep vendored core + ignored .env
  local autopsy_sha; autopsy_sha="$(git -C "$REPO_DIR" rev-parse origin/main)"

  log "sync: vmctl-core -> origin/main (hard reset)"
  git -C "$CORE_DIR" fetch --quiet origin
  git -C "$CORE_DIR" reset --hard --quiet origin/main
  local core_sha; core_sha="$(git -C "$CORE_DIR" rev-parse origin/main)"

  # vendor vmctl-core into the build context (Dockerfile COPYs ./vmctl-core; context is `.`).
  rsync -a --delete --exclude .git "$CORE_DIR/" "$REPO_DIR/vmctl-core/"

  local want="$autopsy_sha $core_sha"
  local have=""; [ -f "$STATE_FILE" ] && have="$(cat "$STATE_FILE")"
  if [ "$force" != "1" ] && [ "$want" = "$have" ]; then
    log "up to date (autopsy=${autopsy_sha:0:10} core=${core_sha:0:10}); no build, no recreate"
    return 0
  fi

  log "build: autopsy=${autopsy_sha:0:10} core=${core_sha:0:10} (previous built: ${have:-none})"
  docker compose "${PROFILE_FLAGS[@]}" -f "$REPO_DIR/docker-compose.yml" \
    build $BUILD_SERVICES 2>&1 | tee -a "$LOG_FILE"
  log "recreate: docker compose up -d --remove-orphans"
  docker compose "${PROFILE_FLAGS[@]}" -f "$REPO_DIR/docker-compose.yml" \
    up -d --remove-orphans 2>&1 | tee -a "$LOG_FILE"

  log "health: polling $HEALTH_URL (<=${HEALTH_TIMEOUT}s)"
  if health_ok; then
    printf '%s\n' "$want" > "$STATE_FILE"
    log "OK: fleet at autopsy=${autopsy_sha:0:10} core=${core_sha:0:10}; /health ok"
  else
    log "FAIL: /health NOT ok after ${HEALTH_TIMEOUT}s -- fleet LEFT AS-IS for diagnosis; state NOT advanced. Inspect: docker compose ps; docker compose logs api"
    return 1
  fi
}

run_update() {
  # serialize: a slow build must not overlap a second manual --now.
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then log "another updater run holds the lock; skipping"; return 0; fi
  update "$1"
}

install_self() {
  local dir; dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  sudo install -m 0755 "${BASH_SOURCE[0]}" "$INSTALL_PATH"
  sed "s/@BENCH_USER@/$(id -un)/" "$dir/bench-autoupdate.service" |
    sudo install -m 0644 /dev/stdin /etc/systemd/system/bench-autoupdate.service
  # No timer: the service is a MANUAL one-shot. Remove any timer a prior install left enabled so a
  # re-install can't resurrect the 5-min mirror that cancelled in-flight jobs.
  sudo systemctl disable --now bench-autoupdate.timer 2>/dev/null || true
  sudo rm -f /etc/systemd/system/bench-autoupdate.timer
  sudo systemctl daemon-reload
  log "installed $INSTALL_PATH + systemd service (manual one-shot); trigger: systemctl start bench-autoupdate.service"
}

usage() { sed -n '2,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

main() {
  local mode="install" force=0
  for a in "$@"; do
    case "$a" in
      --now|--no-timer) mode="run" ;;
      --install)        mode="install-only" ;;
      --force)          force=1 ;;
      -h|--help)        usage; exit 0 ;;
      *) echo "unknown arg: $a (see --help)" >&2; exit 2 ;;
    esac
  done
  rotate_log
  case "$mode" in
    install)      install_self; run_update "$force" ;;
    install-only) install_self ;;
    run)          run_update "$force" ;;
  esac
}

main "$@"
