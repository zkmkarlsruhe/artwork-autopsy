# Bench auto-updater

`deploy/bench/bench-autoupdate.sh` keeps the artwork-autopsy **dev bench** (the throwaway
64-core/128G VM, `ssh scharc@192.168.233.207`) tracking `origin/main` and rebuilds the docker
fleet automatically. It replaces the hand-run "fetch, reset, rsync vmctl-core, compose build,
compose up" ritual.

## Always-main policy

The bench is a **mirror**, not a workspace. Every update run **hard-resets** both
`~/vmctl/artwork-autopsy` and `~/vmctl/vmctl-core` to `origin/main`. Any local commits, edits, or
untracked dirt on those two trees are **discarded without warning** -- that is intentional. Do real
dev work in a git worktree/branch (`git worktree add`), never in the bench checkout.

## What a run does

1. `git fetch` + `git reset --hard origin/main` on artwork-autopsy and vmctl-core.
2. **rsync vmctl-core into the build context.** `docker/Dockerfile` does `COPY vmctl-core /vmctl-core`
   but the build context is `.` (the artwork-autopsy dir), so the sibling repo must be vendored in
   or the build fails with `"/vmctl-core": not found`. The script runs
   `rsync -a --delete --exclude .git ~/vmctl/vmctl-core/ ~/vmctl/artwork-autopsy/vmctl-core/`.
   `vmctl-core/` is `.gitignore`d (but deliberately **not** `.dockerignore`d -- the image needs it).
3. **Change gate.** The last successfully-built `<autopsy_sha> <core_sha>` pair is persisted in
   `~/.autopsy-bench-updater.state`. If neither SHA moved (and no `--force`), the run logs
   `up to date` and stops -- no build, no recreate.
4. `docker compose build` the app image (`api`/`runner` = `artwork-autopsy:dev`) and the deep-read
   side-cars. Docker layer cache makes an unchanged image a fast no-op, so building all of them is
   cheap. `wayback-mcp` (built from the sibling `../wayback-mcp` repo) is left out of the build list
   and reused as-is.
5. `docker compose up -d --remove-orphans` with profiles `re,sidecars` (override with
   `AUTOPSY_PROFILES`) so the **whole fleet** is reconciled to the current compose -- no half-updated
   state where api/runner run a new image while side-cars lag.
6. **Health gate.** Poll `http://127.0.0.1:8099/health` for `{"status":"ok"}` (up to 300s). On
   failure it logs LOUDLY, leaves the fleet **as-is for diagnosis**, and does **not** advance the
   state file, so the next run retries.

Everything is appended to `~/.autopsy-bench-updater.log` (size-rotated at 5 MB -> `.log.1`). A
`flock` lock (`~/.autopsy-bench-updater.lock`) prevents a slow build from overlapping the next tick.

## Trigger

MANUAL, on demand -- there is **no timer**. (A recurring 5-min mirror used to `docker compose up -d`
the fleet mid-run and cancel in-flight analysis jobs; removed 2026-09-12.) Update the bench with:

```
sudo systemctl start bench-autoupdate.service   # mirror origin/main + rebuild fleet, once
journalctl -u bench-autoupdate.service -n 50
tail -f ~/.autopsy-bench-updater.log
```

A long analysis on the bench is safe to leave running; nothing recreates the fleet unless you
trigger this service.

## Usage

```
bench-autoupdate.sh              # install script to /usr/local/bin + the service, then run once
bench-autoupdate.sh --now        # run one update now (what the service calls); no install
bench-autoupdate.sh --install    # install script + service only; don't run an update
bench-autoupdate.sh --force      # build + recreate even if the SHAs are unchanged
```

The script installs a **copy** of itself to `/usr/local/bin/bench-autoupdate.sh` (the stable path the
service runs) so that resetting the repo to `main` cannot delete the running updater. When the script
*itself* changes (this file / the unit), re-run `bench-autoupdate.sh` (default mode) to refresh the
installed copy and unit -- this also removes any leftover timer from an older install.

### Overridable env vars

`AUTOPSY_REPO_DIR`, `AUTOPSY_CORE_DIR`, `AUTOPSY_PROFILES` (default `re,sidecars`),
`AUTOPSY_HEALTH_URL`, `AUTOPSY_HEALTH_TIMEOUT` (default 300s), `AUTOPSY_STATE_FILE`,
`AUTOPSY_LOG_FILE`.

## Webhook (optional, not installed)

A push-triggered rebuild is trivial if automatic updates are ever wanted back: point a git.zkm.de
webhook at a tiny listener that runs `systemctl start bench-autoupdate.service`. Manual trigger is
the supported deliverable; the webhook is only noted here.
