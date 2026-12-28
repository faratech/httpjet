#!/usr/bin/env bash
# update-deps.sh — update Rust requirements and all independently locked graphs.
#
# Unlike `cargo update` (which only moves within the version requirements already
# in Cargo.toml, i.e. semver-compatible), this rewrites the requirements in
# Cargo.toml / [workspace.dependencies] up to the newest published release —
# INCLUDING incompatible (major) bumps — via cargo-edit's `cargo upgrade`, then
# refreshes the lockfiles and checks the build. Locally patched forks and the
# release pins are upgraded manually through vendor/PATCHES.md.
#
# It does NOT commit. It leaves the changes in your working tree so you can review
# `git diff` and keep or revert only the dependency changes.
#
# Usage:
#   scripts/update-deps.sh            # upgrade to latest (incl. major), build + test
#   scripts/update-deps.sh --dry-run  # show what WOULD change, modify nothing
#   scripts/update-deps.sh --no-test  # upgrade + build, skip the test run
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
source scripts/lib/dependency-manifests.sh

DRY_RUN=0
RUN_TESTS=1
FORK_EXCLUDES=(
  --exclude flume
  --exclude nix
  --exclude hashbrown
  # Keep OpenSSL and hj-ocsp on the same ForeignType traits.
  --exclude foreign-types
)
# Derive fork protection from the actual Cargo patch table so a newly
# vendored crate cannot be missed by the updater.
forks="$(python3 - <<'EOF'
from pathlib import Path
import tomllib

manifest = tomllib.loads(Path("Cargo.toml").read_text())
for name, patch in manifest.get("patch", {}).get("crates-io", {}).items():
    if isinstance(patch, dict) and patch.get("path", "").startswith("vendor/"):
        print(name)
EOF
)"
while IFS= read -r fork; do
  [ -n "$fork" ] && FORK_EXCLUDES+=(--exclude "$fork")
done <<< "$forks"

for a in "$@"; do
  case "$a" in
    --dry-run|-n) DRY_RUN=1 ;;
    --no-test)    RUN_TESTS=0 ;;
    -h|--help)    sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "unknown flag: $a" >&2; exit 2 ;;
  esac
done

log() { printf '\033[1;34m[deps %s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*"; }
err() { printf '\033[1;31m[deps ERROR]\033[0m %s\n' "$*" >&2; }

# 1. Ensure cargo-edit (provides `cargo upgrade`) is available.
if ! cargo upgrade --version >/dev/null 2>&1; then
  log "cargo-edit not found; installing (cargo install cargo-edit --locked --version 0.13.14)..."
  cargo install cargo-edit --locked --version 0.13.14
fi
log "using $(cargo upgrade --version 2>/dev/null || echo 'cargo upgrade')"

# 2. A preview is useful while reviewing an upgrade. Only a writing run
# requires clean manifests and locks. Never recreate a missing lock silently.
inputs=('crates/*/Cargo.toml' 'vendor/*/Cargo.toml')
for manifest in "${all_manifests[@]}"; do
  lock="${manifest%Cargo.toml}Cargo.lock"
  if [[ ! -f "$lock" ]]; then
    err "missing lockfile $lock"
    exit 1
  fi
  inputs+=("$manifest" "$lock")
done
if [ "$DRY_RUN" = 0 ] && command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  dirty="$(git -C "$ROOT" status --porcelain -- "${inputs[@]}")"
  if [ -n "$dirty" ]; then
    err "Cargo.toml/Cargo.lock already have uncommitted changes — commit or stash first"
    err "so the upgrade diff is reviewable in isolation. Aborting."
    exit 1
  fi
fi

# 3. Only the project-owned manifests are eligible for requirement rewrites.
preview=()
if [ "$DRY_RUN" = 1 ]; then
  preview=(--dry-run)
  log "Previewing requirements and the updates allowed by current lock constraints"
fi
for manifest in "${project_manifests[@]}"; do
  exclude=()
  if [[ "$manifest" = Cargo.toml || "$manifest" = fuzz/Cargo.toml ]]; then
    exclude=("${FORK_EXCLUDES[@]}")
  fi
  log "checking requirements in $manifest"
  cargo upgrade --manifest-path "$manifest" --incompatible allow --pinned allow "${exclude[@]}" "${preview[@]}"
done

# 4. Refresh the full graph for each project, including the locked dependencies
# of the fork test suites. Their exact root pins stay in place.
for manifest in "${all_manifests[@]}"; do
  log "checking ${manifest%Cargo.toml}Cargo.lock"
  cargo update --manifest-path "$manifest" "${preview[@]}"
done
if [ "$DRY_RUN" = 1 ]; then
  log "dry run complete"
  exit 0
fi

# Check the exact package paths in the resolved graph. Inverse cargo tree
# lookups can be ambiguous when a transitive caller uses another version.
python3 - <<'EOF'
import json
from pathlib import Path
import subprocess
import tomllib

manifest = tomllib.loads(Path("Cargo.toml").read_text())
patches = manifest["patch"]["crates-io"]
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"]
))
resolved = {node["id"] for node in metadata["resolve"]["nodes"]}
paths = {
    (p["name"], Path(p["manifest_path"]).resolve())
    for p in metadata["packages"] if p["id"] in resolved
}
for name, patch in patches.items():
    if isinstance(patch, dict) and patch.get("path", "").startswith("vendor/"):
        path = (Path(patch["path"]) / "Cargo.toml").resolve()
        if (name, path) not in paths:
            raise SystemExit(f"patched crate {name!r} did not resolve from {path.parent}")
EOF

# 5. Verify the workspace still builds (native release) and, by default, tests pass.
log "verifying: cargo build --release ..."
if ! cargo build --release --locked; then
  err "BUILD FAILED after upgrade — review the dependency diff"
  exit 1
fi
if [ "$RUN_TESTS" = 1 ]; then
  log "verifying: cargo test --workspace ..."
  if ! cargo test --workspace --locked; then
    err "TESTS FAILED after upgrade — review the dependency diff"
    exit 1
  fi
  for manifest in scripts/lab/h3-client/Cargo.toml tools/h3-udp-batch-check/Cargo.toml; do
    if [[ -f "$manifest" ]]; then
      cargo test --locked --manifest-path "$manifest"
    fi
  done
  if [[ -f fuzz/Cargo.toml ]]; then
    cargo metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1 >/dev/null
  fi
fi

# 6. Summary.
log "upgrade applied and verified. Changed manifests/lock:"
if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  git -C "$ROOT" --no-pager diff --stat -- "${inputs[@]}" || true
fi
cat <<EOF

Next steps:
  - Review all Cargo.toml and Cargo.lock changes
  - Merge fork updates separately using vendor/PATCHES.md
  - Verify native builds on each architecture
  - Keep it:       stage the reviewed dependency changes for a separate commit
EOF
log "done."
