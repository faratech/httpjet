#!/usr/bin/env bash
# deps-advisory.sh — fail when RustSec reports findings in any lock, or when a
# transport-critical crate has a newer compatible release than the lockfiles pin.
#
# Advisory databases lag upstream security releases: quinn-proto 0.11.19 (2026-09-30,
# GHSA-53rm-773f-4q8c) was in neither RustSec nor Dependabot six days later. The
# version watch is the early signal; review the upstream changelog when it fires.
#
# Usage: [REPORT=path.md] bash scripts/deps-advisory.sh
# Exit status: 0 clean, 1 findings (report lists them), 2 tool failure.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
source scripts/lib/dependency-manifests.sh

CRITICAL='quinn-proto|quinn-udp|rustls|rustls-webpki|rustls-pki-types|aws-lc-rs|aws-lc-sys|tokio|httparse|io-uring|zstd-safe|zstd-sys|brotli|brotli-decompressor|h2|hyper|http|mio|socket2|openssl|openssl-sys|bcrypt|libc'
# Scratch files live in a private directory: root runs this from cron, and names next to a
# listable mktemp file in a shared /tmp could be pre-created by another account.
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
report="$work/report.md"
findings=0

command -v cargo-audit >/dev/null 2>&1 || cargo audit --version >/dev/null 2>&1 || {
  echo "cargo-audit is required (cargo install cargo-audit --locked)" >&2
  exit 2
}

{
  echo "# Dependency advisory report"
  echo
  echo "Generated $(date -u +%Y-%m-%dT%H:%M:%SZ) at $(git rev-parse --short HEAD 2>/dev/null || echo unknown)."
  echo
  echo "## RustSec (cargo audit, warnings denied)"
  echo
} >"$report"
if cargo audit --deny warnings >"$report.audit" 2>&1; then
  echo "No advisories." >>"$report"
else
  findings=1
  { echo '```'; grep -vE '^\s*(Fetching|Loaded|Updating|Scanning)' "$report.audit"; echo '```'; } >>"$report"
fi

# The gather writer and rustls must link the same AWS-LC build. A direct
# dependency can lag a minor version without triggering the update check.
if grep -qx 'name = "hj-gcm"' Cargo.lock; then
  count=$(awk '$0 == "name = \"aws-lc-sys\"" {n++} END {print n+0}' Cargo.lock)
  if [ "$count" -ne 1 ]; then
    findings=1
    printf '\nExpected one aws-lc-sys version in Cargo.lock, found %s. Check hj-gcm and aws-lc-rs.\n' "$count" >>"$report"
  fi
fi

# The forks under vendor/ are path dependencies, which cargo audit and cargo update skip in
# the workspace lockfile. Their crates.io releases are pinned in tools/vendor-pins and scanned
# there. The two ignored notices are "unmaintained" dependencies of the upstream pprof release
# only; neither crate is in the workspace lockfile.
PINS="tools/vendor-pins"
if [ -f "$PINS/Cargo.lock" ]; then
  {
    echo
    echo "## RustSec for the vendored releases ($PINS/Cargo.lock, warnings denied)"
    echo
  } >>"$report"
  if cargo audit --deny warnings --ignore RUSTSEC-2025-0057 --ignore RUSTSEC-2026-0441 \
    --file "$PINS/Cargo.lock" >"$report.pins" 2>&1; then
    echo "No advisories." >>"$report"
  else
    findings=1
    { echo '```'; grep -vE '^\s*(Fetching|Loaded|Updating|Scanning)' "$report.pins"; echo '```'; } >>"$report"
  fi
  for fork in vendor/*/Cargo.toml; do
    [ -f "$fork" ] || continue
    name="$(awk '/^\[package\]/{p=1;next} /^\[/{p=0} p && /^name[[:space:]]*=/{gsub(/"/,"",$3); print $3; exit}' "$fork")"
    version="$(awk '/^\[package\]/{p=1;next} /^\[/{p=0} p && /^version[[:space:]]*=/{gsub(/"/,"",$3); print $3; exit}' "$fork")"
    if ! grep -qE "^$name = \"=$version\"$" "$PINS/Cargo.toml" ||
      ! awk -v n="$name" -v v="$version" \
        '$0 == "name = \"" n "\"" { seen = 1; next } seen && $0 == "version = \"" v "\"" { ok = 1; exit } /^\[\[package\]\]/ { seen = 0 } END { exit !ok }' \
        "$PINS/Cargo.lock"; then
      findings=1
      echo "- \`$fork\` is $name $version, which \`$PINS\` does not pin and lock." >>"$report"
    fi
  done
elif compgen -G 'vendor/*/Cargo.toml' >/dev/null; then
  # Forks without their pins are scanned by nothing: a source tree that drops the pins
  # (the public export once did) must fail here, not pass with a note.
  findings=1
  { echo; echo "## Vendored releases: vendor/ has forks but there is no $PINS/Cargo.lock to scan them."; echo; } >>"$report"
else
  { echo; echo "## Vendored releases: none."; echo; } >>"$report"
fi

for manifest in "${all_manifests[@]}"; do
  [ -f "$manifest" ] || continue
  lock="${manifest%Cargo.toml}Cargo.lock"
  if [[ ! -f "$lock" ]]; then
    findings=1
    printf '\nMissing lockfile for `%s`.\n' "$manifest" >>"$report"
    continue
  fi
  # Reuse the database fetched above. Exceptions for upstream pprof
  # dependencies apply only to the separate vendor-pins graph.
  if [[ "$manifest" != Cargo.toml && "$manifest" != "$PINS/Cargo.toml" ]]; then
    printf '\n## RustSec (%s, warnings denied)\n\n' "$lock" >>"$report"
    if cargo audit --no-fetch --deny warnings --file "$lock" >"$report.audit" 2>&1; then
      echo "No advisories." >>"$report"
    else
      findings=1
      { echo '```'; cat "$report.audit"; echo '```'; } >>"$report"
    fi
  fi
  { echo; echo "## Newer compatible transport-critical releases ($lock)"; echo; } >>"$report"
  if ! cargo update --dry-run --manifest-path "$manifest" >"$report.update" 2>&1; then
    { echo '```'; cat "$report.update"; echo '```'; } >>"$report"
    exit 2
  fi
  pending="$(grep -E "^\s*Updating ($CRITICAL) v" "$report.update" | sed 's/^ *//' || true)"
  if [ -n "$pending" ]; then
    findings=1
    { echo '```'; echo "$pending"; echo '```'; } >>"$report"
  else
    echo "None." >>"$report"
  fi
done

[ -n "${REPORT:-}" ] && cp "$report" "$REPORT"
cat "$report"
exit "$findings"
