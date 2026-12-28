# shellcheck shell=bash
# Source from the repository root. The internal lab and UDP test harness
# are absent from public exports. Each of these has an independent lock.
project_manifests=(Cargo.toml)
lock_only_manifests=()
for manifest in fuzz/Cargo.toml scripts/lab/h3-client/Cargo.toml tools/h3-udp-batch-check/Cargo.toml; do
  if [[ -f "$manifest" ]]; then
    project_manifests+=("$manifest")
  fi
done
# Never let cargo-edit rewrite the audited release pins or a fork's manifest.
# New fork versions need a three-way merge as documented in vendor/PATCHES.md.
for manifest in tools/vendor-pins/Cargo.toml vendor/{quinn-proto,rustls}/Cargo.toml; do
  if [[ -f "$manifest" ]]; then
    lock_only_manifests+=("$manifest")
  fi
done
# The updater and advisory checker both consume this array.
# shellcheck disable=SC2034
all_manifests=("${project_manifests[@]}" "${lock_only_manifests[@]}")
unset manifest
