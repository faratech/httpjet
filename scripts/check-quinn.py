#!/usr/bin/env python3
"""Run Quinn's unit tests with HTTPJet's actual TLS dependencies and features."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
QUINN = ROOT / "vendor/quinn-proto"
TRANSPORT = {"quinn-proto", "rustls", "aws-lc-rs", "aws-lc-sys", "hj-gcm"}


def graph(args, edges, source):
    output = subprocess.check_output(
        ["cargo", "tree", "--prefix", "none", "--format", "{p}|{f}", "--no-dedupe",
         "--edges", edges, *args], cwd=ROOT, text=True,
    )
    rows = {s.replace(f"({source})", f"({QUINN})") for s in output.splitlines()
            if s.partition(" ")[0] in TRANSPORT}
    if len(rows) != len(TRANSPORT) or {s.partition(" ")[0] for s in rows} != TRANSPORT:
        raise SystemExit(f"missing or duplicate transport dependency in {sorted(rows)}")
    return rows


def main():
    server = graph(["--locked", "-p", "httpjet"], "normal,build", QUINN)
    # Quinn is a separate workspace. Patch a throwaway manifest so its
    # standalone lock and the crate published upstream remain independently testable.
    # /tmp can be a RAM disk, and a debug build of the TLS stack is large.
    with tempfile.TemporaryDirectory(prefix="httpjet-quinn-", dir="/var/tmp") as tmp:
        trial = Path(tmp).resolve()
        shutil.copytree(QUINN / "src", trial / "src")
        shutil.copyfile(QUINN / "Cargo.lock", trial / "Cargo.lock")
        manifest = trial / "Cargo.toml"
        tls = json.dumps(str(ROOT / "vendor/rustls"), ensure_ascii=False)
        manifest.write_text((QUINN / "Cargo.toml").read_text() +
                            '\n[patch.crates-io]\nrustls = { path = ' + tls + ' }\n')
        # The weak-dependency syntax is important. "rustls/default" also
        # enables Quinn's feature named rustls, which selects its Ring backend.
        args = ["--manifest-path", manifest, "--no-default-features", "--features",
                "rustls-aws-lc-rs,log,rustls?/default,aws-lc-rs?/default"]
        tests = graph(args, "normal,build,dev", trial)
        if tests != server:
            raise SystemExit(f"server {sorted(server - tests)} differs from tests {sorted(tests - server)}")
        print("Quinn and TLS versions, paths and features match HTTPJet", flush=True)
        subprocess.run(["cargo", "test", "--locked", "--lib", *args], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
