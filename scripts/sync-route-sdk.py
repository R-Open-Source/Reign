# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

"""Maintainer tool. Pin a reviewed public Route-SDK commit without its binaries."""

import argparse
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "vendor" / "route-sdk"
PUBLIC = "https://github.com/R-Open-Source/Route-SDK"
FILES = [
    ".gitattributes",
    "Cargo.toml",
    "build.rs",
    "include/route.h",
    "release/ed25519.pub",
    "release/manifest.json",
    "release/manifest.sig",
    "LICENSE",
    "BINARY-LICENSE",
    "ROUTE-EXCEPTION",
    "THIRD-PARTY-NOTICES",
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="local public Route-SDK checkout")
    parser.add_argument("commit", help="reviewed upstream commit, full SHA")
    parser.add_argument(
        "--check", action="store_true", help="verify without writing files"
    )
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.commit):
        parser.error("supply the full commit ID")

    def git(*cmd):
        return subprocess.check_output(["git", "-C", args.checkout, *cmd])

    sources = (
        git("ls-tree", "-r", "--name-only", args.commit, "src").decode().splitlines()
    )
    if not sources or not all(re.fullmatch(r"src/[\w/]+\.rs", f) for f in sources):
        parser.error("unexpected source layout, review SDK before updating")
    files = {name: git("show", f"{args.commit}:{name}") for name in FILES + sources}
    version = json.loads(files["release/manifest.json"])["version"]
    key = files["release/ed25519.pub"].strip()
    if key != b"bbcd354854a8fa0a60abd62c4d187296669b150f43e20cb598c5261b77fe10db":
        parser.error("SDK key changed, verify rotation independently")
    if files["ROUTE-EXCEPTION"] != (ROOT / "ROUTE-EXCEPTION").read_bytes():
        parser.error("linking permission changed, review both licenses")
    if f'version = "={version}"' not in (ROOT / "Cargo.toml").read_text():
        parser.error("update the exact route-sdk dependency in Cargo.toml first")
    files["UPSTREAM"] = (
        f"Route Runtime and SDK v{version}\n"
        f"{PUBLIC}/tree/{args.commit}\n"
        f"{PUBLIC}/releases/tag/v{version}\n"
        "Public bindings under AGPL-3.0-only with ROUTE-EXCEPTION.\n"
        "The precompiled runtime is subject to BINARY-LICENSE.\n"
    ).encode()
    extra = {
        p.relative_to(DEST).as_posix() for p in DEST.rglob("*") if p.is_file()
    } - files.keys()
    if extra:
        parser.error(f"review obsolete or extra files first: {sorted(extra)}")
    for name, content in files.items():
        path = DEST / name
        if not path.is_file() or path.read_bytes() != content:
            if args.check:
                parser.error("vendored file differs from upstream: " + name)
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(content)
    print(f"Route-SDK {version} @ {args.commit} ({len(files)} files)")


if __name__ == "__main__":
    main()
