#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

"""Combine the two verified release images into one digest-preserving OCI layout."""

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
SOURCE = "https://github.com/R-Open-Source/Reign"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read(archive, name):
    # Do not extract paths or run programs from a release bundle.
    entry = archive.getmember(name)
    if not entry.isfile() or entry.size > 256 * 1024 * 1024:
        raise ValueError(f"Unexpected archive entry {name}")
    return archive.extractfile(entry).read()


def add_image(bundle, version, arch, blobs, source):
    name = f"reign-{version}-linux-{arch}"
    with tarfile.open(bundle, "r:gz") as release:
        data = read(release, f"{name}/{name}.tar")

    # Check the file allowlist, ELF targets, labels and embedded release files.
    # Use the verifier from the publishing branch with the tagged reference data.
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / f"{name}.tar"
        image.write_bytes(data)
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                source / "scripts/verify-image.py",
                image,
                arch,
                version,
            ],
            check=True,
        )
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        (docker,) = json.loads(read(archive, "manifest.json"))
        (desc,) = json.loads(read(archive, "index.json"))["manifests"]
        platform = {"os": "linux", "architecture": arch}
        if desc["platform"] != platform or desc["mediaType"] != MANIFEST:
            raise ValueError(f"Unexpected platform or media type in {name}")

        def copy_blob(item, expected=None):
            checksum = item["digest"]
            if not re.fullmatch(r"sha256:[a-f0-9]{64}", checksum):
                raise ValueError("Invalid OCI digest")
            path = "blobs/" + checksum.replace(":", "/")
            if expected is not None and path != expected:
                raise ValueError("Docker archive and OCI manifest disagree")
            blob = read(archive, path)
            if len(blob) != item["size"] or digest(blob) != checksum:
                raise ValueError(f"Corrupt OCI blob {checksum}")
            dest = blobs / checksum.split(":")[1]
            if not dest.exists():
                dest.write_bytes(blob)
            return blob

        manifest = json.loads(copy_blob(desc))
        config = json.loads(copy_blob(manifest["config"], docker["Config"]))
        if config["config"]["Labels"]["org.opencontainers.image.source"] != SOURCE:
            raise ValueError("Image is not linked to Reign")
        if len(manifest["layers"]) != len(docker["Layers"]):
            raise ValueError("Mismatched layer count")
        for layer, path in zip(manifest["layers"], docker["Layers"]):
            copy_blob(layer, path)
        # Drop the build host's local docker.io/library/reign tag annotation.
        return {k: desc[k] for k in ("mediaType", "digest", "size", "platform")}


def assemble(tag, revision, release, assets, source, layout):
    if (
        not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-pre\.[0-9]+", tag)
        or release["tag_name"] != tag
        or release["draft"]
        or not release["prerelease"]
        or not re.fullmatch("[0-9a-f]{40}", revision)
    ):
        raise ValueError("Expected a published Reign pre-release")
    version = tag[1:]
    cargo = (source / "Cargo.toml").read_text(encoding="utf-8")
    if re.search(r'^version = "([^"]+)"', cargo, re.MULTILINE)[1] != version:
        raise ValueError("Version mismatch between tag and workspace")
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)
    manifests = []
    for arch in ("amd64", "arm64"):
        filename = f"reign-{version}-linux-{arch}.tar.gz"
        (asset,) = [a for a in release["assets"] if a["name"] == filename]
        bundle = assets / filename
        if (
            asset["state"] != "uploaded"
            or digest(bundle.read_bytes()) != asset["digest"]
        ):
            raise ValueError(f"Not the published artifact: {filename}")
        manifests.append(add_image(bundle, version, arch, blobs, source))

    index = {
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": manifests,
        "annotations": {
            "org.opencontainers.image.title": "Reign",
            "org.opencontainers.image.description": "R Open Source account, Route gateway and managed service host",
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.version": version,
            "org.opencontainers.image.revision": revision,
            "org.opencontainers.image.licenses": "AGPL-3.0-only",
        },
    }
    data = json.dumps(index, sort_keys=True, separators=(",", ":")).encode()
    checksum = digest(data)
    (blobs / checksum.split(":")[1]).write_bytes(data)
    ref = {
        "mediaType": INDEX,
        "digest": checksum,
        "size": len(data),
        "annotations": {"org.opencontainers.image.ref.name": "release"},
    }
    (layout / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": [ref]})
    )
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    print("Multi-platform index", checksum)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("revision")
    parser.add_argument("metadata", type=Path)
    parser.add_argument("assets", type=Path)
    parser.add_argument("source", type=Path)
    parser.add_argument("layout", type=Path)
    args = parser.parse_args()
    assemble(
        args.tag,
        args.revision,
        json.loads(args.metadata.read_bytes()),
        args.assets,
        args.source,
        args.layout,
    )
