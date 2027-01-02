# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

"""Bundle pre-verified Docker archives or native command-line tools for download."""

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "vendor/route-sdk"


def copy(src, dest, executable=False):
    if src.is_symlink() or not src.is_file():
        raise ValueError("missing or unexpected release input " + str(src))
    if src.suffix == ".wasm" or (executable and src.suffix != ".py"):
        data = src.read_bytes()
        markers = [b"/Users/", b"/home/runner/", b"/private/var/folders/", b"BEGIN PRIVATE KEY"]
        if len(str(Path.home())) > 3:
            markers.append(str(Path.home()).encode())
        if any(marker in data for marker in markers):
            raise ValueError(f"Rebuild {src.name} with remapped paths and no embedded secrets")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    dest.chmod(0o755 if executable else 0o644)


def bundle(args, version, folder):
    for name in ("LICENSE", "ROUTE-EXCEPTION"):
        copy(ROOT / name, folder / name)
    # Keep the operational recovery steps accessible during a network outage.
    for doc in ("recovery", "deployment", "native-login"):
        text = (ROOT / f"docs/{doc}.md").read_text(encoding="utf-8")
        for page in ("recovery", "deployment", "native-login"):
            text = text.replace(f"]({page}.md", f"]({page.upper()}.md")
        version_url = f"https://github.com/R-Open-Source/Reign/blob/v{version}/"
        text = text.replace("](../", "](" + version_url)
        text = re.sub(r"\]\(([a-z][-a-z]+\.md)", r"](" + version_url + r"docs/\1", text)
        (folder / f"{doc.upper()}.md").write_text(text, encoding="utf-8")
    copy(
        ROOT / "scripts/migrate-sqlite.py",
        folder / "bin/migrate-sqlite.py",
        executable=True,
    )
    for name in ("UPSTREAM", "BINARY-LICENSE", "THIRD-PARTY-NOTICES"):
        copy(SDK / name, folder / "route-sdk" / name)
    (folder / "SOURCE").write_text(
        f"Reign v{version}\n"
        f"https://github.com/R-Open-Source/Reign/tree/v{version}\n"
        f"https://github.com/R-Open-Source/Reign/blob/v{version}/docs/deployment.md\n"
        f"https://github.com/R-Open-Source/Reign/blob/v{version}/docs/integration.md\n"
        "See DEPLOYMENT.md, NATIVE-LOGIN.md and RECOVERY.md for offline instructions.\n"
        "See LICENSE and ROUTE-EXCEPTION. The runtime license is in route-sdk/.\n",
        encoding="utf-8",
    )
    for name in ("reign-client", "reign-portal", "reign-pack"):
        binary = args.tools / name
        with binary.open("rb") as f:
            header = f.read(20)
        if args.target == "macos-arm64":
            valid = header.startswith(bytes.fromhex("cffaedfe0c000001"))
        else:
            valid = (
                header[:6] == b"\x7fELF\x02\x01"
                and int.from_bytes(header[18:20], "little")
                == {"linux-amd64": 62, "linux-arm64": 183}[args.target]
            )
        if not valid:
            raise ValueError("incorrect binary target for " + name)
        copy(binary, folder / "bin" / name, executable=True)
    if args.target.startswith("linux-"):
        arch = args.target.split("-")[1]
        image = args.dist / f"reign-{version}-{args.target}.tar"
        subprocess.run(
            [
                sys.executable,
                "-B",
                ROOT / "scripts/verify-image.py",
                image,
                arch,
                version,
            ],
            check=True,
        )
        copy(image, folder / image.name)
        copy(ROOT / "docker/rootfs/POSTGRES-NOTICES", folder / "POSTGRES-NOTICES")
        for name in (
            "compose.yaml", "compose.directory.yaml", "compose.postgres.yaml", "compose.rustfs.yaml",
            "reign.toml", "plugins/.gitkeep", "docker/bootstrap/pg_hba.conf",
            "docker/bootstrap/postgres.sh", "docker/bootstrap/storage-keys.sh",
            "docker/bootstrap/storage-init.sh",
        ):
            copy(ROOT / name, folder / "deploy" / name)
        for name in ("reign-setup", "docker/bootstrap/create-db.sh"):
            copy(ROOT / name, folder / "deploy" / name, executable=True)
        # Offline bundles load reign:<version> directly from the enclosed
        # Docker archive. The repository's Compose file uses the GHCR tag.
        compose = folder / "deploy/compose.yaml"
        default = "${REIGN_IMAGE:-ghcr.io/r-open-source/reign:" + version + "}"
        config = compose.read_text(encoding="utf-8")
        if config.count(default) != 1:
            raise ValueError("Compose image does not match the release version")
        compose.write_text(
            config.replace(default, "${REIGN_IMAGE:-reign:" + version + "}"),
            encoding="utf-8",
        )
        copy(args.dist / "preferences.wasm", folder / "preferences.wasm")
        copy(ROOT / "modules/preferences/preferences.toml", folder / "preferences.toml")
    hashes = []
    for p in sorted(folder.rglob("*")):
        if p.is_file():
            hashes.append(
                hashlib.sha256(p.read_bytes()).hexdigest()
                + "  "
                + p.relative_to(folder).as_posix()
                + "\n"
            )
    (folder / "SHA256SUMS").write_text("".join(hashes), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["linux-amd64", "linux-arm64", "macos-arm64"])
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    version = re.search(
        r'^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.MULTILINE
    )[1]
    name = f"reign-{version}-{args.target}"
    args.dist.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.dist) as temp:
        folder = Path(temp) / name
        bundle(args, version, folder)
        archive = Path(temp) / (name + ".tar.gz")
        with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as out:
            for p in sorted(folder.rglob("*")):
                if not p.is_file() and not p.is_dir():
                    continue
                info = out.gettarinfo(
                    str(p), (Path(name) / p.relative_to(folder)).as_posix()
                )
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                if p.is_dir():
                    # In particular the bind-mounted plugins directory must
                    # be traversable by the non-root Reign container.
                    info.mode = 0o755
                    out.addfile(info)
                    continue
                with p.open("rb") as data:
                    out.addfile(info, data)
        dest = args.dist / archive.name
        archive.replace(dest)
        print(dest)


if __name__ == "__main__":
    main()
