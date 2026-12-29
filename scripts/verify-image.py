"""Check the Docker archive without extracting its files or importing a tag."""

import argparse
import hashlib
import io
import json
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(archive, arch, version, binary):
    with tarfile.open(archive) as outer:

        def read_blob(name):
            body = outer.extractfile(name).read()
            if name.startswith("blobs/sha256/"):
                assert hashlib.sha256(body).hexdigest() == name.rsplit("/", 1)[1]
            return body

        (entry,) = json.loads(read_blob("manifest.json"))
        assert entry["RepoTags"] == [f"reign:{version}"]
        config = json.loads(read_blob(entry["Config"]))
        assert config["architecture"] == arch and config["os"] == "linux"
        settings = config["config"]
        assert settings["User"] == "10001:10001"
        assert settings["Entrypoint"] == ["/reign"]
        assert settings["Cmd"] == ["serve"]
        assert set(settings["ExposedPorts"]) == {"8788/tcp", "8788/udp"}
        assert (
            settings["Labels"]["org.opencontainers.image.licenses"] == "AGPL-3.0-only"
        )
        files = {}
        for name in entry["Layers"]:
            with tarfile.open(fileobj=io.BytesIO(read_blob(name))) as layer:
                for item in layer.getmembers():
                    if item.isdir():
                        continue
                    assert item.isfile()
                    key = item.name.removeprefix("./")
                    assert key not in files
                    if key == "reign":
                        assert item.mode & 0o777 == 0o555
                    files[key] = layer.extractfile(item).read()
        assert set(files) == {
            "reign",
            "reign.toml",
            "data/.keep",
            "plugins/.keep",
            "LICENSE",
            "ROUTE-EXCEPTION",
            "route-sdk/BINARY-LICENSE",
            "route-sdk/THIRD-PARTY-NOTICES",
            "route-sdk/UPSTREAM",
        }, sorted(files)
        for name in ["LICENSE", "ROUTE-EXCEPTION"]:
            assert files[name] == (ROOT / name).read_bytes()
        for name in ["BINARY-LICENSE", "THIRD-PARTY-NOTICES", "UPSTREAM"]:
            assert (
                files[f"route-sdk/{name}"]
                == (ROOT / "vendor" / "route-sdk" / name).read_bytes()
            )
        assert files["reign.toml"] == (ROOT / "reign.toml").read_bytes()
        header = files["reign"][:20]
        assert header[:6] == b"\x7fELF\x02\x01"
        assert (
            int.from_bytes(header[18:20], "little") == {"amd64": 62, "arm64": 183}[arch]
        )
        if binary:
            assert files["reign"] == Path(binary).read_bytes()
        print(f"Verified {archive.name} · linux/{arch} · {len(files['reign'])} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("arch", choices=["amd64", "arm64"])
    parser.add_argument("version")
    parser.add_argument("--binary", type=Path)
    args = parser.parse_args()
    check(args.archive, args.arch, args.version, args.binary)
