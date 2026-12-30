"""Migrate a real 0.3 or 0.4 SQLite volume to PostgreSQL and S3. No live volume access."""

import argparse
import contextlib
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pg
import portal
from e2e import ROOT, Browser, Inputs
from services import (
    CLIENT,
    GET,
    HOME,
    ID,
    PUT,
    SCOPE,
    free_port,
    import_file,
    wait_for,
)


def upgrade(checkout, old):
    new = ROOT / "target/debug"
    target = "linux" if sys.platform.startswith("linux") else "macos"
    target += "-arm64" if os.uname().machine in ("arm64", "aarch64") else "-amd64"
    with tempfile.TemporaryDirectory(prefix="reign-upgrade-") as path, pg.Lab() as lab:
        work = Path(path)
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("REIGN_", "ROUTE_"))
        }
        port = free_port()
        origin = f"http://localhost:{port}"
        (work / "plugins").mkdir()
        (work / "reign.toml").write_text(
            (checkout / "reign.toml").read_text().replace("8780", str(port))
        )
        portal.configure(env, port)
        env["REIGN_SERVICE_BIND"] = "127.0.0.1:0"

        def run(*args, **kw):
            return subprocess.run(
                args, cwd=work, env=env, text=True, check=True, timeout=90, **kw
            )

        key = work / "test.pk8"
        env["REIGN_PUBLISHERS"] = run(
            old / "reign-pack", "keygen", "--key", key, capture_output=True
        ).stdout.strip()
        for release, root, bin_dir in [
            ("1.0.0", checkout, old),
            ("2.0.0-pre.1", ROOT, new),
        ]:
            manifest = work / release
            manifest.mkdir()
            source = root / "examples/relay-lab"
            shutil.copy(source / "clients.toml", manifest)
            (manifest / "service.toml").write_text(
                (source / "service.toml")
                .read_text()
                .replace('release = "1.0.0"', f'release = "{release}"')
            )
            run(
                bin_dir / "reign-pack",
                "pack",
                "--dir",
                manifest,
                "--key",
                key,
                "--binary",
                bin_dir / "relay-lab",
                "--out",
                work / (release + ".reign"),
                "--target",
                target,
            )
        key.unlink()
        password = secrets.token_urlsafe(22)
        run(old / "reign", "init", input=password + "\n")
        profile = work / "lab.portal"
        with os.fdopen(
            os.open(profile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
        ) as out:
            run(
                old / "reign",
                "portal-create",
                "upgrade",
                "--address",
                env["REIGN_ROUTE_BIND"],
                "--management",
                stdout=out,
            )

        def install(admin, csrf, version):
            ticket = import_file(
                admin, csrf, (work / (version + ".reign")).read_bytes()
            )
            attrs = Inputs(admin.call(HOME + "?preview=" + ticket)).values
            admin.call(HOME + "/action", dict(attrs, action="install"), 303)
            wait_for(admin, lambda h: "运行中" in h and version in h)

        state = {"number": 72, "label": "before upgrade" * 200}
        prior_version = (
            2
            if "manifest_version = 1"
            in (checkout / "examples/relay-lab/service.toml").read_text()
            else 3
        )
        for root in [old, new]:
            if root == new:
                (work / "reign.toml").write_text(
                    (ROOT / "reign.toml").read_text().replace("8780", str(port))
                )
                source = work / "old"
                (work / "data").rename(source)
                run(
                    sys.executable,
                    ROOT / "scripts/migrate-sqlite.py",
                    "--source",
                    source,
                    "--output",
                    work / "before",
                )
                with contextlib.closing(
                    sqlite3.connect(source / "reign.sqlite3")
                ) as db:
                    assert (
                        db.execute("PRAGMA user_version").fetchone()[0] == prior_version
                    )
                    assert (
                        db.execute("SELECT COUNT(*) FROM installed").fetchone()[0] == 1
                    )
                env.update(
                    {k: v for k, v in lab.env().items() if k.startswith("REIGN_")}
                )
                # Input corruption and a failed S3 configuration must leave the
                # target database empty and safe for a clean retry.
                digest = work / "before/SHA256"
                saved = digest.read_bytes()
                digest.write_text("0" * 64)

                def refuse():
                    result = subprocess.run(
                        [new / "reign", "import-legacy", "--input", work / "before"],
                        cwd=work,
                        env=env,
                        capture_output=True,
                        timeout=30,
                        check=False,
                    )
                    assert result.returncode and not (work / "data/volume.id").exists()
                    assert (
                        lab.query(
                            "SELECT count(*) FROM pg_tables WHERE schemaname='public'"
                        )
                        == "0"
                    )
                    assert (
                        lab.query(
                            "SELECT count(*) FROM pg_database WHERE datname LIKE 'rgstage_%'"
                        )
                        == "0"
                    )

                refuse()
                digest.write_bytes(saved)
                bucket = env.pop("REIGN_S3_BUCKET")
                refuse()
                env["REIGN_S3_BUCKET"] = bucket
                run(new / "reign", "import-legacy", "--input", work / "before")
                assert lab.query("SELECT codec FROM service_blobs") == "zstd"
                for table in ["sessions", "grants", "codes", "devices", "portals"]:
                    assert lab.query(f"SELECT COUNT(*) FROM {table}") == "0"
                assert lab.query("SELECT COUNT(*) FROM legacy_rows") == "1"
                assert lab.query("SELECT COUNT(*) FROM service_files") == "1"
                assert (
                    lab.query(
                        "SELECT COUNT(*) FROM audit_events WHERE action='volume.migrate'"
                    )
                    == "1"
                )
                profile = portal.provision(work, env, "new")
            proc = subprocess.Popen([root / "reign", "serve"], cwd=work, env=env)
            try:
                for _ in range(150):
                    if (
                        subprocess.run(
                            [root / "reign", "health"],
                            cwd=work,
                            env=env,
                            check=False,
                            capture_output=True,
                        ).returncode
                        == 0
                    ):
                        break
                    assert proc.poll() is None
                    time.sleep(0.1)
                with portal.browser_adapter(profile, port):
                    admin = Browser(origin)
                    csrf = admin.login("admin", password)
                    if root == old:
                        install(admin, csrf, "1.0.0")
                        token = admin.tokens(SCOPE, CLIENT)["access_token"]
                        legacy = admin.route(PUT, state, token=token)
                        assert legacy["value"] == state
                    else:
                        assert "已安装（0）" in admin.call(HOME)
                        assert "旧服务" in admin.call("/admin/data?service=" + ID)
                        import_file(
                            admin, csrf, (work / "1.0.0.reign").read_bytes(), 400
                        )
                        install(admin, csrf, "2.0.0-pre.1")

                        def check(admin=admin, legacy=legacy):
                            token = admin.tokens(SCOPE, CLIENT)["access_token"]
                            current = admin.route(GET, token=token)
                            assert current["release"] == "2.0.0-pre.1"
                            assert (
                                current["space"] == legacy["space"]
                                and current["value"] == state
                            )

                        check()
                        assert lab.query("SELECT count(*) FROM legacy_rows") == "0"
                        assert (
                            lab.query(
                                "SELECT count(*) FROM service_databases WHERE ready"
                            )
                            == "1"
                        )
            finally:
                proc.terminate()
                proc.wait(timeout=20)
        print(
            f"Legacy SQLite v{prior_version} account, CA, personal space, old bundle rejection, PostgreSQL import and S3 readback OK",
            flush=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--bin", type=Path, required=True)
    args = parser.parse_args()
    upgrade(args.checkout.resolve(), args.bin.resolve())
