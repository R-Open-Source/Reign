"""Upgrade a disposable real 0.3 host and v1 relay-lab. No live volume access."""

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

import portal
from e2e import ROOT, Browser, Inputs
from services import (
    CLIENT,
    GET,
    HOME,
    ID,
    PUT,
    SCOPE,
    data_page,
    free_port,
    import_file,
    wait_for,
)


def upgrade(checkout, old):
    new = ROOT / "target/debug"
    target = "linux" if sys.platform.startswith("linux") else "macos"
    target += "-arm64" if os.uname().machine in ("arm64", "aarch64") else "-amd64"
    with tempfile.TemporaryDirectory(prefix="reign-upgrade-") as path:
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
            (ROOT / "reign.toml").read_text().replace("8780", str(port))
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

        state = {"number": 72, "label": "before upgrade"}
        dbpath = work / "data/reign.sqlite3"
        for root in [old, new]:
            if root == new:
                run(new / "reign", "backup", "--output", work / "before")
                run(new / "reign", "verify-backup", "--input", work / "before")
                with contextlib.closing(sqlite3.connect(dbpath)) as db:
                    assert db.execute("PRAGMA user_version").fetchone()[0] == 2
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
                        wait_for(admin, lambda h: "运行中" in h)
                        token = admin.tokens(SCOPE, CLIENT)["access_token"]
                        assert admin.route(GET, token=token) == legacy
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
                        point = Inputs(admin.call("/admin/data?service=" + ID)).values[
                            "backup"
                        ]
                        admin.call(
                            "/admin/data/action",
                            {
                                **data_page(admin),
                                "action": "restore",
                                "backup": point,
                                "confirm": ID,
                            },
                            303,
                        )
                        wait_for(admin, lambda h: "运行中" in h)
                        check()
            finally:
                proc.terminate()
                proc.wait(timeout=20)
        with contextlib.closing(sqlite3.connect(dbpath)) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 3
        print(
            "Real Reign 0.3 to 0.4 host, old v1 process, v2 file import and legacy restore OK",
            flush=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--bin", type=Path, required=True)
    args = parser.parse_args()
    upgrade(args.checkout.resolve(), args.bin.resolve())
