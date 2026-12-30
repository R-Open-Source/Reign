"""Route-only discovery test. All servers and credentials are disposable."""

import base64
import contextlib
import json
import secrets
import select
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import pg

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/debug"


def ports(count):
    with contextlib.ExitStack() as handles:
        result = []
        while len(result) < count:
            tcp = handles.enter_context(socket.socket())
            tcp.bind(("127.0.0.1", 0))
            udp = handles.enter_context(
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            )
            try:
                udp.bind(tcp.getsockname())
            except OSError:
                continue
            result.append(tcp.getsockname()[1])
        return result


def run():
    with (
        tempfile.TemporaryDirectory(prefix="reign-dir-") as tmp,
        pg.Lab() as lab,
        contextlib.ExitStack() as processes,
    ):
        tmp = Path(tmp)
        (tmp / "plugins").mkdir()
        (tmp / "reign.toml").write_text((ROOT / "reign.toml").read_text())
        control, public_a, public_b, directory = ports(4)
        a = f"route://127.0.0.1:{public_a}"
        b = f"route://localhost:{public_b}"
        locator = f"route://127.0.0.1:{directory}"
        env = lab.env()
        env.update(REIGN_BIND=f"127.0.0.1:{control}", REIGN_SERVICE_BIND="127.0.0.1:0")
        password = secrets.token_urlsafe(24)

        def cmd(*args, client=False, ok=True):
            binary = BIN / ("reign-client" if client else "reign")
            p = subprocess.run(
                [binary, *args],
                cwd=tmp,
                env=env,
                text=True,
                input=password + "\n",
                capture_output=True,
                check=False,
                timeout=35,
            )
            assert (p.returncode == 0) == ok, (args[0], p.stderr[:300])
            return p

        @contextlib.contextmanager
        def serve(port, target, online=True):
            env.update(REIGN_ROUTE_BIND=f"127.0.0.1:{port}", REIGN_ROUTE_PUBLIC=target)
            if online:
                env.update(
                    REIGN_DIRECTORY_BIND=f"127.0.0.1:{directory}",
                    REIGN_ROUTE_DIRECTORY=locator,
                )
            else:
                env.pop("REIGN_DIRECTORY_BIND", None)
                env.pop("REIGN_ROUTE_DIRECTORY", None)
            proc = subprocess.Popen([BIN / "reign", "serve"], cwd=tmp, env=env)
            try:
                for _ in range(150):
                    assert proc.poll() is None, "server exited during startup"
                    if (
                        subprocess.run(
                            [BIN / "reign", "health"],
                            cwd=tmp,
                            env=env,
                            capture_output=True,
                            check=False,
                            timeout=5,
                        ).returncode
                        == 0
                    ):
                        break
                    time.sleep(0.08)
                else:
                    raise AssertionError("server startup timed out")
                yield
            finally:
                proc.terminate()
                proc.wait(timeout=20)

        def keygen(key):
            public = cmd("--generate-device-key", key, client=True).stdout.strip()
            assert (
                cmd("--show-device-public", key, client=True).stdout.strip() == public
            )
            return public

        def offer(public, path, target):
            p = cmd("route-invite", "--device-public", public, "--address", target)
            data = json.loads(p.stdout)
            assert target not in p.stdout and data["address"].startswith(
                "route://enc/v1/"
            )
            path.write_text(p.stdout)
            return data, next(
                v.split()[-1]
                for v in p.stderr.splitlines()
                if v.startswith("Pairing SHA-256 ")
            )

        def login(key, *args, ok=True):
            return cmd(
                "--device-key",
                key,
                "--username",
                "admin",
                "--approve",
                "--tcp",
                *args,
                client=True,
                ok=ok,
            )

        def state(key):
            p = Path(str(key) + ".route-mark")
            assert p.stat().st_mode & 0o077 == 0
            return json.loads(p.read_text())

        cmd("init")
        oldkey, key, other = [tmp / (n + ".key") for n in ["old", "new", "other"]]
        oldpub, public = keygen(oldkey), keygen(key)
        keygen(other)
        oldfile, file = tmp / "old.json", tmp / "pair.json"
        with serve(public_a, a, online=False):
            old, oldpin = offer(oldpub, oldfile, a)
            assert old["format"] == 1
            login(oldkey, "--pairing", oldfile, "--fingerprint", oldpin)
            previous = state(oldkey)
            # pre.2 saved only the fingerprint and anti-rollback mark.
            Path(str(oldkey) + ".route-mark").write_text(
                json.dumps({k: previous[k] for k in ("pin", "mark")})
            )
        with serve(public_a, a):
            offline = cmd(
                "route-invite", "--device-public", oldpub, "--address", a, "--offline"
            )
            assert json.loads(offline.stdout)["format"] == 1
            assert cmd("route-directory", "status").stdout.endswith("Devices 0\n")
            cmd("route-directory", "grant", "--device-public", oldpub)
            login(
                oldkey,
                "--directory",
                locator,
                "--pairing",
                oldfile,
            )
            oldfile.unlink()
            data, pin = offer(public, file, a)
            assert (
                data["format"] == 2
                and data["directory"] == locator
                and data["id"] == old["id"]
            )
            stable = "route://id/" + data["id"]
            tamper = tmp / "tampered.json"
            tamper.write_text(json.dumps(dict(data, directory=a)))
            login(key, "--pairing", file, ok=False)
            login(key, "--pairing", tamper, "--fingerprint", pin, ok=False)
            login(other, "--pairing", file, "--fingerprint", pin, ok=False)
            login(key, "--pairing", file, "--fingerprint", pin, "--verify")
            login(key, "--server", a, ok=False)
            saved = state(key)
            first = saved["mark"]["version"]
            login(key, "--server", stable)
            assert state(key) == saved
            assert cmd("route-directory", "status").stdout.endswith("Devices 2\n")
            cmd("route-directory", "publish", "--address", locator, ok=False)
            # Keep a real application alive across the complete loss of A.
            active = subprocess.Popen(
                [BIN / "examples/directory-check", file, key, pin],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
                cwd=tmp,
                env=env,
            )

            def stop_client():
                if active.poll() is None:
                    active.kill()
                    active.wait(timeout=10)

            processes.callback(stop_client)
            active.stdin.write(password + "\n")
            active.stdin.flush()
            assert select.select([active.stdout], [], [], 20)[0]
            assert active.stdout.readline().strip() == f"ready {public_a}"
            file.unlink()
        assert not file.exists() and not oldfile.exists()
        with serve(public_b, b):
            with socket.socket() as closed:
                assert closed.connect_ex(("127.0.0.1", public_a)) != 0
            active.stdin.write("switch\n")
            active.stdin.flush()
            out = active.communicate(timeout=25)[0]
            assert active.returncode == 0 and out.strip() == f"moved {public_b}", out
            login(key, "--server", stable, "--verify")
            login(oldkey, "--server", stable)
            latest = state(key)
            assert latest["mark"]["version"] > first
            assert b not in json.dumps(latest)
            print(
                "Permanent ID migrated host and port with A down and both pairing files removed",
                flush=True,
            )
            # Old, corrupt and missing directory replies never use cached or bootstrap locations.
            current = lab.query(
                "SELECT envelope FROM route_directory_devices WHERE device_public=decode('"
                + base64.urlsafe_b64decode(public + "=").hex()
                + "','hex')"
            )
            assert current != data["address"]
            for broken in [data["address"], "route://enc/v1/not-valid"]:
                lab.query(
                    f"UPDATE route_directory_devices SET envelope='{broken}' WHERE envelope='{current}'"
                )
                login(key, "--server", stable, ok=False)
                assert state(key) == latest
                lab.query(
                    f"UPDATE route_directory_devices SET envelope='{current}' WHERE envelope='{broken}'"
                )
            lab.query("UPDATE route_directory_devices SET refresh_after=0")
            login(key, "--server", stable)
            assert state(key)["mark"]["version"] > latest["mark"]["version"]
            # Simulate replacing the published port without restarting this listener.
            cmd("route-directory", "publish", "--address", a)
            assert cmd("route-info").stdout.splitlines()[0] == a
            login(key, "--server", stable, ok=False)
            cmd("route-directory", "publish", "--address", b)
            login(key, "--server", stable)
            published = state(key)["mark"]["version"]
            cmd("route-directory", "publish", "--address", b)
            login(key, "--server", stable)
            assert state(key)["mark"]["version"] == published
            cmd("route-directory", "publish", "--address", b, "--refresh")
            login(key, "--server", stable)
            assert state(key)["mark"]["version"] > published
            cmd("route-directory", "revoke", "--device-public", public)
            login(key, "--server", stable, ok=False)
            login(oldkey, "--server", stable)
            print(
                "Signed version checks, renewal, hot publication and per-device revocation OK",
                flush=True,
            )
        before_renewal = state(oldkey)["mark"]["version"]
        lab.query("UPDATE route_public_entry SET expires=0")
        with serve(public_b, b):
            login(oldkey, "--server", stable)
            assert state(oldkey)["mark"]["version"] > before_renewal
            print(
                "Renewed TLS leaf discovered with unchanged pairing and ID",
                flush=True,
            )
        with serve(public_b, b, online=False):
            login(oldkey, "--server", stable, ok=False)
            print(
                "Unavailable directory fails closed while business listener remains online",
                flush=True,
            )


if __name__ == "__main__":
    run()
