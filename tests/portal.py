"""Run the browser and account endpoint on separate loopback ports in tests."""

import contextlib
import http.client
import os
import socket
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def configure(env, browser_port):
    with socket.socket() as account:
        account.bind(("127.0.0.1", 0))
        http_port = account.getsockname()[1]
        assert http_port != browser_port
        # Route binds UDP and TCP to the same port. A free TCP port alone
        # may already be in use by a local QUIC client or another test.
        for _ in range(60):
            with (
                socket.socket() as route,
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
            ):
                route.bind(("127.0.0.1", 0))
                route_port = route.getsockname()[1]
                if route_port == browser_port:
                    continue
                try:
                    udp.bind(route.getsockname())
                except OSError:
                    continue
                break
        else:
            raise RuntimeError("No available TCP/UDP pair")
        env.update(
            REIGN_BIND=f"127.0.0.1:{http_port}",
            REIGN_ROUTE_BIND=f"127.0.0.1:{route_port}",
        )
        return route_port


def provision(folder, env, name="tester", management=True):
    profile = folder / (name + ".portal")
    options = ["--management"] if management else []
    with os.fdopen(
        os.open(profile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
    ) as dest:
        subprocess.run(
            [
                ROOT / "target/debug/reign",
                "portal-create",
                name,
                "--address",
                env["REIGN_ROUTE_BIND"],
                *options,
            ],
            env=env,
            cwd=folder,
            check=True,
            stdout=dest,
        )
    return profile


@contextlib.contextmanager
def browser_adapter(profile, port, tcp=False):
    cmd = [ROOT / "target/debug/reign-portal", "--profile", profile]
    if tcp:
        cmd.append("--tcp")
    process = subprocess.Popen(cmd)
    try:
        for _ in range(80):
            if process.poll() is not None:
                raise AssertionError("adapter exited")
            try:
                with contextlib.closing(
                    http.client.HTTPConnection("localhost", port, timeout=3)
                ) as conn:
                    conn.request("GET", "/health")
                    res = conn.getresponse()
                    assert res.status == 200, (res.status, res.read()[:150])
                    break
            except ConnectionError:
                time.sleep(0.1)
        else:
            raise AssertionError("adapter did not start")
        yield
    finally:
        process.terminate()
        process.wait(timeout=10)
