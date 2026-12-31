"""First-boot setup and trusted QR links. Uses only disposable instances and keys."""

import base64
import concurrent.futures
import contextlib
import html.parser
import io
import json
import os
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import e2e
import pg
import portal

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/debug"


class LinkPage(html.parser.HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.values, self.image = {}, None
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        field = dict(attrs)
        if tag == "input" and field.get("id"):
            self.values[field["id"]] = field["value"]
        if tag == "img" and field["src"].startswith("data:image/png;base64,"):
            self.image = base64.b64decode(field["src"].split(",", 1)[1], validate=True)

    def link(self, name):
        text = self.values[name]
        assert self.image.startswith(b"\x89PNG\r\n\x1a\n")
        if os.environ.get("REIGN_DECODE_QR") == "1":
            import zxingcpp
            from PIL import Image

            found = zxingcpp.read_barcodes(Image.open(io.BytesIO(self.image)))
            assert len(found) == 1 and found[0].text == text
        return text


@contextlib.contextmanager
def running(folder, env):
    def run(*args, binary="reign", ok=True, text=True, password=""):
        result = subprocess.run(
            [BIN / binary, *args],
            input=(password + "\n").encode(),
            env=env,
            cwd=folder,
            capture_output=True,
            timeout=30,
            check=False,
        )
        assert (result.returncode == 0) == ok, (binary, args[0], result.returncode)
        return result.stdout.decode().strip() if text else result.stdout

    with subprocess.Popen([BIN / "reign", "serve"], env=env, cwd=folder) as process:
        try:
            for _ in range(120):
                assert process.poll() is None
                if not subprocess.run(
                    [BIN / "reign", "health"],
                    env=env,
                    cwd=folder,
                    capture_output=True,
                    check=False,
                ).returncode:
                    break
                time.sleep(0.08)
            else:
                raise TimeoutError("First boot")
            yield run
        finally:
            process.terminate()
            process.wait(timeout=15)


def fresh(folder, lab):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    (folder / "plugins").mkdir()
    (folder / "reign.toml").write_text(
        (ROOT / "reign.toml").read_text().replace("8780", str(port))
    )
    env = lab.env()
    env["REIGN_SERVICE_BIND"] = "127.0.0.1:0"
    portal.configure(env, port)
    return env, port, f"http://localhost:{port}"


def setup(run, lab, base, password):
    a, b = e2e.Browser(base), e2e.Browser(base)
    assert a.call("/", status=303) == "/admin/setup"
    assert a.call("/admin/services", status=303) == "/admin/setup"
    route = "/admin/setup"
    old = run("setup-code")
    expired = run("setup-code")
    assert old != expired and len(old) == 43
    lab.query("UPDATE reign_setup SET expires=0")
    form = dict(
        e2e.Inputs(a.call(route)).values,
        code=expired,
        username="first",
        password=password,
        confirm=password,
    )
    assert "设置码无效" in a.call(route, form, 400)
    code = run("setup-code")
    assert "设置码无效" in a.call(route, dict(form, code=old), 400)
    a.call(route, dict(form, code=code, csrf="bad"), 403)
    assert "密码不同" in a.call(route, dict(form, code=code, confirm="wrong"), 400)
    assert "密码至少" in a.call(
        route, dict(form, code=code, password="x", confirm="x"), 400
    )
    assert lab.query("SELECT count(*) FROM users") == "0"

    def attempt(browser, name):
        v = dict(
            form, code=code, username=name, **e2e.Inputs(browser.call(route)).values
        )
        try:
            return browser.call(route, v, 303) == "/admin/connect?welcome=1"
        except AssertionError as error:
            # A losing request can arrive before, during, or after the commit.
            assert error.args[0][1] in (400, 404, 409)
            return False

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        winners = list(pool.map(attempt, [a, b], ["first", "second"]))
    assert sum(winners) == 1
    assert lab.query("SELECT count(*) FROM users WHERE admin AND active") == "1"
    assert (
        lab.query(
            "SELECT (NOT pending AND code_hash IS NULL AND expires IS NULL) FROM reign_setup"
        )
        == "t"
    )
    assert (
        lab.query("SELECT count(*) FROM audit_events WHERE action='account.init'")
        == "1"
    )
    assert code not in lab.query("SELECT row_to_json(a) FROM audit_events a")
    run("setup-code", ok=False)
    a.call(route, status=404)
    a.call(route, dict(form, code=code), 404)
    print(
        "One administrator only, invalid/expired/rotated codes and concurrent submission OK"
    )
    return (a, "first") if winners[0] else (b, "second")


def exercise(run, lab, admin, name, password, endpoint, folder, base):
    page = "/admin/connect"
    fields = e2e.Inputs(admin.call(page)).values
    settings = {
        "csrf": fields["csrf"],
        "revision": "0",
        "public": endpoint,
        "lan": "route://localhost",
    }
    admin.call(page, dict(settings, csrf="wrong"), 403)
    admin.call(page, dict(settings, public=endpoint + "?token=x"), 400)
    admin.call(page, dict(settings, public="route://user@host"), 400)
    admin.call(page, settings, 303)
    admin.call(page, settings, 409)
    admin.call(page + "?public=route://other", status=400)
    direct = LinkPage(admin.call(page))
    raw = direct.link("server-link")
    assert raw == endpoint + "#sha256=" + direct.values["server-pin"]
    assert run("route-info", "--address", endpoint, "--format", "link") == raw
    assert (
        run("route-info", "--address", endpoint, "--format", "png", text=False)
        == direct.image
    )
    assert (
        LinkPage(admin.call(page + "?network=lan"))
        .link("server-link")
        .startswith("route://localhost:8788#")
    )
    assert password not in raw

    def login(server, *more, ok=True):
        args = ["--username", name, "--verify", "--approve", *more]
        if server:
            args += ["--server", server]
        out = run(*args, binary="reign-client", ok=ok, password=password)
        if ok:
            assert "撤销成功" in out

    login(raw, "--tcp")
    login(raw, "--fingerprint", "0" * 64, ok=False)
    login(raw.split("#")[0] + "#sha256=" + "0" * 64, ok=False)
    login(endpoint, ok=False)
    print("Direct QR, copy, CLI export, fingerprint checks and address updates OK")
    key, wrong = folder / "device.key", folder / "other.key"
    public = run("--generate-device-key", key, binary="reign-client")
    run("--generate-device-key", wrong, binary="reign-client")
    request = {
        "csrf": fields["csrf"],
        "revision": "1",
        "network": "public",
        "device_public": public,
        "days": 12,
    }
    for invalid, status in [
        ({"days": 0}, 400),
        ({"days": 366}, 400),
        ({"csrf": "wrong"}, 403),
        ({"device_public": "bad"}, 400),
        ({"revision": "0"}, 409),
    ]:
        admin.call(page + "/invite", {**request, **invalid}, status)

    def issue():
        result = admin.call(page + "/invite", request, 200)
        assert endpoint not in result and password not in result
        encrypted = LinkPage(result).link("device-link")
        assert encrypted.startswith("route://enc/v1/") and endpoint not in encrypted
        assert (
            base64.urlsafe_b64encode(key.read_bytes()).rstrip(b"=").decode()
            not in encrypted
        )
        return encrypted

    link = issue()
    login(link, ok=False)
    login(link, "--device-key", wrong, ok=False)
    assert not (folder / "other.key.route-mark").exists()
    login(link[:-1] + ("a" if link[-1] != "a" else "b"), "--device-key", key, ok=False)
    login(link, "--device-key", key)
    login(None, "--device-key", key)
    new_link = issue()
    assert link != new_link
    login(new_link, "--device-key", key)
    login(link, "--device-key", key, ok=False)
    assert (
        lab.query("SELECT count(*) FROM audit_events WHERE action='connect.issue'")
        == "2"
    )
    assert link not in lab.query("SELECT row_to_json(a) FROM audit_events a")
    admin.call("/logout", {"csrf": fields["csrf"]}, 303)
    assert "server-link" not in admin.call(page)
    admin.call(page + "/invite", request, 403)
    lab.query(
        "INSERT INTO users(id,username,display_name,password_hash) SELECT 'member','member','Member',password_hash FROM users WHERE admin"
    )
    user = e2e.Browser(base)
    token = user.login("member", password)
    user.call(page, status=403)
    user.call(page + "/invite", dict(request, csrf=token), 403)
    user.call(page, dict(settings, csrf=token), 403)
    print(
        "Device QR, intended key only, version checkpoint, replay and privilege isolation OK"
    )


def main():
    os.umask(0o077)
    if os.environ.get("REIGN_BROWSER") == "1":
        with tempfile.TemporaryDirectory() as tmp, pg.Lab() as lab:
            folder = Path(tmp)
            env, port, base = fresh(folder, lab)
            with running(folder, env) as run:
                profile = portal.provision(folder, env)
                with portal.browser_adapter(profile, port, tcp=True):
                    secret = secrets.token_urlsafe(30)
                    payload = {
                        "origin": base,
                        "endpoint": "route://" + env["REIGN_ROUTE_BIND"],
                        "password": secret,
                        "code": run("setup-code"),
                        "publicKey": run(
                            "--generate-device-key",
                            folder / "phone.key",
                            binary="reign-client",
                        ),
                    }
                    subprocess.run(
                        ["node", str(ROOT / "tests/onboarding.cjs")],
                        input=json.dumps(payload),
                        text=True,
                        timeout=100,
                        check=True,
                    )
    with tempfile.TemporaryDirectory() as tmp, pg.Lab() as lab:
        folder = Path(tmp)
        env, port, base = fresh(folder, lab)
        password = secrets.token_urlsafe(24)
        with running(folder, env) as run:
            profile = portal.provision(folder, env)
            other = portal.provision(folder, env, "limited", False)
            with portal.browser_adapter(other, port, tcp=True):
                e2e.Browser(base).call("/admin/setup", status=403)
            with portal.browser_adapter(profile, port, tcp=True):
                admin, name = setup(run, lab, base, password)
                exercise(
                    run,
                    lab,
                    admin,
                    name,
                    password,
                    "route://" + env["REIGN_ROUTE_BIND"],
                    folder,
                    base,
                )
        with (
            running(folder, env) as run,
            portal.browser_adapter(profile, port, tcp=True),
        ):
            run("setup-code", ok=False)
            browser = e2e.Browser(base)
            browser.login(name, password)
            assert "server-link" in browser.call("/admin/connect")
        # Simulate a pre-upgrade database with no active administrators.
        lab.query("DROP TABLE reign_setup; UPDATE users SET admin=false")
        with running(folder, env) as run:
            run("setup-code", ok=False)
            assert lab.query("SELECT pending FROM reign_setup") == "f"
        print("Restarts and legacy databases never reopen setup OK")


if __name__ == "__main__":
    main()
