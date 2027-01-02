"""Protocol tests for a DISPOSABLE Reign instance with the preferences module."""

import argparse
import base64
import concurrent.futures
import hashlib
import http.client
import http.cookies
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse as url
from html.parser import HTMLParser
from pathlib import Path

import pg
import portal

ROOT = Path(__file__).resolve().parents[1]
CLIENT = "reign-cli"
SCOPE = "profile offline_access preferences:read preferences:write"
SETTINGS = ("preferences", "settings.get")
PROFILE = ("core", "identity.get")
ROUTE = os.environ.get(
    "REIGN_ROUTE_CHECK", str(ROOT / "target/debug/examples/route-check")
)
DEVICE = "urn:ietf:params:oauth:grant-type:device_code"


class Inputs(HTMLParser):
    def __init__(self, document):
        super().__init__()
        self.values = {}
        self.feed(document)

    def handle_starttag(self, tag, attrs):
        field = dict(attrs)
        if tag == "input" and field.get("type") == "hidden":
            self.values.setdefault(field["name"], field.get("value"))


class Browser:
    def __init__(self, origin):
        self.origin = origin
        self.cookies = http.cookies.SimpleCookie()

    def route(self, target, data=None, status=200, token=None, method=None, **params):
        service, op = target
        if method == "PUT":
            op = "settings.put"
        request = {
            "issuer": self.origin,
            "token": token or "invalid",
            "id": service,
            "op": op,
            "body": {} if data is None else data,
            **params,
        }
        proc = subprocess.run(
            [ROUTE],
            input=json.dumps(request),
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        result = json.loads(proc.stdout.strip().splitlines()[-1])
        expected = {
            401: "UNAUTHENTICATED",
            403: "FORBIDDEN",
            404: "NOT_FOUND",
            413: "TOO_LARGE",
            422: "INVALID_ARGUMENT",
            503: "UNAVAILABLE",
        }.get(status)
        assert result.get("error") == expected, (target, status, result.get("error"))
        if not expected:
            assert result["tls"] == "TLS1.3"
            return result["data"]
        return result

    def call(self, path, data=None, status=200, token=None, method=None, headers=None):
        host = url.urlsplit(self.origin)
        conn = http.client.HTTPConnection(host.hostname, host.port, timeout=25)
        hdr = {"Cookie": "; ".join(k + "=" + v.value for k, v in self.cookies.items())}
        if token:
            hdr["Authorization"] = "Bearer " + token
        if data is not None:
            hdr["Origin"] = self.origin
            if method == "PUT":
                hdr["Content-Type"] = "application/json"
                data = json.dumps(data)
            else:
                hdr["Content-Type"] = "application/x-www-form-urlencoded"
                data = url.urlencode(data)
        hdr.update(headers or {})
        conn.request(method or ("POST" if data is not None else "GET"), path, data, hdr)
        res = conn.getresponse()
        body = res.read().decode()
        conn.close()
        assert res.status == status, (
            path.split("?")[0],
            res.status,
            status,
            body[:150] if res.status >= 400 else "",
        )
        for key, value in res.getheaders():
            if key.lower() == "set-cookie":
                assert "HttpOnly" in value and "SameSite=Lax" in value
                self.cookies.load(value)
        if status == 303:
            return res.getheader("Location")
        if res.getheader("Content-Type", "").startswith("application/json"):
            assert res.getheader("Cache-Control") == "no-store"
            return json.loads(body)
        return body

    def login(self, name, password, success=True):
        fields = Inputs(self.call("/login")).values
        fields.update(username=name, password=password)
        result = self.call("/login", fields, 303 if success else 401)
        if success:
            assert result == "/"
            return Inputs(self.call("/")).values["csrf"]

    def pending(self, scope=SCOPE, client_id=CLIENT):
        verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(verifier.encode()).digest()
        req = {
            "client_id": client_id,
            "scope": scope,
            "redirect_uri": "http://127.0.0.1:59377/auth/callback",
            "code_challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="),
            "state": secrets.token_urlsafe(24),
            "response_type": "code",
            "code_challenge_method": "S256",
        }
        return req, verifier

    def authorize(self, scope=SCOPE, deny=False, client_id=CLIENT):
        req, verifier = self.pending(scope, client_id)
        form = Inputs(self.call("/oauth/authorize?" + url.urlencode(req))).values
        form["decision"] = "deny" if deny else "allow"
        loc = self.call("/oauth/authorize", form, 303)
        self.call("/oauth/authorize", form, 400)
        assert loc.startswith(req["redirect_uri"] + "?")
        params = dict(url.parse_qsl(url.urlsplit(loc).query))
        assert params["state"] == req["state"]
        if deny:
            assert params["error"] == "access_denied" and "code" not in params
            return
        return {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "redirect_uri": req["redirect_uri"],
            "code": params["code"],
            "code_verifier": verifier,
        }

    def tokens(self, scope=SCOPE, client_id=CLIENT):
        return self.call("/oauth/token", self.authorize(scope, client_id=client_id))


def refresh(tokens):
    return {
        "grant_type": "refresh_token",
        "client_id": CLIENT,
        "refresh_token": tokens["refresh_token"],
    }


def protocol(origin, password, local=None, lab=None):
    admin, member, guest = (Browser(origin) for _ in range(3))
    assert guest.call("/health")["status"] == "ok"
    assert guest.call("/.well-known/oauth-authorization-server")["issuer"] == origin
    guest.call("/api/me", status=404)
    guest.call("/api/modules/preferences/settings", status=404)
    guest.route(PROFILE, status=401)
    guest.call(
        "/login",
        {"username": "admin", "password": "invalid", "csrf": "bad", "next": "/"},
        403,
    )
    guest.call("/login", {}, 403, headers={"Origin": "https://foreign.invalid"})
    guest.call("/login", status=421, headers={"Host": "foreign.invalid"})
    guest.login("admin", "invalid", False)
    csrf = admin.login("admin", password)
    assert "preferences:read" in admin.call("/admin/modules")
    admin.call("/admin/modules/reload", {"csrf": "bad"}, 403)
    admin.call("/admin/modules/reload", {"csrf": csrf}, 303)
    admin.route(PROFILE, status=401)
    print("health, origin, CSRF, password, session and module reload OK", flush=True)

    req, _ = admin.pending()
    for bad in [
        "http://localhost:5000/auth/callback",
        "http://127.0.0.1:8080/other",
        "http://127.0.0.1:6400/auth/callback?next=bad",
        "https://host.invalid/callback",
        "http://127.0.0.1:8080/a/../auth/callback",
        "http://127.0.0.1:0/auth/callback",
    ]:
        admin.call(
            "/oauth/authorize?" + url.urlencode(dict(req, redirect_uri=bad)), status=400
        )
    for key, value, error in [
        ("code_challenge_method", "plain", "invalid_request"),
        ("scope", "admin", "invalid_scope"),
    ]:
        loc = admin.call(
            "/oauth/authorize?" + url.urlencode(dict(req, **{key: value})), status=303
        )
        assert "error=" + error in loc
    admin.authorize(deny=True)
    code = admin.authorize()
    for override in [
        {"code_verifier": "x" * 48},
        {"redirect_uri": "http://127.0.0.1:50333/auth/callback"},
    ]:
        assert (
            guest.call("/oauth/token", dict(code, **override), 400)["error"]
            == "invalid_grant"
        )
    first = guest.call("/oauth/token", code)
    page = admin.call("/")
    assert "最近来源 IP" in page and "命令行" in page and "浏览器授权" in page
    assert "Portal" in page and "授权时 IP" in page and "有效期至" in page
    assert "Intl.DateTimeFormat" in admin.call("/account.js")
    profile = guest.route(PROFILE, token=first["access_token"])
    assert profile["username"] == "admin"
    assert not {"platform", "last_ip", "origin_ip", "last_seen"}.intersection(profile)
    assert "Route · " in admin.call("/")
    assert guest.call("/oauth/token", code, 400)["error"] == "invalid_grant"
    guest.route(PROFILE, status=401, token=first["access_token"])
    limited = admin.tokens("profile")
    assert "refresh_token" not in limited
    guest.route(SETTINGS, token=limited["access_token"], status=403)
    app = admin.tokens("preferences:read")
    guest.route(PROFILE, token=app["access_token"], status=403)
    guest.route(SETTINGS, {}, 403, app["access_token"], "PUT")
    print(
        "redirect allowlist, PKCE binding, denial, code replay and scopes OK",
        flush=True,
    )

    tokens = admin.tokens()
    if lab:
        # Simulate an existing pre-upgrade grant. A refresh must not invent
        # an original IP or copy untrusted values from a request.
        lab.query("UPDATE grants SET origin_ip=NULL,last_ip=NULL,last_seen=NULL,last_transport=NULL")
        assert "等待下次连接" in admin.call("/")
    current = guest.call("/oauth/token", refresh(tokens))
    if lab:
        assert lab.query(
            "SELECT count(*) FROM grants WHERE origin_ip IS NULL "
            "AND host(last_ip)='127.0.0.1' AND last_seen IS NOT NULL AND last_transport='portal'"
        ) == "1"
    assert current["refresh_token"] != tokens["refresh_token"]
    guest.route(PROFILE, token=tokens["access_token"], status=401)
    guest.route(PROFILE, token=current["access_token"])
    guest.call("/oauth/token", refresh(tokens), 400)
    guest.route(PROFILE, token=current["access_token"], status=401)
    guest.call("/oauth/token", refresh(current), 400)
    concurrent_tokens = admin.tokens()

    def rotate(_):
        try:
            Browser(origin).call("/oauth/token", refresh(concurrent_tokens))
            return 200
        except AssertionError as error:
            assert error.args[0][1] == 400
            return 400

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(rotate, range(2))) == [200, 400]
    active = admin.tokens()
    guest.call("/oauth/revoke", {"client_id": CLIENT, "token": active["refresh_token"]})
    guest.route(PROFILE, token=active["access_token"], status=401)
    print(
        "refresh rotation, concurrent reuse, family revocation and logout API OK",
        flush=True,
    )

    for decision in ["allow", "deny", "pending"]:
        device = guest.call(
            "/oauth/device/code", {"client_id": CLIENT, "scope": "profile"}
        )
        exchange = {
            "client_id": CLIENT,
            "grant_type": DEVICE,
            "device_code": device["device_code"],
        }
        if decision == "pending":
            assert (
                guest.call("/oauth/token", exchange, 400)["error"]
                == "authorization_pending"
            )
            assert guest.call("/oauth/token", exchange, 400)["error"] == "slow_down"
            continue
        fields = Inputs(admin.call("/device?user_code=" + device["user_code"])).values
        fields["decision"] = decision
        admin.call("/device", fields)
        admin.call("/device", fields, 400)
        if decision == "deny":
            assert guest.call("/oauth/token", exchange, 400)["error"] == "access_denied"
        else:
            assert "access_token" in guest.call("/oauth/token", exchange)
            assert "设备码登录" in admin.call("/")
        assert guest.call("/oauth/token", exchange, 400)["error"] == "expired_token"
    print(
        "device verification, single use, denial, pending and slow_down OK", flush=True
    )

    username = "test-" + secrets.token_hex(4)
    other = secrets.token_urlsafe(22)
    new = {
        "username": username,
        "password": other,
        "display_name": "小明 <script>",
        "role": "member",
        "csrf": csrf,
    }
    admin.call("/admin/users", new, 303)
    admin.call("/admin/users", new, 400)
    assert "小明 &lt;script&gt;" in admin.call("/admin/users")
    member_csrf = member.login(username, other)
    member.call("/admin/users", status=403)
    member.call("/admin/modules/reload", {"csrf": member_csrf}, 403)
    one, two = admin.tokens(), member.tokens()
    access = one["access_token"]
    second = two["access_token"]
    admin_id = guest.route(PROFILE, token=access)["sub"]
    user_id = guest.route(PROFILE, token=second)["sub"]
    assert admin_id != user_id
    assert guest.route(PROFILE, token=access, tcp=True)["sub"] == admin_id
    settings = {"theme": "night", "scale": 1.1, "language": "中文"}
    assert guest.route(SETTINGS, settings, 200, access, "PUT") == {"saved": True}
    assert guest.route(SETTINGS, token=access) == settings
    assert guest.route(SETTINGS, token=second) == {}
    guest.route(SETTINGS, [], 422, second, "PUT")
    guest.route(("missing", "settings.get"), token=second, status=404)
    guest.route(SETTINGS, {"huge": "x" * 65536}, 413, second, "PUT")
    if local:
        plugins = local / "plugins"
        invalid = plugins / "bad.toml"
        invalid.write_text("abi = 33")
        admin.call("/admin/modules/reload", {"csrf": csrf}, 400)
        assert guest.route(SETTINGS, token=access) == settings
        invalid.unlink()
        manifest = plugins / "preferences.toml"
        manifest.rename(plugins / "disabled")
        admin.call("/admin/modules/reload", {"csrf": csrf}, 303)
        guest.route(SETTINGS, status=404, token=access)
        (plugins / "disabled").rename(manifest)
        admin.call("/admin/modules/reload", {"csrf": csrf}, 303)
        assert guest.route(SETTINGS, token=access) == settings
        dump = lab.query(
            "SELECT password_hash FROM users; SELECT access_hash FROM grants; SELECT hash FROM refresh_tokens;"
        )
        assert (
            access not in dump
            and one["refresh_token"] not in dump
            and password not in dump
        )
        assert "$argon2id$" in dump
        assert len(admin_id) == 43 and all(c.isalnum() or c in "-_" for c in admin_id)
        lab.query(f"UPDATE grants SET access_expires=0 WHERE user_id='{admin_id}'")
        guest.route(PROFILE, token=access, status=401)
        print(
            "unload, invalid reload rollback, durable module data, hashed credentials, expiry OK",
            flush=True,
        )
    print("user creation, RBAC, module read/write and account isolation OK", flush=True)

    def change(action, user=user_id, status=303):
        admin.call(
            "/admin/users/access",
            {"csrf": csrf, "user_id": user, "action": action},
            status,
        )

    change("disable", admin_id, 400)
    change("disable")
    guest.route(PROFILE, token=second, status=401)
    guest.call("/oauth/token", refresh(two), 400)
    member.login(username, other, False)
    change("enable")
    guest.route(PROFILE, token=second, status=401)
    change("promote")
    member.login(username, other)
    assert "用户管理" in member.call("/admin/users")
    change("demote")
    assert member.call("/", status=303) == "/login"
    member_csrf = member.login(username, other)
    signed = member.tokens()
    grant = Inputs(member.call("/")).values["grant"]
    if lab:
        lab.query("UPDATE grants SET last_ip='2001:db8::8' WHERE user_id=(SELECT id FROM users WHERE username='admin')")
        assert "2001:db8::8" in admin.call("/")
        assert "2001:db8::8" not in member.call("/")
    assert grant not in admin.call("/")
    admin.call("/account/revoke", {"grant": grant, "csrf": csrf}, 303)
    guest.route(PROFILE, token=signed["access_token"])
    member.call("/account/revoke", {"grant": grant, "csrf": member_csrf}, 303)
    guest.route(PROFILE, token=signed["access_token"], status=401)
    signed = member.tokens()
    updated = secrets.token_urlsafe(22)
    member.call(
        "/account/password",
        {
            "csrf": member_csrf,
            "current": other,
            "password": updated,
            "confirm": updated,
        },
    )
    guest.route(PROFILE, token=signed["access_token"], status=401)
    member.login(username, other, False)
    token = member.login(username, updated)
    member.call("/logout", {"csrf": token}, 303)
    assert member.call("/", status=303) == "/login"
    print(
        "disable, re-enable, promote, demote, grant ownership, password and logout OK",
        flush=True,
    )


def run_local():
    binary = ROOT / "target/debug/reign"
    with tempfile.TemporaryDirectory() as tmp, pg.Lab() as lab:
        path = Path(tmp)
        plugins = path / "plugins"
        plugins.mkdir()
        shutil.copy(ROOT / "modules/preferences/preferences.toml", plugins)
        shutil.copy(
            ROOT / "target/wasm32-unknown-unknown/release/preferences.wasm", plugins
        )
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        (path / "reign.toml").write_text(
            (ROOT / "reign.toml").read_text().replace("8780", str(port))
        )
        origin = "http://localhost:" + str(port)
        password = secrets.token_urlsafe(24)
        env = lab.env()

        env.update(REIGN_ROUTE_BIND="127.0.0.1:0", REIGN_SERVICE_BIND="127.0.0.1:0")

        with (path / "reign.toml").open("a") as config:
            config.write("""
[[clients]]
id = "native-only"
name = "Native check"
native_login = true
scopes = ["profile", "offline_access"]
[[clients]]
id = "browser-only"
name = "Browser check"
redirect_uris = ["http://127.0.0.1/callback"]
scopes = ["profile"]
""")
        private_port = portal.configure(env, port)

        def cli(*args):
            return subprocess.run(
                [binary, *args],
                input=password + "\n",
                text=True,
                cwd=tmp,
                env=env,
                capture_output=True,
                check=False,
            )

        assert cli("init").returncode == 0
        assert cli("init").returncode != 0
        profile = portal.provision(path, env)
        account = portal.provision(path, env, "account", False)
        assert (
            cli(
                "portal-create", "account", "--address", env["REIGN_ROUTE_BIND"]
            ).returncode
            != 0
        )
        proc = subprocess.Popen([binary, "serve"], cwd=tmp, env=env)
        try:
            for _ in range(100):
                if cli("health").returncode == 0:
                    break
                time.sleep(0.05)
            # Nothing is bound to the Portal during these direct logins.
            lab.query(
                "INSERT INTO users(id,username,display_name,password_hash) SELECT 'native-check','native-check','Test',password_hash FROM users WHERE username='admin'"
            )
            info = cli("route-info", "--address", env["REIGN_ROUTE_BIND"])
            assert info.returncode == 0
            address, trust = info.stdout.strip().splitlines()
            assert address == "route://" + env["REIGN_ROUTE_BIND"]
            pin = trust.removeprefix("SHA-256 ")
            assert len(pin) == 64
            subprocess.run(
                [ROOT / "target/debug/examples/native-check", address, pin],
                cwd=tmp,
                text=True,
                input=password + "\n",
                timeout=60,
                check=True,
            )
            for flag in ("--no-open", "--device"):
                refusal = subprocess.run(
                    [ROOT / "target/debug/reign-client", "--server", address, flag],
                    cwd=tmp,
                    capture_output=True,
                    timeout=4,
                    check=False,
                )
                assert refusal.returncode == 2
            assert (
                lab.query(
                    "SELECT COUNT(*) FROM audit_events WHERE action='account.native'"
                )
                == "3"
            )
            subprocess.run(
                [ROOT / "target/debug/reign-client", "--server", address, "--tcp",
                 "--fingerprint", pin, "--client-id", "native-only", "--username",
                 "native-check", "--approve"],
                cwd=tmp, text=True, input=password + "\n", check=True, capture_output=True, timeout=20,
            )
            expected = {"darwin": "macOS", "linux": "Linux"}[sys.platform]
            assert lab.query(
                "SELECT platform FROM grants WHERE client_id='native-only' AND login_method='native' "
                "AND last_transport='tcp' AND origin_ip=last_ip AND host(origin_ip)='127.0.0.1' "
                "AND last_seen IS NOT NULL"
            ) == expected
            print("Native platform and server-observed source on a single grant OK", flush=True)
            # Issue for this device only. No plaintext endpoint in the invitation.
            native = ROOT / "target/debug/reign-client"
            key, wrong = path / "device.key", path / "other.key"
            offer = path / "pairing.json"
            def device_key(file):
                return subprocess.check_output(
                    [native, "--generate-device-key", file], cwd=tmp, text=True, timeout=10
                ).strip()

            device = device_key(key)
            assert len(device) == 43 and key.stat().st_size == 32
            assert device_key(wrong) != device
            def invitation():
                result = cli("route-invite", "--device-public", device, "--address", address)
                assert result.returncode == 0, result.stderr
                value = json.loads(result.stdout)
                assert set(value) == {"format", "ca_der", "issuer_public", "address", "id"}
                assert address not in result.stdout and value["address"].startswith("route://enc/v1/")
                digest = next(line.split()[-1] for line in result.stderr.splitlines()
                              if line.startswith("Pairing SHA-256 "))
                assert len(digest) == 64
                return result.stdout, digest, value

            original, pairing_pin, first = invitation()
            offer.write_text(original)
            def login(*flags, file=key, digest=pairing_pin, success=True):
                result = subprocess.run(
                    [native, "--pairing", offer, "--device-key", file,
                     "--fingerprint", digest, "--client-id", "native-only",
                     "--username", "native-check", "--approve", "--verify", *flags],
                    input=password+"\n", text=True, cwd=tmp, capture_output=True, timeout=25,
                )
                assert (result.returncode == 0) == success, result.stderr[:300]
                assert first["address"] not in result.stderr + result.stdout

            login(file=wrong, success=False)
            login(digest="00"*32, success=False)
            login("--server", address, success=False)
            login("--server", first["address"])
            proc.terminate()
            proc.wait(timeout=10)
            proc = subprocess.Popen([binary, "serve"], cwd=tmp, env=env)
            for _ in range(100):
                if cli("health").returncode == 0:
                    break
                time.sleep(0.05)
            login("--server", "route://id/"+first["id"], "--tcp")
            changed, same_pin, latest = invitation()
            assert first["id"] == latest["id"] and same_pin == pairing_pin
            offer.write_text(changed)
            login()
            offer.write_text(original)
            login(success=False)
            print("Route pairing, signed URI, stable ID, restart and rollback rejection OK", flush=True)
            lab.query("DELETE FROM users WHERE username='native-check'")
            invalid = path / "invalid.portal"
            credentials = json.loads(profile.read_bytes())
            credentials["key"] = secrets.token_urlsafe(32)
            invalid.write_text(json.dumps(credentials))
            invalid.chmod(0o600)
            bad = subprocess.run(
                [ROOT / "target/debug/reign-portal", "--profile", invalid],
                capture_output=True,
                timeout=12,
                check=False,
            )
            assert bad.returncode and credentials["key"].encode() not in bad.stderr
            invalid.chmod(0o644)
            unsafe = subprocess.run(
                [ROOT / "target/debug/reign-portal", "--profile", invalid],
                capture_output=True,
                timeout=12,
                check=False,
            )
            assert unsafe.returncode and b"600" in unsafe.stderr
            with portal.browser_adapter(profile, port):
                md = Browser(origin).call("/.well-known/oauth-authorization-server")
                assert md["route_dial_address"] == f"127.0.0.1:{private_port}"
                assert "key" not in md
                protocol(origin, password, path, lab)
            with portal.browser_adapter(account, port, True):
                limited = Browser(origin)
                limited.login("admin", password)
                limited.call("/admin/users", status=403)
                assert cli("portal-revoke", "account").returncode == 0
                time.sleep(1.5)
                limited.call("/health", status=502)
                print(
                    "Login-only device, management restriction, and revocation OK",
                    flush=True,
                )
            assert cli("portal-revoke", "tester").returncode == 0
            assert not cli("portal-list").stdout.strip()
            assert cli("reset-password", "admin").returncode == 0
            assert lab.query("SELECT count(*) FROM grants") == "0"
            print("initialization and offline reset OK")
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--disposable-port",
        type=int,
        help="test a disposable localhost instance, read admin password from stdin",
    )
    args = parser.parse_args()
    if args.disposable_port:
        protocol(
            f"http://localhost:{args.disposable_port}", sys.stdin.readline().strip()
        )
    else:
        run_local()
