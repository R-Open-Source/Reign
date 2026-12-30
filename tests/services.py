"""Managed-service end-to-end tests. Only run with a disposable account volume."""

import argparse
import contextlib
import http.client
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

import pg
import portal
from e2e import ROOT, ROUTE, Browser, Inputs

ID = "relay-lab"
CLIENT = "relay-lab-cli"
SCOPE = "profile offline_access relay-lab:read relay-lab:write"
ECHO = (ID, "echo")
GET = (ID, "record.get")
PUT = (ID, "record.put")
HOME = "/admin/services"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def bundles(out, target, program):
    pack = Path(
        os.environ.get("REIGN_PACK", ROOT / "target/debug/reign-pack")
    ).absolute()

    def command(*args):
        return subprocess.check_output([pack, *args], text=True, timeout=90).strip()

    key = out / "publisher.pk8"
    public = command("keygen", "--key", key)
    (out / "publisher.pub").write_text(public)
    source = ROOT / "examples/relay-lab"
    staging = out / "inputs"
    staging.mkdir()
    shutil.copy(source / "clients.toml", staging)
    for version in ("1.0.0", "1.1.0", "1.2.0-fail", "1.3.0"):
        (staging / "service.toml").write_text(
            (source / "service.toml")
            .read_text()
            .replace('release = "1.0.0"', f'release = "{version}"')
            .replace(
                "schema_version = 1",
                "schema_version = 2"
                if version in ("1.2.0-fail", "1.3.0")
                else "schema_version = 1",
            )
        )
        if version == "1.0.0":
            manifest_path = staging / "service.toml"
            manifest_path.write_text(
                manifest_path.read_text().replace(
                    "max_size_mb = 32", "max_size_mb = 10"
                )
            )
            with (staging / "service.toml").open("a") as manifest:
                manifest.write(
                    '\n[config.storage_probe]\nkind="boolean"\nlabel="启动存储联调检查"\ndefault=true\n'
                )
        command("check", "--dir", staging)
        command(
            "pack",
            "--dir",
            staging,
            "--binary",
            program,
            "--target",
            target,
            "--key",
            key,
            "--out",
            out / (version + ".reign"),
        )
    for n, release in [(1, "1.0.0"), (2, "1.1.0")]:
        command(
            "catalog",
            "--sequence",
            str(n),
            "--expires-at",
            str(int(time.time()) + 3600),
            "--key",
            key,
            "--out",
            out / f"list{n}.rgi",
            out / (release + ".reign"),
        )
    key.unlink()
    return public


def import_file(admin, csrf, raw, status=200):
    host = urllib.parse.urlsplit(admin.origin)
    with contextlib.closing(
        http.client.HTTPConnection(host.hostname, host.port, timeout=60)
    ) as conn:
        headers = {
            "Cookie": "; ".join(k + "=" + v.value for k, v in admin.cookies.items()),
            "Origin": admin.origin,
            "X-Reign-CSRF": csrf,
            "Content-Type": "application/octet-stream",
        }
        conn.request("POST", HOME + "/upload", raw, headers)
        res = conn.getresponse()
        body = res.read().decode()
        assert res.status == status, (res.status, status, body[-350:])
        if status == 200:
            return json.loads(body)["preview"]


def wait_for(admin, condition, limit=60):
    deadline = time.monotonic() + limit
    while True:
        html = admin.call(HOME)
        if 'id="task-refresh"' not in html and condition(html):
            return html
        if time.monotonic() > deadline:
            raise AssertionError("Service did not reach expected state: " + html[-560:])
        time.sleep(0.25)


def start_echo(origin, token, ms):
    proc = subprocess.Popen(
        [ROUTE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    )
    json.dump(
        {
            "issuer": origin,
            "token": token,
            "id": ID,
            "op": "echo",
            "body": {"hello": "world"},
            "bidi": True,
            "wait_ms": ms,
            "tcp": True,
            "prompt": True,
        },
        proc.stdin,
    )
    proc.stdin.write("\n")
    proc.stdin.flush()
    first = proc.stdout.readline()
    assert first and json.loads(first).get("ready"), first
    return proc


def finish_echo(proc, next_token=""):
    proc.stdin.write(next_token + "\n")
    proc.stdin.close()
    status = proc.wait(timeout=25)
    assert status == 0
    return json.loads(proc.stdout.read().strip().splitlines()[-1])


def run(origin, password, out, local_catalog=False, lab=None):
    admin, member = Browser(origin), Browser(origin)
    csrf = admin.login("admin", password)
    username = "member-" + secrets.token_hex(4)
    p = secrets.token_urlsafe(20)
    admin.call(
        "/admin/users",
        {
            "username": username,
            "password": p,
            "display_name": "Test",
            "role": "member",
            "csrf": csrf,
        },
        303,
    )
    member_csrf = member.login(username, p)
    for url in [
        HOME,
        "/admin/data",
        "/admin/logs",
        "/admin/logs/download",
        "/admin/logs/diagnostic",
        "/admin/audit",
        "/admin/audit/download",
    ]:
        member.call(url, status=403)
    member.call("/admin/data/config", {"csrf": member_csrf}, 403)
    member.call(
        "/admin/logs/policy",
        {
            "csrf": member_csrf,
            "service": ID,
            "revision": 0,
            "level": "warn",
            "retention_days": 1,
            "max_size_mb": 1,
        },
        403,
    )
    admin.call("/admin/data/config", {"csrf": "invalid"}, 403)
    admin.call("/admin/logs?from=2026-01-03T10%3A00&to=2025-01-03T10%3A00", status=400)
    admin.call("/admin/audit?request=bad%27", status=400)
    import_file(member, member_csrf, b"x", 403)
    import_file(admin, "wrong", b"x", 403)
    payload = (out / "1.0.0.reign").read_bytes()
    import_file(admin, csrf, payload[:-1] + bytes([payload[-1] ^ 1]), 400)
    assert (
        "relay-lab:read"
        not in admin.call("/.well-known/oauth-authorization-server")["scopes_supported"]
    )

    def action(op, fields):
        admin.call(HOME + "/action", dict(fields, action=op), 303)

    def install(version, from_catalog=False, idle=False):
        if from_catalog:
            shutil.copy(
                out / f"list{1 if version == '1.0.0' else 2}.rgi", out / "catalog.rgi"
            )
            admin.call(HOME + "/refresh", {"csrf": csrf}, 303)
            page = admin.call(HOME)
            digest = Inputs(page).values["digest"]
            preview = admin.call(
                HOME + "/download", {"csrf": csrf, "digest": digest}, 303
            )
            ticket = urllib.parse.parse_qs(urllib.parse.urlsplit(preview).query)[
                "preview"
            ][0]
        else:
            ticket = import_file(admin, csrf, (out / (version + ".reign")).read_bytes())
            preview = HOME + "?preview=" + ticket
        assert "发布签名已验证" in admin.call(preview)
        fields = Inputs(admin.call(preview)).values
        action("idle" if idle else "install", fields)
        admin.call(preview, status=400)
        return fields

    install("1.0.0", local_catalog)
    wait_for(admin, lambda html: "运行中" in html)
    print(
        "Admin only, CSRF, bad signature, preview, mTLS registration and health OK",
        flush=True,
    )
    tokens = admin.tokens(SCOPE, CLIENT)
    token = tokens["access_token"]
    assert (
        admin.route(("core", "services.list"), token=token)["services"][0]["service_id"]
        == ID
    )
    compressible = {"number": 72, "name": "A" * 16000}
    assert admin.route(PUT, compressible, token=token)["value"] == compressible
    assert admin.route(GET, token=token, tcp=True)["value"] == compressible
    assert "自动压缩节省" in admin.call("/admin/data?service=" + ID)
    if lab:
        row = lab.query(
            "SELECT b.logical_bytes,b.stored_bytes,b.codec FROM service_files f JOIN service_blobs b ON b.id=f.blob_id WHERE f.service_id='relay-lab'"
        )
        raw, stored, codec = row.split("|")
        assert codec == "zstd" and int(raw) > 16000 and int(stored) < int(raw) // 10, (
            row
        )
        print(f"S3 zstd {raw} -> {stored} bytes, verified through Route", flush=True)
        role = lab.query(
            "SELECT name FROM service_databases WHERE service_id='relay-lab' AND ready"
        )
        assert re.fullmatch("rg_[0-9a-f]{40}", role)
        assert (
            lab.query(
                f"SELECT rolcreatedb OR rolcreaterole OR rolsuper OR has_database_privilege(rolname,current_database(),'CONNECT') FROM pg_roles WHERE rolname='{role}'"
            )
            == "f"
        )
        assert (
            lab.query(
                f"SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='{role}'"
            )
            == role
        )
        print(
            "Dedicated service database, restricted role and controller isolation OK",
            flush=True,
        )
    data = {"number": 72, "name": "中文数据", "note": "timeline" * 140}
    a = admin.route(PUT, data, token=token)
    assert a["value"] == data and a["release"] == "1.0.0"
    assert admin.route(GET, token=token, tcp=True) == a
    admin.route(GET, token=token, space="other", status=403)
    other = member.tokens("profile relay-lab:read", CLIENT)["access_token"]
    b = member.route(GET, token=other)
    assert b["space"] != a["space"] and b["value"] is None
    member.route(PUT, data, token=other, status=403)
    value = {"echo": "r" * 130000}
    assert admin.route(ECHO, value, token=token, bidi=True) == value
    print("QUIC, TCP + TLS, scope, personal spaces and fragmented bidi OK", flush=True)
    encrypted = (ID, "echo.opaque")
    admin.route(encrypted, token=token, bidi=True, status=403)
    admin.route(ECHO, token=token, opaque=True, bidi=True, status=403)
    assert (
        admin.route(encrypted, token=token, opaque=True, bidi=True)["echoed"] == 131073
    )
    print("Opaque binary forwarding and protection downgrade rejection OK", flush=True)
    renewing = start_echo(origin, token, 4100)
    rotated = admin.call(
        "/oauth/token",
        {
            "client_id": CLIENT,
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
        },
    )
    admin.route(GET, token=token, status=401)
    token = rotated["access_token"]
    assert "data" in finish_echo(renewing, token)
    wrong = start_echo(origin, token, 0)
    assert "error" in finish_echo(wrong, other)
    print(
        "Active stream survives REAUTH on its own grant and rejects a different user OK",
        flush=True,
    )
    echo = start_echo(origin, token, 0)
    operator = Browser(origin)
    other_csrf = operator.login("admin", password)
    ticket = import_file(operator, other_csrf, (out / "1.1.0.reign").read_bytes())
    preview = HOME + "?preview=" + ticket
    admin.call(preview, status=400)
    params = Inputs(operator.call(preview)).values
    operator.call(HOME + "/action", dict(params, action="idle"), 303)
    assert "取消等待" in admin.call(HOME)
    operator.call("/logout", {"csrf": other_csrf}, 303)
    wait_for(admin, lambda html: "未切换版本" in html)
    assert admin.route(GET, token=token) == a
    print("Session-bound preview and deferred administrator recheck OK", flush=True)
    pending = install("1.1.0", local_catalog, idle=True)
    assert "取消等待" in admin.call(HOME)
    action("cancel", pending)
    wait_for(admin, lambda html: "已取消等待" in html)
    assert admin.route(GET, token=token) == a
    install("1.1.0", local_catalog, idle=True)
    assert "取消等待" in admin.call(HOME)
    assert "data" in finish_echo(echo)
    page = wait_for(admin, lambda html: "1.1.0" in html and "运行中" in html)
    assert admin.route(GET, token=token)["value"] == data
    if local_catalog:
        shutil.copy(out / "list1.rgi", out / "catalog.rgi")
        admin.call(HOME + "/refresh", {"csrf": csrf}, 400)
    fields = Inputs(page).values
    action("rollback", fields)
    page = wait_for(admin, lambda html: "运行中" in html)
    assert admin.route(GET, token=token)["release"] == "1.0.0"
    admin.call(HOME + "/action", dict(fields, action="stop"), 400)
    install("1.2.0-fail")
    wait_for(admin, lambda html: "已恢复原版本" in html and "运行中" in html)
    assert admin.route(GET, token=token) == a
    print(
        "Idle update, lease renewal, compatible rollback, stale requests and failed candidate recovery OK",
        flush=True,
    )
    live = start_echo(origin, token, 3500)
    admin.call("/oauth/revoke", {"client_id": CLIENT, "token": token})
    assert "error" in finish_echo(live)
    admin.route(GET, token=token, status=401)
    page = admin.call(HOME)
    action("stop", Inputs(page).values)
    page = wait_for(admin, lambda html: "已停用" in html)
    stopped = data_page(admin)
    admin.call("/admin/data/action", dict(stopped, action="clear-cache"), 303)
    page = wait_for(admin, lambda html: "已停用" in html)
    assert "清理缓存" in admin.call("/admin/data?service=" + ID)
    member.route(GET, token=other, status=401)
    action("start", Inputs(page).values)
    page = wait_for(admin, lambda html: "运行中" in html)
    member.route(GET, token=other, status=401)
    action("stop", Inputs(page).values)
    page = wait_for(admin, lambda html: "已停用" in html)
    action("uninstall", Inputs(page).values)
    wait_for(admin, lambda html: "已安装（0）" in html)
    install("1.3.0")
    wait_for(admin, lambda html: "运行中" in html)
    verify(admin)
    resources(admin, csrf)
    print(
        "Revocation, stop, start, uninstall, reinstall with data retained OK",
        flush=True,
    )


def data_page(admin):
    page = admin.call("/admin/data?service=" + ID)
    assert 'id="data-refresh"' not in page
    fields = Inputs(page).values
    return {key: fields[key] for key in ["csrf", "service", "generation"]}


def exported(admin, path):
    return [json.loads(line) for line in admin.call(path).splitlines()]


def resources(admin, csrf):
    raw = "fixture-" + secrets.token_hex(12)
    token = admin.tokens(SCOPE, CLIENT)["access_token"]
    data = "/admin/data?service=" + ID
    page = admin.call(data)
    assert "PostgreSQL · 结构 2" in page and "迁移前" in page
    assert "恢复时迁移" in page
    legacy = Inputs(page).values["backup"]
    admin.call(
        "/admin/data/action",
        {**data_page(admin), "action": "restore", "backup": legacy, "confirm": ID},
        303,
    )
    wait_for(admin, lambda html: "运行中" in html)
    admin.route(GET, token=token, status=401)
    token = admin.tokens(SCOPE, CLIENT)["access_token"]
    assert admin.route(GET, token=token)["value"]["number"] == 72
    print(
        "Restored a pre-migration snapshot using the current signed component and forward migrations OK",
        flush=True,
    )
    change = "/admin/data/config"
    task = "/admin/data/action"
    log = "/admin/logs"
    policy = log + "/policy"
    audit = "/admin/audit/download?service=" + ID
    fields = data_page(admin)
    for key, value in [
        ("max_bytes", "100"),
        ("max_bytes", "NaN"),
        ("output", "unknown"),
        ("read_only", "1"),
        ("unknown", "test"),
        ("access_key", "  "),
    ]:
        admin.call(change, {**fields, "value." + key: value}, 400)
    admin.call(
        change,
        {
            **fields,
            "value.label": "备份前",
            "value.max_bytes": "2048",
            "value.access_key": raw,
            "value.read_only": "false",
            "value.output": "pretty",
        },
        303,
    )
    wait_for(admin, lambda html: "运行中" in html)
    assert admin.route(GET, token=token)["label"] == "备份前"
    admin.call(change, {**fields, "value.label": "stale"}, 400)
    page = admin.call(data)
    assert raw not in page and "已设置，留空保留原值" in page
    admin.call(task, {**data_page(admin), "action": "backup"}, 303)
    wait_for(admin, lambda html: "运行中" in html)
    page = admin.call(data)
    assert "手动" in page and raw not in page
    point = Inputs(page).values["backup"]
    changed = {"number": 99, "body": "lab-record-content-never-logged"}
    assert admin.route(PUT, changed, token=token)["value"] == changed
    admin.call(
        change,
        {
            **data_page(admin),
            "value.label": "备份后",
            "value.read_only": "true",
            "value.access_key": "",
            "clear.access_key": "yes",
        },
        303,
    )
    wait_for(admin, lambda html: "运行中" in html)
    assert "尚未设置" in admin.call(data)
    assert admin.route(GET, token=token)["label"] == "备份后"
    admin.route(PUT, {"number": 1}, token=token, status=403)
    fields = {**data_page(admin), "backup": point, "action": "restore"}
    admin.call(task, {**fields, "confirm": "different"}, 400)
    admin.call(task, {**fields, "confirm": ID, "backup": "../invalid"}, 400)
    admin.call(task, {**fields, "confirm": ID}, 303)
    wait_for(admin, lambda html: "运行中" in html)
    page = admin.call(data)
    assert "恢复前" in page and "已设置，留空保留原值" in page
    admin.route(GET, token=token, status=401)
    token = admin.tokens(SCOPE, CLIENT)["access_token"]
    state = admin.route(GET, token=token)
    assert state["value"]["number"] == 72 and state["label"] == "备份前"
    fields = {**data_page(admin), "action": "delete", "backup": point, "confirm": ID}
    admin.call(task, fields, 303)
    assert point not in admin.call(data)
    admin.call(task, fields, 400)
    print(
        "Managed schema migration, typed settings, secret retention, backup/restore and grant invalidation OK",
        flush=True,
    )

    records = exported(admin, audit)
    written = next(
        e for e in records if e["action"] == "record.write" and e["result"] == "success"
    )
    assert written["target"] == "record.put" and written["source"] == "service"
    assert any(
        e["action"] == "record.write" and e["result"] == "denied" for e in records
    )
    assert any(e["action"] == "backup.delete" for e in records)
    q = urllib.parse.urlencode({"request": written["request_id"], "service": ID})
    entries = exported(admin, log + "/download?" + q)
    assert {e["source"] for e in entries} >= {"sdk", "route"}
    assert all(e["request_id"] == written["request_id"] for e in entries)
    assert any(
        e["actor"] == written["actor"] and e["elapsed_ms"] is not None for e in entries
    )
    assert all(
        e["request_id"] == written["request_id"]
        for e in exported(admin, audit + "&" + q.split("&")[0])
    )
    assert "关联审计" in admin.call(log + "?" + q)
    assert "关联日志" in admin.call("/admin/audit?" + q)
    assert not exported(
        admin, log + "/download?service=" + ID + "&from=2099-01-01T01%3A00"
    )
    assert not exported(admin, log + "/download?q=" + urllib.parse.quote("' OR 1=1 --"))
    errors = exported(admin, log + "/download?service=" + ID + "&level=error")
    assert errors and all(e["level"] == "error" for e in errors)
    assert any("脱敏" in e["message"] for e in errors)
    diag = admin.call(log + "/diagnostic?service=" + ID)
    assert diag["components"][0]["schema_version"] == 2
    assert all(e["service_id"] == ID for e in diag["logs"])
    body = json.dumps([diag, records])
    for forbidden in [token, raw, csrf, changed["body"], "lab-fixture-do-not-store"]:
        assert forbidden not in body
    assert not exported(
        admin, log + "/download?service=" + ID + "&q=lab-record-content"
    )
    options = {
        "csrf": csrf,
        "service": ID,
        "level": "error",
        "revision": 0,
        "retention_days": 3,
        "max_size_mb": 4,
    }
    admin.call(policy, dict(options, max_size_mb=0), 400)
    admin.call(policy, dict(options, csrf="bad"), 403)
    before = data_page(admin)
    admin.call(policy, options, 303)
    admin.call(policy, options, 400)
    assert before == data_page(admin), "policy change must not restart the service"
    last = exported(admin, log + "/download?service=" + ID)[0]["id"]
    assert admin.route(GET, token=token)["label"] == "备份前"
    time.sleep(0.35)
    assert exported(admin, log + "/download?service=" + ID)[0]["id"] == last
    admin.call(policy, dict(options, revision=1, level="info"), 303)
    assert any(e["action"] == "logs.policy" for e in exported(admin, audit))
    print(
        "Scoped request correlation, redacted diagnostics, separate audit, hot log policy and stale-form checks OK",
        flush=True,
    )


def damaged_service(folder, origin, password, lab):
    admin = Browser(origin)
    admin.login("admin", password)

    def lifecycle(action):
        admin.call(
            HOME + "/action", dict(Inputs(admin.call(HOME)).values, action=action), 303
        )
        return wait_for(
            admin, lambda html: ("运行中" if action == "start" else "已停用") in html
        )

    def current():
        return json.loads(
            lab.query("SELECT record FROM installed WHERE service_id='relay-lab'")
        )

    def restore(key):
        admin.call(
            "/admin/data/action",
            dict(data_page(admin), action="restore", confirm=ID, backup=key),
            303,
        )
        wait_for(admin, lambda h: "已停用" in h)

    lifecycle("stop")
    root = folder / "data/managed"
    before = current()
    assert "sealed" in before["settings"]["access_key"]
    admin.call("/admin/data/action", dict(data_page(admin), action="backup"), 303)
    wait_for(admin, lambda h: "已停用" in h)
    page = "/admin/data?service=" + ID
    bad = Inputs(admin.call(page)).values["backup"]
    (root / "backups" / ID / bad / "service.pgdump").write_bytes(b"damaged-backup")
    restore(bad)
    assert current()["data_id"] == before["data_id"]
    good = Inputs(admin.call(page)).values["backup"]
    assert good != bad
    admin.call(
        "/admin/data/action",
        dict(data_page(admin), action="delete", backup=bad, confirm=ID),
        303,
    )
    active = lab.query(
        "SELECT name FROM service_databases WHERE service_id='relay-lab' AND data_id=(SELECT record::jsonb->>'data_id' FROM installed WHERE service_id='relay-lab')"
    )
    assert active.startswith("rg_") and len(active) == 43
    lab.query("DELETE FROM reign_migrations WHERE version=2", active)
    restore(good)
    assert "仅留存，无法直接恢复" in admin.call(page)
    assert current()["data_id"] != before["data_id"]
    lifecycle("start")
    verify(admin)
    print(
        "Corrupt restore rejected, healthy backup recovers an unreadable live database and preserves damaged bytes OK",
        flush=True,
    )


def verify(admin):
    token = admin.tokens(SCOPE, CLIENT)["access_token"]
    state = admin.route(GET, token=token)
    assert state["release"] == "1.3.0" and state["value"]["number"] == 72


def verify_reboot(origin, password):
    admin = Browser(origin)
    admin.login("admin", password)
    wait_for(admin, lambda html: "运行中" in html)
    verify(admin)
    assert "3 天 · 4 MiB" in admin.call("/admin/logs?service=" + ID)
    assert "已设置，留空保留原值" in admin.call("/admin/data?service=" + ID)
    assert "backup.create" in admin.call("/admin/audit?service=" + ID)
    print(
        "Cold restart with persistent account, service and business data OK", flush=True
    )


def standalone(browser=False):
    with tempfile.TemporaryDirectory(prefix="reign-services-") as tmp, pg.Lab() as lab:
        folder = Path(tmp)
        out = folder / "releases"
        out.mkdir()
        target = {"arm64": "macos-arm64", "x86_64": "macos-amd64"}.get(
            os.uname().machine
        )
        if sys.platform.startswith("linux"):
            target = "linux-arm64" if os.uname().machine == "aarch64" else "linux-amd64"
        publisher = bundles(out, target, ROOT / "target/debug/relay-lab")

        def handle(*args, **kwargs):
            return http.server.SimpleHTTPRequestHandler(
                *args, directory=str(out), **kwargs
            )

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handle)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = free_port()
        origin = f"http://localhost:{port}"
        (folder / "plugins").mkdir()
        (folder / "reign.toml").write_text(
            (ROOT / "reign.toml").read_text().replace("8780", str(port))
        )
        env = lab.env()
        env.update(
            REIGN_ROUTE_BIND="127.0.0.1:0",
            REIGN_SERVICE_BIND="127.0.0.1:0",
            REIGN_PUBLISHERS=publisher,
            REIGN_CATALOG_URL=f"http://127.0.0.1:{httpd.server_port}/catalog.rgi",
        )
        portal.configure(env, port)
        binary = ROOT / "target/debug/reign"
        password = secrets.token_urlsafe(22)
        subprocess.run(
            [binary, "init"],
            cwd=tmp,
            env=env,
            text=True,
            input=password + "\n",
            check=True,
        )
        profile = portal.provision(folder, env)

        def offline(*args, ok=True, custom_env=None):
            result = subprocess.run(
                [binary, *args],
                cwd=tmp,
                env=custom_env or env,
                text=True,
                capture_output=True,
                check=False,
                timeout=45,
            )
            assert (result.returncode == 0) == ok, (args, result.stderr[:200])
            return result

        archive = folder / "archive"
        for reboot in [False] if browser else [False, True, "restore"]:
            if reboot == "restore":
                offline("backup", "--output", archive)
                offline("backup", "--output", archive, ok=False)
                offline("verify-backup", "--input", archive)
                offline(
                    "verify-backup",
                    "--input",
                    archive,
                    ok=False,
                    custom_env=dict(env, REIGN_ISSUER="http://localhost:1"),
                )
                offline("restore", "--input", archive, ok=False)
                payload = archive / "payload"
                assert not any((payload / "managed/logs").iterdir())
                assert not any((payload / "managed/cache").iterdir())
                key = payload / "managed/settings.key"
                assert key.stat().st_mode & 0o077 == 0
                original = key.read_bytes()
                key.write_bytes(bytes(32))
                offline("verify-backup", "--input", archive, ok=False)
                (folder / "data").rename(folder / "old")
                env["REIGN_DATABASE_URL"] = lab.new_database()
                offline("restore", "--input", archive, ok=False)
                assert not (folder / "data/volume.id").exists()
                assert not (folder / "data/managed").exists()
                key.write_bytes(original)
                offline("restore", "--input", archive)
                offline("verify-backup", "--input", archive)
                for table in [
                    "sessions",
                    "pending",
                    "grants",
                    "codes",
                    "refresh_tokens",
                    "devices",
                    "portals",
                ]:
                    assert lab.query(f"SELECT COUNT(*) FROM {table}") == "0"
                assert (
                    lab.query(
                        "SELECT COUNT(*) FROM audit_events WHERE action='volume.restore'"
                    )
                    == "1"
                )
                assert int(lab.query("SELECT count(*) FROM service_backups")) >= 2
                profile = portal.provision(folder, env, "restored")
                print(
                    "Offline volume backup, tamper detection, empty target, credentials revoked and new portal OK",
                    flush=True,
                )
            proc = subprocess.Popen([binary, "serve"], cwd=tmp, env=env)
            try:
                for _ in range(100):
                    if (
                        subprocess.run(
                            [binary, "health"],
                            cwd=tmp,
                            env=env,
                            capture_output=True,
                            check=False,
                        ).returncode
                        == 0
                    ):
                        break
                    time.sleep(0.1)
                offline("backup", "--output", folder / "busy", ok=False)
                assert not (folder / "busy").exists()
                with portal.browser_adapter(profile, port, tcp=bool(reboot)):
                    if browser:
                        subprocess.run(
                            ["node", ROOT / "tests/browser.cjs"],
                            cwd=ROOT,
                            input=password,
                            text=True,
                            check=True,
                            env=dict(
                                os.environ,
                                REIGN_TEST_ISSUER=origin,
                                REIGN_TEST_PACKAGES=str(out),
                            ),
                        )
                    elif reboot:
                        verify_reboot(origin, password)
                    else:
                        run(origin, password, out, True, lab)
                        damaged_service(folder, origin, password, lab)
                if reboot:
                    info = offline("route-info", "--address", env["REIGN_ROUTE_BIND"])
                    address, trust = info.stdout.strip().splitlines()
                    subprocess.run(
                        [
                            ROOT / "target/debug/examples/native-check",
                            address,
                            trust.removeprefix("SHA-256 "),
                            "--product",
                        ],
                        cwd=tmp,
                        input=password + "\n",
                        text=True,
                        check=True,
                        timeout=40,
                    )
            finally:
                proc.terminate()
                proc.wait(timeout=15)
        httpd.shutdown()
        httpd.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-for")
    parser.add_argument("--program", type=Path)
    parser.add_argument("--releases", type=Path)
    parser.add_argument("--disposable-port", type=int)
    parser.add_argument("--reboot", action="store_true")
    parser.add_argument("--browser", action="store_true")
    args = parser.parse_args()
    if args.build_for:
        args.releases.mkdir(exist_ok=True, parents=True)
        bundles(args.releases, args.build_for, args.program)
    elif args.disposable_port:
        origin = f"http://localhost:{args.disposable_port}"
        password = sys.stdin.readline().strip()
        if args.reboot:
            verify_reboot(origin, password)
        else:
            run(origin, password, args.releases)
    else:
        standalone(args.browser)
