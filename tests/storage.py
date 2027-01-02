"""Storage enrollment checks using a disposable PostgreSQL cluster and S3 test endpoint."""

import contextlib
import http.server
import os
import secrets
import tempfile
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

import e2e
import onboarding
import pg
import portal

PAGE = "/admin/storage"


class Probe(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def transfer(self):
        fixture = self.server
        fixture.calls.append(self.command)
        if (
            not self.path.startswith("/books/reign/")
            or "/probes/" not in self.path
            or "Credential=" + fixture.key + "/" not in self.headers.get("Authorization", "")
        ):
            self.send_error(403)
            return
        body = b""
        if self.command == "PUT":
            fixture.store[self.path] = self.rfile.read(int(self.headers["Content-Length"]))
        elif self.command == "GET":
            body = fixture.store[self.path] if not fixture.bad_read else b"bad"
        elif self.command == "DELETE":
            if fixture.deny_delete:
                self.send_error(403)
                return
            del fixture.store[self.path]
        self.send_response(204 if self.command == "DELETE" else 200)
        self.send_header("ETag", '"test"')
        self.send_header("Last-Modified", "Tue, 15 Nov 1994 12:45:26 GMT")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_PUT = do_GET = do_DELETE = transfer

    def do_POST(self):
        # object_store can encode a single deletion as a DeleteObjects call.
        assert self.path.startswith("/books") and "?delete" in self.path
        assert "Credential=" + self.server.key + "/" in self.headers.get("Authorization", "")
        xml = ET.fromstring(self.rfile.read(int(self.headers["Content-Length"])))
        (key,) = [node.text for node in xml.iter() if node.tag.split("}")[-1] == "Key"]
        assert key.startswith("reign/") and "/probes/" in key
        self.server.calls.append("DELETE")
        if self.server.deny_delete:
            self.send_error(403)
            return
        del self.server.store["/books/" + key]
        body = f"<DeleteResult><Deleted><Key>{key}</Key></Deleted></DeleteResult>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextlib.contextmanager
def endpoint():
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Probe) as server:
        server.store = {}
        server.calls = []
        server.key = "test-" + secrets.token_hex(10)
        server.bad_read = False
        server.deny_delete = False
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def test():
    with tempfile.TemporaryDirectory() as tmp, pg.Lab() as lab, endpoint() as s3:
        folder = Path(tmp)
        env, port, base = onboarding.fresh(folder, lab)
        env = {k: v for k, v in env.items() if not k.startswith("REIGN_S3_")}
        password = secrets.token_urlsafe(24)
        value = secrets.token_urlsafe(36)
        params = dict(
            action="external",
            endpoint=f"http://127.0.0.1:{s3.server_port}",
            region="us-east-1",
            bucket="books",
            access=s3.key,
            secret=value,
        )
        with onboarding.running(folder, env) as run:
            role = portal.provision(folder, env)
            login_only = portal.provision(folder, env, "limited", False)
            with portal.browser_adapter(login_only, port):
                e2e.Browser(base).call(PAGE, status=403)
            with portal.browser_adapter(role, port):
                a, name = onboarding.setup(run, lab, base, password)
                csrf = e2e.Inputs(a.call(PAGE)).values["csrf"]
                assert "外部 S3" in a.call(PAGE)
                a.call(PAGE, dict(params, csrf="bad"), 403)
                a.call(PAGE, dict(params, csrf=csrf), 400)
                assert not s3.calls, "plain HTTP must be explicitly enabled"
                a.call(PAGE, dict(csrf=csrf, action="builtin"), 400)
                a.call("/admin/users", dict(
                    csrf=csrf, username="reader", password=password, role="member", display_name="Reader"
                ), 303)
                reader = e2e.Browser(base)
                member_token = reader.login("reader", password)
                reader.call(PAGE, status=403)
                reader.call(PAGE, dict(params, csrf=member_token), 403)
                assert not s3.calls

        env["REIGN_S3_ALLOW_HTTP"] = "1"
        with onboarding.running(folder, env) as run, portal.browser_adapter(role, port):
            a = e2e.Browser(base)
            csrf = a.login(name, password)
            for invalid in ["?foo=1", "/bucket", "#fragment", "/../bad"]:
                a.call(PAGE, dict(params, endpoint=params["endpoint"] + invalid, csrf=csrf), 400)
            assert not s3.calls
            s3.bad_read = True
            assert "回读失败" in a.call(PAGE, dict(params, csrf=csrf), 400)
            assert s3.calls == ["PUT", "GET", "DELETE"] and not s3.store
            s3.bad_read = False
            s3.deny_delete = True
            assert "无法清理" in a.call(PAGE, dict(params, csrf=csrf), 400)
            assert lab.query("SELECT COUNT(*) FROM reign_storage") == "0"
            s3.store.clear()
            s3.deny_delete = False
            destination = a.call(PAGE, dict(params, csrf=csrf), 303)
            assert destination.startswith(PAGE)
            assert not s3.store
            body = a.call(destination)
            assert "已验证并启用" in body and "books" in body
            assert value not in body and s3.key not in body
            persisted = lab.query("SELECT sealed FROM reign_storage")
            audit = lab.query("SELECT row_to_json(a) FROM audit_events a")
            assert persisted and "storage.enable" in audit
            assert all(s not in persisted + audit for s in [value, s3.key, params["endpoint"]])
            before = len(s3.calls)
            a.call(PAGE, dict(params, csrf=csrf, bucket="another"), 400)
            assert len(s3.calls) == before
            assert "S3" in run("storage-check")
            print("Restricted setup, failed probes, secret redaction and atomic activation OK")
        with onboarding.running(folder, env) as run, portal.browser_adapter(role, port):
            a = e2e.Browser(base)
            csrf = a.login(name, password)
            assert "books" in a.call(PAGE)
            assert "均已通过" not in a.call(PAGE + "?checked=1")
            checked = a.call(PAGE, dict(csrf=csrf, action="check"), 303)
            assert "均已通过" in a.call(checked)
            assert not s3.store
            print("External S3 reloaded after restart, CLI and admin checks OK")


if __name__ == "__main__":
    os.umask(0o077)
    test()
