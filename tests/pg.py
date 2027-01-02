"""Disposable PostgreSQL cluster for native integration tests.

Only used by the local harness. Docker tests receive their own Compose
network, bucket and cluster. No password or DSN is passed as a CLI argument.
"""

import os
import secrets
import socket
import subprocess
import tempfile
from pathlib import Path


class Lab:
    def __enter__(self):
        self.cache = tempfile.TemporaryDirectory(prefix="reign-pg-")
        self.path = Path(self.cache.name)
        self.cluster = self.path / "pg"
        self.process_env = {
            k: v for k, v in os.environ.items() if not k.startswith(("PG", "REIGN_"))
        }
        self.password = secrets.token_urlsafe(30)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        pw = self.path / "pw"
        pw.write_text(secrets.token_urlsafe(32) + "\n")
        pw.chmod(0o600)
        self._run(
            "initdb",
            "-D",
            self.cluster,
            "--no-locale",
            "-E",
            "UTF8",
            "-U",
            "runner",
            "--auth-local=trust",
            "--auth-host=scram-sha-256",
            f"--pwfile={pw}",
        )
        pw.unlink()
        self._run(
            "pg_ctl",
            "-D",
            self.cluster,
            "-l",
            self.path / "server.log",
            "-w",
            "-o",
            f"-k {self.path} -p {self.port} -c listen_addresses=127.0.0.1 -c log_min_error_statement=panic",
            "start",
        )
        self.query(
            "CREATE ROLE reignops LOGIN CREATEDB CREATEROLE PASSWORD '"
            + self.password
            + "';",
            "postgres",
        )
        self.active = ""
        self.new_database()
        return self

    def _run(self, *cmd, data=None):
        result = subprocess.run(
            cmd,
            capture_output=True,
            input=data,
            text=True,
            env=self.process_env,
            timeout=60,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(
                f"{cmd[0]} failed: {result.stderr[:200].replace(self.password, '[hidden]')}"
            )
        return result.stdout.strip()

    def new_database(self):
        self.active = "rgtest_" + secrets.token_hex(6)
        self.query("CREATE DATABASE " + self.active + " OWNER reignops", "postgres")
        return self.url()

    def url(self):
        return f"postgresql://reignops:{self.password}@127.0.0.1:{self.port}/{self.active}?sslmode=disable"

    def env(self):
        env = self.process_env.copy()
        env["REIGN_DATABASE_URL"] = self.url()
        env["REIGN_GITHUB_CATALOG"] = "0"
        for k, v in os.environ.items():
            if k.startswith("REIGN_TEST_S3_"):
                env[k.replace("REIGN_TEST_S3_", "REIGN_S3_")] = v
        return env

    def query(self, stmt, database=None):
        return self._run(
            "psql",
            "-X",
            "-qAt",
            "-h",
            self.path,
            "-U",
            "runner",
            "-p",
            str(self.port),
            "-d",
            database or self.active,
            "-v",
            "ON_ERROR_STOP=1",
            data=stmt + "\n",
        )

    def __exit__(self, *unused):
        self._run("pg_ctl", "-D", self.cluster, "-m", "fast", "-w", "stop")
        self.cache.cleanup()
