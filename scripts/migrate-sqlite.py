#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.
"""Export a STOPPED Reign 0.1–0.4 data directory. This is the only SQLite reader.

Requires Python 3.9+ on Unix. The output is private and contains credentials.
Import with the new server's import-legacy command into a fresh PostgreSQL
database, fresh state volume and dedicated S3 namespace.
"""

import argparse
import base64
import contextlib
import fcntl
import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import struct
import tempfile
from pathlib import Path


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def plain(path):
    require(path.is_file() and not path.is_symlink(), "普通文件缺失或包含符号链接")
    return path


def directory(path):
    require(path.is_dir() and not path.is_symlink(), "数据目录缺失或为符号链接")
    return path


@contextlib.contextmanager
def snapshot(path):
    # Open only a private copy, including any uncheckpointed WAL. SQLITE_OPEN_READONLY
    # on the original could otherwise update a shared-memory file during inspection.
    with tempfile.TemporaryDirectory(prefix="reign-read-") as tmp:
        db = Path(tmp) / "copy.db"
        for suffix in ("", "-wal", "-journal"):
            part = Path(str(path) + suffix)
            if not suffix or part.exists() or part.is_symlink():
                shutil.copyfile(plain(part), Path(str(db) + suffix))
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA query_only=ON")
            require(
                conn.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok",
                "SQLite 完整性检查失败",
            )
            require(
                conn.execute("PRAGMA foreign_key_check").fetchone() is None,
                "SQLite 外键检查失败",
            )
            yield conn


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def tables(db):
    return [
        row[0]
        for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]


def cell(x):
    if isinstance(x, bytes):
        return {"$bytes": base64.b64encode(x).decode()}
    if isinstance(x, str) and "\0" in x:
        return {"$utf8": base64.b64encode(x.encode()).decode()}
    if isinstance(x, float) and not math.isfinite(x):
        return {"$float": str(x)}
    return x


def export_rows(db, out):
    for table in tables(db):
        quoted = '"' + table.replace('"', '""') + '"'
        cursor = db.execute("SELECT * FROM " + quoted)
        fields = [item[0] for item in cursor.description]
        for n, row in enumerate(cursor, 1):
            out.write(dump([table, n, dict(zip(fields, map(cell, row)))]) + "\n")


def valid_key(name):
    return re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,179}", name)


def export_service(root, dest, service, record):
    require(re.fullmatch("[a-z0-9][a-z0-9-]{0,63}", service), "无效的服务 ID")
    generation = record["data_id"]
    require(re.fullmatch("[A-Za-z0-9_-]{43}", generation), "无效的服务数据引用")
    source = directory(directory(directory(root / "services") / service) / generation)
    manifest = record["active"]["manifest"]
    require(manifest["service_id"] == service, "服务与数据目录不匹配")
    target = dest / "products" / service
    target.mkdir(parents=True)
    with (target / "rows.ndjson").open("w", encoding="utf8") as out:
        if manifest["manifest_version"] == 1:
            # The v1 host allowed arbitrary layouts. Only accept the documented
            # space-keyed file layout. Refuse unknown data rather than omit it.
            for n, item in enumerate(sorted(source.iterdir()), 1):
                require(
                    re.fullmatch("[A-Za-z0-9_-]{43}", item.name),
                    "旧版自定义存储需产品先导出为个人空间文件，原数据未改动",
                )
                space = target / "files" / item.name
                space.mkdir(parents=True)
                shutil.copyfile(plain(item), space / "imported")
                out.write(dump(["legacy_files", n, {"space": item.name}]) + "\n")
            return
        require(manifest["manifest_version"] == 2, "只接受 v1/v2 旧服务")
        require(
            not {p.name for p in source.iterdir()} - {"files", "database"},
            "存在未声明的组件文件，请先核对原卷",
        )
        if manifest.get("database"):
            db_dir = directory(source / "database")
            require(
                all(
                    f.name
                    in {
                        "service.sqlite3",
                        "service.sqlite3-wal",
                        "service.sqlite3-shm",
                        "service.sqlite3-journal",
                    }
                    for f in db_dir.iterdir()
                ),
                "存在额外的组件数据库",
            )
            with snapshot(db_dir / "service.sqlite3") as db:
                require(
                    db.execute("PRAGMA user_version").fetchone()[0]
                    == manifest["database"]["schema_version"],
                    "数据库结构版本与旧清单不匹配",
                )
                export_rows(db, out)
        else:
            require(not (source / "database").exists(), "存在未声明的数据库")
        if manifest["storage"].get("files"):
            for group in directory(source / "files").iterdir():
                require(valid_key(group.name), "无效文件空间")
                folder = target / "files" / group.name
                folder.mkdir(parents=True)
                for f in directory(group).iterdir():
                    if f.name.startswith(".reign-staging-"):
                        continue
                    require(valid_key(f.name), "无效文件键")
                    shutil.copyfile(plain(f), folder / f.name)
        else:
            require(not (source / "files").exists(), "存在未声明的文件")


def export_table(db, table, target):
    with (target / (table + ".ndjson")).open("w", encoding="utf8") as out:
        for row in db.execute("SELECT * FROM " + table):
            values = dict(row)
            for key, x in values.items():
                if isinstance(x, bytes):
                    values[key] = "\\x" + x.hex()
                if table == "users" and key in ("admin", "active"):
                    values[key] = bool(x)
            out.write(dump(values) + "\n")


def digest(folder):
    h = hashlib.sha256()

    def visit(path):
        for item in sorted(path.iterdir(), key=lambda x: x.name.encode()):
            require(not item.is_symlink(), "导出目录中出现符号链接")
            name = item.relative_to(folder).as_posix().encode()
            h.update(struct.pack(">BQ", int(item.is_dir()), len(name)))
            h.update(name)
            if item.is_dir():
                visit(item)
            else:
                h.update(struct.pack(">Q", item.stat().st_size))
                with plain(item).open("rb") as f:
                    for buf in iter(lambda: f.read(1024 * 1024), b""):
                        h.update(buf)

    visit(folder)
    return h.hexdigest()


def export(source, out, expected_issuer, db_name):
    require(
        Path(db_name).name == db_name and db_name not in ("", ".", ".."),
        "请指定卷内的账号库文件名",
    )
    directory(source)
    out = out.absolute()
    require(
        not out.exists()
        and not out.is_symlink()
        and source.resolve() not in out.resolve().parents,
        "导出目录必须位于原卷之外，且不能覆盖已有目录",
    )
    with contextlib.ExitStack() as stack:
        lock = source / ".reign.lock"
        if lock.exists():
            handle = stack.enter_context(plain(lock).open("rb"))
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root = source / "managed"
        if root.exists():
            directory(root)
        tmp = Path(
            stack.enter_context(
                tempfile.TemporaryDirectory(prefix=".legacy-", dir=out.parent)
            )
        )
        dest = tmp / "payload"
        dest.mkdir(mode=0o700)
        with snapshot(source / db_name) as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            require(version in (1, 2, 3), "不支持的旧版数据库")
            names = tables(db)
            issuer = None
            if "server_identity" in names:
                row = db.execute(
                    "SELECT issuer FROM server_identity WHERE id=1"
                ).fetchone()
                issuer = row[0] if row else None
            require(
                issuer or expected_issuer,
                "旧实例没有身份绑定，请用 --issuer 指定原账号地址",
            )
            require(
                not (issuer and expected_issuer) or issuer == expected_issuer,
                "指定的 issuer 与旧实例不符",
            )
            meta = {
                "format": "reign-offline-v1",
                "issuer": issuer or expected_issuer,
                "version": version,
            }
            (dest / "legacy.json").write_text(dump(meta), encoding="utf8")
            for table in [
                "users",
                "module_data",
                "server_identity",
                "service_events",
                "audit_events",
                "log_policies",
            ]:
                if table in names:
                    export_table(db, table, dest)
            with (dest / "installed.ndjson").open("w", encoding="utf8") as records:
                if "installed" in names:
                    for service, raw in db.execute(
                        "SELECT service_id,record FROM installed ORDER BY service_id"
                    ):
                        record = json.loads(raw)
                        export_service(root, dest, service, record)
                        if record.get("settings"):
                            require(
                                (root / "settings.key").is_file(), "旧卷缺少配置密钥"
                            )
                        records.write(dump(record) + "\n")
        if (root / "settings.key").exists():
            require(plain(root / "settings.key").stat().st_size == 32, "配置密钥损坏")
            shutil.copyfile(root / "settings.key", dest / "settings.key")
        if (root / "logs").exists() and (
            directory(root / "logs") / "events.sqlite3"
        ).exists():
            with snapshot(root / "logs/events.sqlite3") as journal:
                export_table(journal, "logs", dest)
        result = digest(dest)
        (tmp / "SHA256").write_text(result, encoding="ascii")
        require(not out.exists() and not out.is_symlink(), "导出目标冲突")
        tmp.rename(out)
        print("导出完成，请保护导出目录并保留原卷。SHA-256", result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--issuer")
    parser.add_argument("--database-name", default="reign.sqlite3")
    args = parser.parse_args()
    os.umask(0o077)
    export(args.source, args.output, args.issuer, args.database_name)
