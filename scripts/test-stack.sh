#!/bin/sh
# Run the bundled deployment in an isolated project. The app image is prebuilt.
set -eu
cd "$(dirname "$0")/.."
export REIGN_IMAGE=${1:-reign:0.5.3-pre.1}
docker image inspect "$REIGN_IMAGE" >/dev/null
unset COMPOSE_FILE REIGN_DATABASE_URL REIGN_DATABASE_URL_FILE REIGN_DATA_DIR REIGN_STORAGE_MODE \
    REIGN_S3_BUCKET REIGN_S3_BUCKET_FILE REIGN_S3_CA_FILE REIGN_S3_SESSION_TOKEN REIGN_S3_SESSION_TOKEN_FILE \
    REIGN_S3_ACCESS_KEY REIGN_S3_ACCESS_KEY_FILE REIGN_S3_SECRET_KEY REIGN_S3_SECRET_KEY_FILE \
    REIGN_S3_ENDPOINT REIGN_S3_ENDPOINT_FILE REIGN_S3_REGION REIGN_S3_REGION_FILE REIGN_S3_ALLOW_HTTP \
    REIGN_ISSUER REIGN_ROUTE_HOST REIGN_PORT REIGN_ROUTE_PORT REIGN_PUBLISHERS REIGN_CATALOG_URL
export REIGN_GITHUB_CATALOG=0
export COMPOSE_PROJECT_NAME="reign-stack-test-$(python3 -c 'import secrets;print(secrets.token_hex(8))')"
umask 077
tmp=$(mktemp -d)
cleanup() {
    if [ -f "$tmp/fixture.yaml" ]; then
        (cd "$tmp" && docker compose down --volumes --timeout 30)
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/plugins" "$tmp/docker"
chmod 755 "$tmp/plugins"
cp -R docker/bootstrap "$tmp/docker/"
cp compose.yaml compose.postgres.yaml compose.rustfs.yaml reign.toml reign-setup "$tmp/"
cd "$tmp"
chmod 644 reign.toml docker/bootstrap/*
chmod 755 docker/bootstrap/create-db.sh
ports=$(python3 - <<'PY'
import socket
with socket.socket() as a, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u, socket.socket() as b:
    a.bind(("127.0.0.1",0))
    u.bind(a.getsockname())
    b.bind(("127.0.0.1",0))
    print(a.getsockname()[1],b.getsockname()[1])
PY
)
./reign-setup --prepare-only --route-port "${ports% *}" --portal-port "${ports#* }" --storage builtin
cp .env original
if ./reign-setup --prepare-only --storage external >/dev/null 2>&1; then exit 1; fi
cmp original .env
# Replace the two data mounts with a new volume. Nothing in this test needs
# a writable host data directory or an operator's storage credentials.
cat >fixture.yaml <<'YAML'
services:
  storage-keys:
    volumes:
      - type: volume
        source: test_objects
        target: /data
        volume: {nocopy: true}
  rustfs:
    volumes:
      - type: volume
        source: test_objects
        target: /data
        volume: {nocopy: true}
volumes:
  test_objects:
YAML
export COMPOSE_FILE=compose.yaml:compose.postgres.yaml:compose.rustfs.yaml:fixture.yaml
docker compose config --format json |python3 -c '
import json,sys,os
cfg=json.load(sys.stdin)
assert cfg["name"]==os.environ["COMPOSE_PROJECT_NAME"]
for key in ("database","rustfs","storage-init","storage-keys"):
    assert not cfg["services"][key].get("ports")
for key in ("rustfs","storage-keys"):
    assert any(m["type"]=="volume" and m["source"]=="test_objects" and m["target"]=="/data" for m in cfg["services"][key]["volumes"])
assert cfg["networks"]["s3_private"]["internal"] and cfg["networks"]["pg_private"]["internal"]
assert all(m["source"] not in {"rustfs_owner","pg_owner"} for m in cfg["services"]["reign"]["volumes"])
'
for pass in 1 2; do
    docker compose up -d --no-build --wait --wait-timeout 180 reign
    docker compose exec -T reign /reign storage-check
    docker compose exec -T -u postgres database psql -XAtq -d reign -c \
        "SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid)
         WHERE a.usename='reignops' AND a.datname='reign' AND s.version='TLSv1.3'" |grep -Eq '^[1-9][0-9]*$'
    docker compose exec -T reign /reign route-info >"identity.$pass"
    docker compose exec -T rustfs sh -c '
        if curl -sf --max-time 4 http://127.0.0.1:9000/reign-private/ >/dev/null; then exit 1; fi
        if curl -sf --max-time 4 http://127.0.0.1:9001/ >/dev/null; then exit 1; fi
    '
    docker compose down --timeout 30
done
cmp identity.1 identity.2
echo 'Bundled PostgreSQL TLS, private RustFS, object readback, repeated setup and restart OK'
