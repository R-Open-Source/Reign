#!/bin/sh
# Only use a fresh, isolated Compose project. The browser adapter is a client
# on the test host. The optional directory adds a separate Route TCP port.
set -eu
cd "$(dirname "$0")/.."
export REIGN_IMAGE=${1:-reign:0.5.2-pre.1}
docker image inspect "$REIGN_IMAGE" >/dev/null
export REIGN_ROUTE_CHECK=${REIGN_ROUTE_CHECK:-"$PWD/target/debug/examples/route-check"}
portal=${REIGN_PORTAL:-"$PWD/target/debug/reign-portal"}
client=${REIGN_CLIENT:-"$PWD/target/debug/reign-client"}
packages=${REIGN_TEST_PACKAGES:-}
test -x "$portal" && test -x "$client" && test -x "$REIGN_ROUTE_CHECK" || {
    echo '先编译测试主机的 reign-client、reign-portal 和 route-check' >&2
    exit 1
}
module=dist/preferences.wasm
if [ ! -f "$module" ]; then
    module=target/wasm32-unknown-unknown/release/preferences.wasm
fi
test -f "$module" || { echo '请先编译 preferences 或准备 dist/preferences.wasm' >&2; exit 1; }
tmp=$(mktemp -d)
project="reign-check-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
compose() {
    if [ -n "${overlay:-}" ]; then set -- -f "$overlay" "$@"; fi
    set -- -f "$tmp/infra.yaml" "$@"
    if [ "${REIGN_TEST_DIRECTORY:-0}" = 1 ]; then set -- -f "$tmp/compose.directory.yaml" "$@"; fi
    if [ -n "${REIGN_TEST_OVERRIDE:-}" ]; then
        docker compose -p "$project" --project-directory "$tmp" -f "$tmp/compose.yaml" -f "$REIGN_TEST_OVERRIDE" "$@"
    else
        docker compose -p "$project" --project-directory "$tmp" -f "$tmp/compose.yaml" "$@"
    fi
}
stop_adapter() {
    if [ -n "${adapter:-}" ]; then
        kill "$adapter" 2>/dev/null || :
        wait "$adapter" 2>/dev/null || :
        adapter=
    fi
}
cleanup() {
    stop_adapter
    if [ -f "$tmp/infra.yaml" ]; then
        compose down --volumes --timeout 8
        # The restore override detaches the original account volume. Some
        # Compose versions only remove volumes referenced by the last model.
        for suffix in accounts archive restored; do
            volume="${project}_${suffix}"
            owner=$(docker volume inspect --format '{{ index .Labels "com.docker.compose.project" }}' "$volume" 2>/dev/null || :)
            if [ "$owner" = "$project" ]; then docker volume rm "$volume"; fi
        done
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
start_adapter() {
    "$portal" --profile "$tmp/test.portal" &
    adapter=$!
    for i in $(seq 1 50); do
        kill -0 "$adapter" || return 1
        if curl --noproxy '*' -sf "$REIGN_ISSUER/health" >/dev/null; then return 0; fi
        sleep 0.2
    done
    return 1
}
umask 077
mkdir -p "$tmp/plugins"
cp "$module" modules/preferences/preferences.toml "$tmp/plugins/"
cp reign.toml compose.yaml compose.directory.yaml "$tmp/"
# Keep all recovery drills in the disposable Compose project. Extra named
# volumes inherit /data ownership from the unprivileged image.
cat >> "$tmp/compose.yaml" <<'YAML'
  archive:
  restored:
YAML
# Config files must be readable by the unprivileged container user.
chmod 755 "$tmp/plugins"
chmod 644 "$tmp/reign.toml" "$tmp/plugins"/*
ports=$(python3 - <<'PY'
import socket
a,b=socket.socket(),socket.socket()
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
a.bind(("127.0.0.1",0))
b.bind(("127.0.0.1",0))
u.bind(b.getsockname())
print(a.getsockname()[1],b.getsockname()[1])
PY
)
export REIGN_PORT=${ports% *} REIGN_ROUTE_PORT=${ports#* }
export REIGN_ISSUER="http://localhost:$REIGN_PORT" REIGN_ROUTE_HOST=127.0.0.1
if [ "${REIGN_TEST_DIRECTORY:-0}" = 1 ]; then
    unset REIGN_ROUTE_PUBLIC
    REIGN_DIRECTORY_PORT=$(python3 - <<'PY'
import os, socket
while True:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port = str(sock.getsockname()[1])
        if port not in (os.environ["REIGN_PORT"], os.environ["REIGN_ROUTE_PORT"]):
            print(port)
            break
PY
    )
    export REIGN_DIRECTORY_PORT REIGN_DIRECTORY_HOST=127.0.0.1 REIGN_ROUTE_PUBLIC_HOST=127.0.0.1
    export REIGN_ROUTE_DIRECTORY="route://127.0.0.1:$REIGN_DIRECTORY_PORT"
fi
export REIGN_PUBLISHERS= REIGN_CATALOG_URL= REIGN_GITHUB_CATALOG=0 PYTHONDONTWRITEBYTECODE=1
if [ -n "$packages" ]; then
    REIGN_PUBLISHERS=$(cat "$packages/publisher.pub")
fi
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$tmp/password"
# Do not inherit a developer's cluster, bucket, access keys or secret files.
unset REIGN_S3_CA_FILE REIGN_DATABASE_URL_FILE REIGN_S3_ENDPOINT_FILE REIGN_S3_REGION_FILE REIGN_S3_BUCKET_FILE \
    REIGN_S3_ACCESS_KEY_FILE REIGN_S3_SECRET_KEY_FILE REIGN_S3_SESSION_TOKEN_FILE REIGN_S3_SESSION_TOKEN
random_hex() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }
REIGN_TEST_ADMIN=$(random_hex)
REIGN_S3_ACCESS_KEY=$(random_hex)
REIGN_S3_SECRET_KEY=$(random_hex)
pg_pass=$(random_hex)
export REIGN_TEST_ADMIN REIGN_S3_ACCESS_KEY REIGN_S3_SECRET_KEY
export REIGN_S3_BUCKET=reign-test REIGN_S3_ALLOW_HTTP=1 REIGN_S3_REGION=us-east-1 REIGN_S3_ENDPOINT=http://s3:9000
export REIGN_DATABASE_URL="postgresql://reignops:$pg_pass@database:5432/reign?sslmode=disable"
cat >"$tmp/infra.yaml" <<'YAML'
services:
  database:
    image: postgres:17
    environment:
      POSTGRES_USER: runner
      POSTGRES_DB: postgres
      POSTGRES_PASSWORD: ${REIGN_TEST_ADMIN}
    tmpfs: ["/var/lib/postgresql/data:size=1g"]
    healthcheck:
      test: ["CMD", "pg_isready", "-h", "127.0.0.1", "-U", "runner", "-d", "postgres"]
      interval: 1s
      timeout: 3s
      retries: 60
  s3:
    image: rustfs/rustfs:latest
    environment:
      RUSTFS_ACCESS_KEY: ${REIGN_S3_ACCESS_KEY}
      RUSTFS_SECRET_KEY: ${REIGN_S3_SECRET_KEY}
      RUSTFS_CONSOLE_ENABLE: "false"
      RUSTFS_VOLUMES: /data
    ports: ["127.0.0.1::9000"]
    tmpfs: ["/data:mode=1777,size=1g", "/logs:mode=1777,size=32m"]
YAML
compose config --quiet
compose up -d --no-build --pull never --wait --wait-timeout 80 database s3
compose exec -T database psql -v ON_ERROR_STOP=1 -U runner -d postgres <<SQL
CREATE ROLE reignops LOGIN CREATEROLE CREATEDB PASSWORD '$pg_pass';
CREATE DATABASE reign OWNER reignops;
CREATE DATABASE recovered OWNER reignops;
SQL
s3=$(compose port s3 9000)
cat >"$tmp/s3.curl" <<EOF
user="$REIGN_S3_ACCESS_KEY:$REIGN_S3_SECRET_KEY"
aws-sigv4="aws:amz:us-east-1:s3"
EOF
curl -q --noproxy '*' --silent --show-error --fail --retry 25 --retry-connrefused --retry-delay 1 \
    --connect-timeout 3 --max-time 5 --config "$tmp/s3.curl" -X PUT "http://$s3/$REIGN_S3_BUCKET" -o /dev/null
candidate=$REIGN_IMAGE
if [ -n "${REIGN_UPGRADE_FROM:-}" ]; then
    docker image inspect "$REIGN_UPGRADE_FROM" >/dev/null
    export REIGN_IMAGE=$REIGN_UPGRADE_FROM
fi
compose run --rm --no-deps --pull never -T reign check </dev/null
compose run --rm --no-deps --pull never -T reign init < "$tmp/password"
compose run --rm --no-deps --pull never -T reign storage-check </dev/null
pin=$(compose run --rm --no-deps --pull never -T reign route-info </dev/null | awk '/^SHA-256 /{print $2}')
test -n "$pin"
compose run --rm --no-deps --pull never -T reign portal-create check --management \
    --address "127.0.0.1:$REIGN_ROUTE_PORT" > "$tmp/test.portal" </dev/null
if [ "$REIGN_IMAGE" != "$candidate" ]; then
    compose up -d --no-deps --no-build --pull never --wait --wait-timeout 100 reign
    "$client" --server "route://127.0.0.1:$REIGN_ROUTE_PORT" --username admin \
        --fingerprint "$pin" --approve --verify <"$tmp/password"
    compose stop -t 15 reign
    export REIGN_IMAGE=$candidate
    echo 'Previous preview initialized and verified, retaining its volume and trust anchor'
fi
compose up -d --no-deps --no-build --pull never --wait --wait-timeout 100 reign
id=$(compose ps -q reign)
docker inspect "$id" | python3 -c '
import json,os,sys
c=json.load(sys.stdin)[0]
ports={"8788/tcp","8788/udp"}
if os.getenv("REIGN_TEST_DIRECTORY") == "1":
    ports.add("8790/tcp")
assert set(c["NetworkSettings"]["Ports"]) == ports
assert all(p[0]["HostIp"]=="127.0.0.1" for p in c["NetworkSettings"]["Ports"].values())
assert c["Config"]["User"]=="10001:10001" and c["HostConfig"]["ReadonlyRootfs"]
assert c["Config"]["Labels"]["org.opencontainers.image.licenses"]=="AGPL-3.0-only"
assert not c["HostConfig"]["Privileged"]
assert not any("docker.sock" in m["Destination"] for m in c["Mounts"])
print("Route-only ports, license, unprivileged runtime and read-only root OK")
'
# No Portal is listening for these first-party login checks.
route="route://127.0.0.1:$REIGN_ROUTE_PORT"
if "$client" --server "$route" --username admin --fingerprint "$(random_hex)$(random_hex)" --approve --verify \
    <"$tmp/password" > "$tmp/reject" 2>&1; then
    echo 'unexpected login with a different trust root' >&2
    exit 1
fi
for mode in auto tcp; do
    set --
    if [ "$mode" = tcp ]; then set -- --tcp; fi
    "$client" --server "$route" --username admin --fingerprint "$pin" --approve --verify "$@" <"$tmp/password"
done
device_public=$("$client" --generate-device-key "$tmp/device.key")
compose exec -T reign /reign route-invite --address "$route" --device-public "$device_public" \
    > "$tmp/offer.json" 2> "$tmp/pairing-info"
pairing_pin=$(awk '/^Pairing SHA-256 / {print $3}' "$tmp/pairing-info")
test "${#pairing_pin}" -eq 64
start_adapter
python3 -B tests/e2e.py --disposable-port "$REIGN_PORT" < "$tmp/password"
if [ -n "$packages" ]; then
    python3 -B tests/services.py --disposable-port "$REIGN_PORT" --releases "$packages" < "$tmp/password"
fi
test "$(compose ps -q reign)" = "$id"
echo 'Service lifecycle kept the original Reign container'
stop_adapter
compose up -d --no-deps --no-build --pull never --force-recreate --wait --wait-timeout 100 reign
test "$(compose ps -q reign)" != "$id"
"$client" --pairing "$tmp/offer.json" --device-key "$tmp/device.key" \
    --fingerprint "$pairing_pin" --username admin --approve --verify <"$tmp/password"
echo 'Paired Route login survived container replacement'
start_adapter
python3 -B - "$REIGN_ISSUER" "$tmp/password" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, "tests")
from e2e import Browser, SETTINGS
admin = Browser(sys.argv[1])
admin.login("admin", Path(sys.argv[2]).read_text().strip())
data = admin.route(SETTINGS, token=admin.tokens()["access_token"])
assert data == {"theme": "night", "scale": 1.1, "language": "中文"}
print("Portal trust, credentials and preferences persisted after container replacement")
PY
if [ -n "$packages" ]; then
    python3 -B tests/services.py --disposable-port "$REIGN_PORT" --reboot < "$tmp/password"
fi

# The running supervisor must refuse an inconsistent volume-wide backup.
if compose run --rm --no-deps --pull never -T reign backup --output /busy </dev/null >"$tmp/busy" 2>&1; then
    echo "unexpected backup while online" >&2
    exit 1
fi
grep -q '数据卷正在使用' "$tmp/busy"
stop_adapter
compose stop --timeout 35 reign
cat > "$tmp/archive.yaml" <<'YAML'
services:
  reign:
    environment:
      REIGN_STATE_DIR: /original
    volumes:
      - accounts:/original
      - archive:/data
YAML
overlay="$tmp/archive.yaml"
compose run --rm --no-deps --pull never -T reign backup --output /data/snapshot </dev/null
cat > "$tmp/restored.yaml" <<'YAML'
services:
  reign:
    volumes:
      - archive:/archive:ro
      - restored:/data
YAML
overlay="$tmp/restored.yaml"
export REIGN_DATABASE_URL="postgresql://reignops:$pg_pass@database:5432/recovered?sslmode=disable"
compose run --rm --no-deps --pull never -T reign verify-backup --input /archive/snapshot </dev/null
compose run --rm --no-deps --pull never -T reign restore --input /archive/snapshot </dev/null
compose run --rm --no-deps --pull never -T reign portal-create check --management \
    --address "127.0.0.1:$REIGN_ROUTE_PORT" > "$tmp/test.portal" </dev/null
compose up -d --no-deps --no-build --pull never --force-recreate --wait --wait-timeout 100 reign
start_adapter
python3 -B - "$REIGN_ISSUER" "$tmp/password" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0,"tests")
from e2e import Browser, SETTINGS
admin = Browser(sys.argv[1])
admin.login("admin",Path(sys.argv[2]).read_text().strip())
assert admin.route(SETTINGS, token=admin.tokens()["access_token"])["theme"]=="night"
assert "volume.restore" in admin.call("/admin/audit?q=volume.restore")
print("Fresh Docker volume recovery, administrator, portal, Wasm and audit OK")
PY
if [ -n "$packages" ]; then
    python3 -B tests/services.py --disposable-port "$REIGN_PORT" --reboot < "$tmp/password"
fi
if [ "${REIGN_TEST_DIRECTORY:-0}" = 1 ]; then
    stop_adapter
    entry=$(python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["format"]==2; print(d["id"])' <"$tmp/offer.json")
    rm "$tmp/offer.json"
    old_port=$REIGN_ROUTE_PORT
    REIGN_ROUTE_PORT=$(python3 - <<'PY'
import socket
with socket.socket() as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
    tcp.bind(("127.0.0.1",0))
    udp.bind(tcp.getsockname())
    print(tcp.getsockname()[1])
PY
    )
    test "$REIGN_ROUTE_PORT" != "$old_port"
    compose up -d --no-deps --no-build --pull never --force-recreate --wait --wait-timeout 100 reign
    "$client" --server "route://id/$entry" --device-key "$tmp/device.key" \
        --username admin --approve --verify <"$tmp/password"
    echo 'Permanent ID after restore and port migration without pairing file OK'
fi
