#!/bin/sh
# Only initialize empty, dedicated volumes. Never rotate credentials on restart.
set -eu
umask 077
random_hex() {
    head -c "$1" /dev/urandom | od -An -v -tx1 | tr -d ' \n'
    printf '\n'
}
mismatch() {
    echo 'RustFS data and credentials do not match. Restore the original directory and both credential volumes.' >&2
    exit 1
}
if [ ! -e /run/owner/instance ]; then
    [ -z "$(ls -A /run/owner)$(ls -A /run/client)$(ls -A /data)" ] || mismatch
    mkdir /data/objects
    chown 10001:10001 /data/objects
    for dir in /run/client /run/owner; do
        random_hex 10 > "$dir/access"
        random_hex 20 > "$dir/secret"
    done
    random_hex 24 > /data/.reign-instance
    cp /data/.reign-instance /run/client/instance
    cp /data/.reign-instance /run/owner/instance
    for dir in /run/client /run/owner; do
        chown 10001:10001 "$dir" "$dir"/*
        chmod 0700 "$dir"
        chmod 0600 "$dir"/*
    done
fi
test -d /data/objects && test ! -L /data/objects || mismatch
test -s /data/.reign-instance && test ! -L /data/.reign-instance || mismatch
grep -Eq '^[0-9a-f]{48}$' /data/.reign-instance || mismatch
for dir in /run/client /run/owner; do
    cmp -s /data/.reign-instance "$dir/instance" || mismatch
    grep -Eq '^[0-9a-f]{20}$' "$dir/access" || mismatch
    grep -Eq '^[0-9a-f]{40}$' "$dir/secret" || mismatch
done
echo 'RustFS volume identity and private credentials are ready.'
