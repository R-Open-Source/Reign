#!/bin/bash
# The official entrypoint drops privileges before initdb and postgres.
set -eu
umask 077
owner=/run/pg-owner
client=/run/reign-db
if [[ ! -e "$owner/ready" ]]; then
    if [[ -n "$(ls -A "$owner")$(ls -A "$client")$(ls -A "$PGDATA")" ]]; then
        echo 'Existing PostgreSQL volume or incomplete bootstrap. Restore all matching volumes together.' >&2
        exit 1
    fi
    openssl rand -hex 32 > "$owner/postgres.pass"
    openssl rand -hex 32 > "$owner/reign.pass"
    openssl req -new -newkey rsa:3072 -x509 -nodes -sha256 -days 1825 \
        -subj '/CN=database' -addext 'subjectAltName=DNS:database' \
        -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' \
        -keyout "$owner/server.key" -out "$owner/server.crt" 2>/dev/null
    cp "$owner/server.crt" "$client/ca.crt"
    printf 'postgresql://reignops:%s@database:5432/reign?sslmode=verify-full&sslrootcert=/run/reign-db/ca.crt\n' \
        "$(cat "$owner/reign.pass")" > "$client/url"
    touch "$owner/ready"
    chown postgres:postgres "$owner" "$owner"/*
    chown 10001:10001 "$client" "$client"/*
    chmod 0700 "$owner" "$client"
    chmod 0600 "$owner"/* "$client"/*
fi
for file in "$owner"/{server.crt,server.key,postgres.pass,reign.pass} "$client"/{url,ca.crt}; do
    [[ -s "$file" ]] || { echo "Missing $file. Restore the original PostgreSQL volumes." >&2; exit 1; }
done
if [[ -e "$owner/initialized" && ! -s "$PGDATA/PG_VERSION" ]]; then
    echo 'PostgreSQL data volume is missing. Refusing to create an empty database.' >&2
    exit 1
fi
if [[ -s "$PGDATA/PG_VERSION" && ! -e "$owner/initialized" ]]; then
    echo 'Database initialization did not finish. Check the original logs and volumes.' >&2
    exit 1
fi
exec /usr/local/bin/docker-entrypoint.sh postgres \
    -c hba_file=/etc/reign/pg_hba.conf -c ssl=on -c ssl_min_protocol_version=TLSv1.3 \
    -c ssl_cert_file="$owner/server.crt" -c ssl_key_file="$owner/server.key" \
    -c password_encryption=scram-sha-256
