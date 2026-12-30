# Cargo uses the pinned public Route SDK. Optional offline assets go in docker/route-sdk/.
# SOURCE=prebuilt reuses a static executable. Cache the pinned pgtools base for offline builds.
ARG SOURCE=builder
ARG RUST_IMAGE=rust:1.100.1-alpine3.25
FROM ${RUST_IMAGE} AS builder
WORKDIR /src
COPY vendor/route-sdk vendor/route-sdk
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY crates crates
COPY modules modules
COPY examples/relay-lab examples/relay-lab
RUN --mount=type=bind,source=docker/route-sdk,target=/sdk,ro \
    set -eu; \
    triple="$(rustc -vV | sed -n 's/^host: //p')"; \
    if [ -f "/sdk/route-$triple.gz" ]; then export ROUTE_SDK_DIR=/sdk; fi; \
    cargo build --locked --release -p reign -j 4; \
    cp target/release/reign /reign

FROM scratch AS prebuilt
ARG TARGETARCH
COPY dist/linux-${TARGETARCH}/reign /reign

FROM ${SOURCE} AS artifact

# Supply the PostgreSQL archive tools on both platforms without a shell or
# a running database server in the Reign container.
FROM public.ecr.aws/docker/library/postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5 AS pgtools

FROM scratch
LABEL org.opencontainers.image.title="Reign" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/R-Open-Source/Reign" \
      org.opencontainers.image.description="R Open Source account, Route gateway and managed service host"
COPY --from=pgtools /usr/local/bin/pg_dump /usr/local/bin/pg_restore /usr/bin/
COPY --from=pgtools /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=pgtools /lib/ld-musl-*.so.1 /lib/
COPY --from=pgtools /usr/local/lib/libpq.so.5 /usr/lib/libcom_err.so.2 /usr/lib/libcrypto.so.3 \
    /usr/lib/libgssapi_krb5.so.2 /usr/lib/libk5crypto.so.3 /usr/lib/libkeyutils.so.1 \
    /usr/lib/libkrb5.so.3 /usr/lib/libkrb5support.so.0 /usr/lib/liblber.so.2 \
    /usr/lib/libldap.so.2 /usr/lib/liblz4.so.1 /usr/lib/libsasl2.so.3 \
    /usr/lib/libssl.so.3 /usr/lib/libz.so.1 /usr/lib/libzstd.so.1 /usr/lib/
COPY --from=artifact --chmod=0555 /reign /reign
COPY --chown=10001:10001 docker/rootfs/ /
COPY --chmod=0444 LICENSE ROUTE-EXCEPTION /
COPY --chmod=0444 vendor/route-sdk/BINARY-LICENSE vendor/route-sdk/THIRD-PARTY-NOTICES vendor/route-sdk/UPSTREAM /route-sdk/
COPY --chmod=0444 reign.toml /reign.toml
ENV REIGN_BIND=127.0.0.1:8780 REIGN_STATE_DIR=/data PATH=/usr/bin REIGN_MODULE_DIR=/plugins \
    REIGN_ROUTE_BIND=0.0.0.0:8788 REIGN_SERVICE_BIND=127.0.0.1:8789
USER 10001:10001
EXPOSE 8788/tcp 8788/udp
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=4 CMD ["/reign", "health"]
ENTRYPOINT ["/reign"]
CMD ["serve"]
