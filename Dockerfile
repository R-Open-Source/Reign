# Cargo uses the pinned public Route SDK. Optional offline assets go in docker/route-sdk/.
# SOURCE=prebuilt packages already compiled static executables without any network.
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

FROM scratch
LABEL org.opencontainers.image.title="Reign" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/R-Open-Source/Reign" \
      org.opencontainers.image.description="R Open Source account, Route gateway and managed service host"
COPY --from=artifact --chmod=0555 /reign /reign
COPY --chown=10001:10001 docker/rootfs/ /
COPY --chmod=0444 LICENSE ROUTE-EXCEPTION /
COPY --chmod=0444 vendor/route-sdk/BINARY-LICENSE vendor/route-sdk/THIRD-PARTY-NOTICES vendor/route-sdk/UPSTREAM /route-sdk/
COPY --chmod=0444 reign.toml /reign.toml
ENV REIGN_BIND=127.0.0.1:8780 REIGN_DATABASE=/data/reign.sqlite3 REIGN_MODULE_DIR=/plugins \
    REIGN_ROUTE_BIND=0.0.0.0:8788 REIGN_SERVICE_BIND=127.0.0.1:8789
USER 10001:10001
EXPOSE 8788/tcp 8788/udp
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=4 CMD ["/reign", "health"]
ENTRYPOINT ["/reign"]
CMD ["serve"]
