FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.lock Cargo.toml ./
COPY src ./src
COPY examples ./examples
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --release --features pin_workers --bin fairway --example upstream --example fast_upstream \
 && cp target/release/fairway target/release/examples/upstream target/release/examples/fast_upstream /src/

FROM ubuntu:24.04
ARG REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/zhensegg/fairway" \
      org.opencontainers.image.revision=$REVISION
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 fairway \
 && install -d -m 0700 -o fairway /var/lib/fairway
COPY --from=build /src/fairway /usr/local/bin/fairway
COPY --from=build /src/upstream /usr/local/bin/fairway-upstream
COPY --from=build /src/fast_upstream /usr/local/bin/fairway-fast-upstream
COPY config-docker.toml /etc/fairway/config.toml
COPY bench/entrypoint.sh /usr/local/bin/entrypoint
RUN chmod +x /usr/local/bin/entrypoint
# bench assets (ROLE=proxy + CONFIG=/etc/fairway/bench.toml, or ROLE=backend)
COPY bench/bench.toml /etc/fairway/bench.toml

USER fairway
ENV CONFIG=/etc/fairway/config.toml ROLE=proxy FAIRWAY_STATE_DIR=/var/lib/fairway
EXPOSE 8080 9003
HEALTHCHECK --interval=10s --timeout=2s --start-period=3s --retries=3 \
  CMD curl -fsS http://127.0.0.1:9999/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint"]
