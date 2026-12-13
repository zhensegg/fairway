FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release --features "takeover pin_workers" \
 && cargo build --release --example upstream --example fast_upstream

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 fairway
COPY --from=build /src/target/release/fairway /usr/local/bin/fairway
COPY --from=build /src/target/release/examples/upstream /usr/local/bin/fairway-upstream
COPY --from=build /src/target/release/examples/fast_upstream /usr/local/bin/fairway-fast-upstream
COPY config-docker.toml /etc/fairway/config.toml
COPY bench/entrypoint.sh /usr/local/bin/entrypoint
RUN chmod +x /usr/local/bin/entrypoint
# bench assets (ROLE=proxy + CONFIG=/etc/fairway/bench.toml, or ROLE=backend)
COPY bench/bench.toml /etc/fairway/bench.toml

USER fairway
ENV CONFIG=/etc/fairway/config.toml ROLE=proxy
EXPOSE 8080 9999 9003
HEALTHCHECK --interval=10s --timeout=2s --start-period=3s --retries=3 \
  CMD curl -fsS http://127.0.0.1:9999/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint"]
