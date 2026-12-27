# Multi-stage Dockerfile for NetSpecter (Linux CLI + Web Dashboard + Prometheus /metrics)
FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cargo build --release --bin netspecter

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    iproute2 \
    iputils-ping \
    iw \
    libpcap0.8 \
    traceroute \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data

COPY --from=builder /src/target/release/netspecter /usr/local/bin/netspecter

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["netspecter"]
CMD ["--no-banner", "--db", "/data/netspecter.db", "web", "--bind", "0.0.0.0:8080"]
