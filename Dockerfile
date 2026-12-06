# syntax=docker/dockerfile:1

ARG RUST_IMAGE=rust:1.97-slim-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

FROM ${RUST_IMAGE} AS builder
WORKDIR /build

# Cache dependency compilation first
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && \
    echo "fn main() {}" > src/main.rs && \
    echo "" > src/lib.rs && \
    cargo build --release --locked 2>/dev/null || cargo build --release

# Build real source
COPY src ./src
RUN touch src/main.rs src/lib.rs && \
    cargo build --release --locked 2>/dev/null || cargo build --release

FROM ${RUNTIME_IMAGE} AS runtime
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin lfs && \
    mkdir -p /data && chown 10001:10001 /data

COPY --from=builder /build/target/release/git-lfs-oss /usr/local/bin/git-lfs-oss

USER 10001:10001
ENV LFS_BIND=0.0.0.0:8080
EXPOSE 8080 2222

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=6 \
    CMD ["/usr/local/bin/git-lfs-oss", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/git-lfs-oss"]
CMD ["serve"]
