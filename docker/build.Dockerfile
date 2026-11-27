FROM rust:1.90-slim

# Build-only image: pkg-config for crates that probe system libraries and
# ca-certificates for TLS downloads.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates \
        pkg-config \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
