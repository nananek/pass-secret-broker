FROM rust:1.90-slim

# `dbus` provides dbus-daemon and dbus-run-session for integration tests that
# need a private session bus. ca-certificates is required for TLS downloads.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates \
        dbus \
 && rm -rf /var/lib/apt/lists/*

# rust:*-slim does not ship rustfmt/clippy; the lint and test targets need them.
RUN rustup component add clippy rustfmt

WORKDIR /work
