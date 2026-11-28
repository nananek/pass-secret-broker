# Build and test harness for pass-secret-broker.
#
# Everything runs inside rootless Docker; no host Rust toolchain is used.
#
#   make docker-images   build the build and test images
#   make build           cargo build --locked --release           (build image)
#   make test            cargo test --locked --all-targets --features test-support
#   make test-unit       cargo test --locked --lib
#   make lint            cargo fmt --check
#                        cargo clippy --all-targets --features test-support -- -D warnings
#   make fmt             cargo fmt --all (rewrites sources in $CURDIR)
#   make clean           drop the cached target volume
#   make all             lint + build + test
#
# The test image (docker/test.Dockerfile) installs Debian's `dbus` package, so
# dbus-daemon and dbus-run-session are available to integration tests; the build
# image stays minimal and has no dbus.
#
# Cargo caches live in named volumes, not in $CURDIR/target. Release binaries
# therefore end up in the target volume. Run `docker volume inspect` or
# `docker run --rm -v pass-secret-broker-target:/target ...` to retrieve them.
#
# Package downloads use --net=host. On a host without the VM's local registry
# mirror this still works: cargo falls through to the default crates.io index.
# A host cargo config (e.g. a registry mirror) is mounted read-only at
# /cargo/config.toml only when CARGO_CONFIG exists, so machines without one
# are unaffected.

DOCKER ?= docker
CARGO_CONFIG ?= $(HOME)/.cargo/config.toml
CARGO_REGISTRY_VOLUME ?= pass-secret-broker-cargo-registry
CARGO_TARGET_VOLUME ?= pass-secret-broker-target
TEST_IMAGE ?= pass-secret-broker-test:local
BUILD_IMAGE ?= pass-secret-broker-build:local

# Expands to a docker --mount flag for the host cargo config, or to nothing when
# the file is absent. Left unexpanded so the shell test runs per invocation.
CARGO_MOUNT := $$(test -f "$(CARGO_CONFIG)" && printf '%s' '--mount type=bind,src=$(CARGO_CONFIG),dst=/cargo/config.toml,readonly')

# CARGO_HOME=/cargo pairs with the config mount at /cargo/config.toml and keeps
# the registry cache in the named volume.
DOCKER_RUN := $(DOCKER) run --rm --net=host \
	--mount type=bind,src=$(CURDIR),dst=/work \
	--mount type=volume,src=$(CARGO_REGISTRY_VOLUME),dst=/cargo/registry \
	--mount type=volume,src=$(CARGO_TARGET_VOLUME),dst=/target \
	-e CARGO_HOME=/cargo \
	-e CARGO_TARGET_DIR=/target \
	-w /work \
	$(CARGO_MOUNT)

.PHONY: all docker-images build test test-unit lint fmt clean

all: lint build test

docker-images:
	$(DOCKER) build -f docker/build.Dockerfile -t $(BUILD_IMAGE) .
	$(DOCKER) build -f docker/test.Dockerfile -t $(TEST_IMAGE) .

build: docker-images
	$(DOCKER_RUN) $(BUILD_IMAGE) cargo build --locked --release

test: docker-images
	$(DOCKER_RUN) $(TEST_IMAGE) cargo test --locked --all-targets --features test-support

test-unit: docker-images
	$(DOCKER_RUN) $(TEST_IMAGE) cargo test --locked --lib

lint: docker-images
	$(DOCKER_RUN) $(TEST_IMAGE) sh -c 'cargo fmt --check && cargo clippy --all-targets --features test-support -- -D warnings'

fmt: docker-images
	$(DOCKER_RUN) $(TEST_IMAGE) cargo fmt --all

clean:
	-$(DOCKER) volume rm $(CARGO_TARGET_VOLUME)
