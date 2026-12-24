# ==================================================================
# Agave RPC Node — Native Build & Test
# ==================================================================
# Local native build helpers only. No cross-compilation sysroot,
# no remote SSH, and no auto-deploy targets.

VALIDATOR_PROFILE ?= release-with-lto
GEYSER_PROFILE    ?= release
YELLOWSTONE_DIR   ?= $(CURDIR)/geyser-plugin/yellowstone-grpc

VALIDATOR_BIN     := target/$(VALIDATOR_PROFILE)/agave-validator
LEDGER_TOOL_BIN   := dev-bins/target/$(VALIDATOR_PROFILE)/agave-ledger-tool
GEYSER_SO         := $(YELLOWSTONE_DIR)/target/$(GEYSER_PROFILE)/libyellowstone_grpc_geyser.so

.PHONY: build-validator build-validator-release build-ledger-tool build-geyser \
        test-pre-accounts test-shm help

## Build agave-validator with VALIDATOR_PROFILE (default: release-with-lto)
build-validator:
	cargo build --profile $(VALIDATOR_PROFILE) -p agave-validator
	@ls -lh $(VALIDATOR_BIN)

## Build agave-validator with standard release profile
build-validator-release:
	cargo build --release -p agave-validator
	@ls -lh target/release/agave-validator

## Build agave-ledger-tool from excluded dev-bins workspace
build-ledger-tool:
	cd dev-bins && CARGO_TARGET_DIR="$(CURDIR)/dev-bins/target" \
		cargo build --profile $(VALIDATOR_PROFILE) -p agave-ledger-tool
	@ls -lh $(LEDGER_TOOL_BIN)

## Build an externally checked-out Yellowstone plugin placed under geyser-plugin/<dir>
build-geyser:
	@test -f "$(YELLOWSTONE_DIR)/Cargo.toml" || { \
		echo "error: $(YELLOWSTONE_DIR)/Cargo.toml not found (set YELLOWSTONE_DIR=<path>)" >&2; \
		exit 1; \
	}
	cd "$(YELLOWSTONE_DIR)" && cargo build --profile $(GEYSER_PROFILE) -p yellowstone-grpc-geyser
	@ls -lh $(GEYSER_SO)

## Run pre-accounts & interface tests
test-pre-accounts:
	cargo test -p agave-geyser-plugin-interface
	cargo test -p agave-geyser-plugin-host --features agave-unstable-api
	cargo test -p solana-svm --lib pre_accounts
	cargo test -p solana-svm --test integration_test pre_accounts
	cargo test -p solana-runtime --lib pre_accounts
	cargo test -p solana-unified-scheduler-pool --lib pre_accounts
	cargo test -p agave-validator --lib pre_accounts
	cargo test -p solana-rpc --lib transaction_status_service
	cargo test -p solana-geyser-plugin-manager --lib
	cargo test -p solana-geyser-plugin-manager --lib --features agave-unstable-api
	cargo test -p solana-core --lib banking_stage::consumer
	cargo test -p solana-core --lib bundle_stage::bundle_consumer

## Run solana-shm-accounts tests
test-shm:
	cd geyser-plugin/solana-shm-accounts && cargo test --all-targets

## Print available targets
help:
	@echo "Agave RPC Node - Native Build & Test"
	@echo ""
	@echo "Build:"
	@echo "  make build-validator          Build agave-validator (VALIDATOR_PROFILE=$(VALIDATOR_PROFILE))"
	@echo "  make build-validator-release  Build agave-validator (--release)"
	@echo "  make build-ledger-tool        Build agave-ledger-tool in dev-bins/"
	@echo "  make build-geyser             Build yellowstone-grpc-geyser in YELLOWSTONE_DIR"
	@echo ""
	@echo "Test:"
	@echo "  make test-pre-accounts        Run pre-accounts and geyser test suite"
	@echo "  make test-shm                 Run solana-shm-accounts tests"
