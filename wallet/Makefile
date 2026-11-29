ROOT := $(abspath ..)
SWIFT_FLAGS ?=
.PHONY: build test test-swift ios-framework test-apple-simulator

build:
	cargo build --manifest-path ../Cargo.toml --locked --release -p epidermis-wallet-native
	cargo build --manifest-path ../Cargo.toml --locked --release -p epidermis-wallet-native --examples

# Run the local integration only with explicit, freshly built backend executables.
test-swift: build
	$(MAKE) -C ../services build
	EPIDERMIS_TRUST_API="$(ROOT)/target/trust-api" EPIDERMIS_BRIDGE="$(ROOT)/target/release/epidermis-service-bridge" EPIDERMIS_ENROLL_FIXTURE="$(ROOT)/target/release/examples/enroll_fixture" swift test --package-path ios --disable-xctest $(SWIFT_FLAGS)

test: test-swift
	$(MAKE) -C ../services test

ios-framework:
	bash scripts/build-apple-framework.sh

# Use a disposable, already-booted iPhone simulator; Xcode 27+ supplies biometric controls.
test-apple-simulator:
	bash scripts/test-apple-simulator.sh "$(SIMULATOR_ID)"
