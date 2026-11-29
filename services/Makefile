.PHONY: build test test-go run format-check

build:
	cargo build --manifest-path ../Cargo.toml --release -p epidermis-service-bridge --examples
	cargo build --manifest-path ../Cargo.toml --release -p epidermis-service-bridge
	go build -o ../target/trust-api ./cmd/trust-api

test: format-check build
	EPIDERMIS_BRIDGE="$(CURDIR)/../target/release/epidermis-service-bridge" EPIDERMIS_FIXTURE="$(CURDIR)/../target/release/examples/approval_fixture" go test -race ./...
	go vet ./...
	cargo test --manifest-path ../Cargo.toml --locked --release
	cargo clippy --manifest-path ../Cargo.toml --workspace --all-targets -- -D warnings

test-go:
	go test -race ./...
	go vet ./...

format-check:
	test -z "$$(gofmt -l .)"
	cargo fmt --manifest-path ../Cargo.toml --all --check

run: build
	cd .. && target/trust-api
