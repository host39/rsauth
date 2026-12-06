.PHONY: help install update lint format type-check test vault test-db test-upgrade boundaries contracts package check ci example clean

.DEFAULT_GOAL := help

CONTRACTS_TS := packages/contracts/ts/generated
# `make test-db` connects to the server's `postgres` maintenance database, where `#[sqlx::test]`
# keeps its bookkeeping and from which it creates a throwaway database per test. `make example`
# runs the example server against its own database. Override either on the command line or in the
# environment; the defaults match docker-compose.yml (`pnpm db:start`).
DATABASE_URL ?= postgres://postgres:postgres@localhost:5433/postgres
EXAMPLE_DATABASE_URL ?= postgres://postgres:postgres@localhost:5433/rsauth

help:
	@echo "Targets:"
	@echo "  install     Install pnpm and Cargo dependencies"
	@echo "  update      Update dependencies within semver ranges"
	@echo "  lint        rustfmt, clippy, Rust import paths, Biome, markdownlint"
	@echo "  format      Auto-fix formatting and lint"
	@echo "  type-check  cargo check + tsc across the workspace"
	@echo "  test        Rust and TypeScript unit tests"
	@echo "  vault       Build @rsauth/vault (rsauth-vault as WebAssembly; needs the wasm32 target and wasm-bindgen CLI)"
	@echo "  test-db     Tests that need Postgres (ignored by default; uses DATABASE_URL)"
	@echo "  test-upgrade Seed with the previous release tag, then migrate and test with this code"
	@echo "  boundaries  Enforce crate dependency rules"
	@echo "  contracts   Regenerate TypeScript bindings from the Rust contracts"
	@echo "  package     Install @rsauth/contracts from git (HEAD) into a scratch app and type-check it"
	@echo "  check       format + lint + type-check + test + boundaries"
	@echo "  ci          check without writes, plus contract drift and the package check"
	@echo "  example     Run the example server (uses EXAMPLE_DATABASE_URL)"
	@echo "  clean       Wipe build output, dependencies, and the database volume"

install:
	pnpm install
	cargo fetch

update:
	pnpm update
	cargo update

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	bash scripts/lint-rust-imports.sh
	pnpm check:all
	pnpm check:markdown

format:
	cargo fmt --all
	pnpm check:fix:all
	pnpm check:markdown:fix

type-check: vault
	cargo check --workspace --all-targets --all-features
	pnpm type-check

test: vault
	cargo test --workspace
	@# Alone, without the features other members turn on: the facade as non-axum applications get it.
	cargo test -p rsauth
	pnpm test

vault:
	bash packages/vault/scripts/build.sh

test-db:
	DATABASE_URL=$(DATABASE_URL) cargo test --workspace --all-features -- --ignored

# Needs Postgres and the git tags; recreates the database `rsauth_upgrade` on that server.
test-upgrade:
	DATABASE_URL=$(DATABASE_URL) bash scripts/check-upgrade.sh

boundaries:
	node scripts/boundaries.mjs
	bash scripts/check-defaults.sh

contracts:
	rm -rf $(CONTRACTS_TS)
	cargo test -q -p rsauth-contracts --features ts export_bindings

package:
	bash scripts/check-package.sh

check: format lint type-check test boundaries

ci: lint type-check test boundaries contracts package
	git diff --exit-code -- $(CONTRACTS_TS) || (echo "Run 'make contracts' and commit the result." && false)
	@test -z "$$(git ls-files --others --exclude-standard -- $(CONTRACTS_TS))" || (echo "Untracked bindings: run 'make contracts' and commit." && false)

example:
	DATABASE_URL=$(EXAMPLE_DATABASE_URL) cargo run -p example-server

clean:
	docker compose down -v
	cargo clean
	find . -name node_modules -type d -prune -exec rm -rf {} +
