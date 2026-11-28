# Developer shortcuts. Everything here is a thin wrapper around cargo.

CARGO ?= cargo
PROFILE ?= release
PREFIX ?= /usr/local

.PHONY: help build test lint fmt doc clean dist release verify man man-view

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

build: ## Build every workspace member (debug)
	$(CARGO) build --workspace

release: ## Build every workspace member (release)
	$(CARGO) build --release --workspace

test: ## Run the full test suite
	$(CARGO) test --workspace

lint: ## Run clippy with warnings denied
	$(CARGO) clippy --workspace --all-targets -- -D warnings

fmt: ## Format the workspace
	$(CARGO) fmt --all

doc: ## Build the API documentation
	$(CARGO) doc --workspace --no-deps --open

dist: ## Assemble the runnable CLI in dist/
	$(CARGO) build --release -p wx-dump-cli
	@rm -rf dist
	@mkdir -p dist
	@cp "target/release/wx-dump" dist/wx-dump
	@echo "dist/: wx-dump"

man: ## Install the manual page so `man wx-dump` works
	@mkdir -p "$(PREFIX)/share/man/man1"
	@install -m 644 docs/wx-dump.1 "$(PREFIX)/share/man/man1/wx-dump.1"
	@echo "installed $(PREFIX)/share/man/man1/wx-dump.1"

man-view: ## Render the manual page without installing it
	@stage=$$(mktemp -d); mkdir -p "$$stage/man1"; \
	 cp docs/wx-dump.1 "$$stage/man1/wx-dump.1"; \
	 MANPAGER=cat man -M "$$stage" wx-dump; \
	 rm -rf "$$stage"

verify: ## Validate a reconstructed project (DIR=... [NODE=1])
	$(CARGO) run -q -p wx-dump-cli -- verify "$(DIR)" $(if $(NODE),--node,)

clean: ## Remove build artefacts
	$(CARGO) clean
