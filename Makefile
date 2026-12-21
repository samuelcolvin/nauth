.DEFAULT_GOAL := help

.PHONY: .cargo
.cargo: ## Check that cargo is installed
	@cargo --version || echo 'Please install cargo: https://github.com/rust-lang/cargo'

.PHONY: .uv
.uv: ## Check that uv is installed
	@uv --version || echo 'Please install uv: https://docs.astral.sh/uv/getting-started/installation/'

.PHONY: install
install: .cargo .uv ## Fetch the dependencies and install the prek git hooks
	cargo check --all-targets
	uvx prek install --install-hooks

.PHONY: format
format: ## Format Rust code with cargo fmt
	cargo fmt

.PHONY: lint
lint: ## Check formatting, lint with clippy, and check the dependencies with cargo-deny
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo deny --workspace check

# the tracked markdown files
MD_FILES := $(shell git ls-files '*.md')

.PHONY: format-md
format-md: .uv ## Format markdown with mdformat
	uvx --with mdformat-gfm mdformat $(MD_FILES)

.PHONY: lint-md
lint-md: .uv ## Check markdown formatting with mdformat
	uvx --with mdformat-gfm mdformat --check $(MD_FILES)

.PHONY: test
test: ## Run the tests with nextest
	cargo nextest run

.PHONY: cov
cov: ## Run the tests with coverage and write an HTML report
	cargo llvm-cov nextest --html

.PHONY: miri
miri: ## Run the unit tests under miri, without those that call aws-lc or open a socket (needs nightly)
	# without isolation, since a test of the page templates writes a temporary directory
	MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri nextest run --lib

.PHONY: mutants
mutants: ## Mutate the whole crate, pass cargo-mutants arguments as ARGS="-f src/path.rs"
	scripts/mutants.py $(ARGS)

.PHONY: mutants-diff
mutants-diff: ## Mutate only the lines of src that this branch changes against origin/main
	scripts/mutants.py --diff $(ARGS)

.PHONY: mutants-commits
mutants-commits: export MUTANTS_COMMITS = $(or $(COMMITS),HEAD)
mutants-commits: ## Mutate only the lines that commits change, as COMMITS=HEAD~3..HEAD, the last commit by default
	scripts/mutants.py --diff $(ARGS)

.PHONY: test-scripts
test-scripts: .uv ## Test the scripts in ./scripts
	uv run --no-project --with pytest pytest scripts

TARGET ?= request
TIME ?= 60
.PHONY: fuzz
fuzz: ## Run a fuzz target, as TARGET=headers TIME=60; one of paths, headers, urls, decode, request (needs nightly and cargo-fuzz)
	# a cargo-fuzz binary built for musl defaults to the musl target, which sanitizers do not support
	cargo +nightly fuzz run --target=$$(rustc +nightly --print host-tuple) $(TARGET) -- -max_total_time=$(TIME) $(if $(filter request,$(TARGET)),-dict=fuzz/request.dict)

.PHONY: build-py
build-py: .uv ## Build the PyPI wheel, which holds only the binary, into ./dist
	uvx maturin build --release --locked --out dist

.PHONY: all
all: lint test ## Lint and test

# (must stay last!)
.PHONY: help
help: ## Show this help (usage: make help)
	@echo "Usage: make [recipe]"
	@echo "Recipes:"
	@awk '/^[a-zA-Z0-9_-]+:.*?##/ { \
	    helpMessage = match($$0, /## (.*)/); \
	        if (helpMessage) { \
	            recipe = $$1; \
	            sub(/:/, "", recipe); \
	            printf "  \033[36mmake %-20s\033[0m %s\n", recipe, substr($$0, RSTART + 3, RLENGTH); \
	    } \
	}' $(MAKEFILE_LIST)
