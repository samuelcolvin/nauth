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
	uv sync --locked
	uvx prek install --install-hooks

.PHONY: format
format: ## Format Rust code with cargo fmt
	cargo fmt

.PHONY: lint
lint: ## Check formatting, lint with clippy, and check the dependencies with cargo-deny
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo deny --workspace check

# the tracked markdown files, without the catalog, whose lists are generated, and the skills, whose frontmatter
# mdformat turns into a heading
MD_FILES := $(shell git ls-files '*.md' ':!security-catalog' ':!.agents')

.PHONY: format-md
format-md: .uv ## Format markdown with mdformat
	uv run --locked mdformat $(MD_FILES)

.PHONY: lint-md
lint-md: .uv ## Check markdown formatting with mdformat
	uv run --locked mdformat --check $(MD_FILES)

.PHONY: test
test: ## Run the tests with nextest
	cargo nextest run

.PHONY: docs
docs: .uv ## Build the documentation into ./site, and fail on a broken link
	uv run --locked zensical build --clean --strict

.PHONY: docs-serve
docs-serve: .uv ## Serve the documentation on localhost:8000, and build it again on a change
	uv run --locked zensical serve

.PHONY: schema
schema: ## Write nauth.schema.json again, the JSON Schema of nauth.toml, after a change to the settings
	NAUTH_WRITE_SCHEMA=1 cargo nextest run --lib -E 'test(schema_is_up_to_date)'

.PHONY: cov
cov: ## Run the tests with coverage and write an HTML report
	cargo llvm-cov nextest --html

# The nightly toolchain that miri and the fuzzer use, which the miri and fuzz jobs in ci.yml name too. A dated one,
# so that a regression in last night's compiler does not fail them. To move it, change the date here and there.
NIGHTLY ?= nightly-2026-12-28

.PHONY: miri
miri: ## Run the unit tests under miri, without those that call aws-lc or open a socket (needs the NIGHTLY toolchain)
	# without isolation, since a test of the page templates writes a temporary directory
	MIRIFLAGS=-Zmiri-disable-isolation cargo +$(NIGHTLY) miri nextest run --lib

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

.PHONY: catalog
catalog: ## Write the lists of security-catalog again, and check its files
	security-catalog/scripts/main.py index
	security-catalog/scripts/main.py check

.PHONY: test-scripts
test-scripts: .uv ## Test the scripts in ./scripts and ./security-catalog/scripts
	uv run --locked pytest scripts security-catalog/scripts

TIME ?= 60
.PHONY: fuzz
fuzz: ## Run the fuzzer for TIME seconds, as TIME=3600 FUZZ_ARGS=-fork=8 (needs the NIGHTLY toolchain and cargo-fuzz)
	# a cargo-fuzz binary built for musl defaults to the musl target, which sanitizers do not support
	# inputs it finds are kept in fuzz/corpus/nauth, which git ignores; fuzz/seeds is read and not written
	@mkdir -p fuzz/corpus/nauth
	cargo +$(NIGHTLY) fuzz run --target=$$(rustc +$(NIGHTLY) --print host-tuple) nauth fuzz/corpus/nauth fuzz/seeds -- \
		-max_total_time=$(TIME) -dict=fuzz/nauth.dict -max_len=4096 $(FUZZ_ARGS)
	# with -fork, libFuzzer exits 0 after a crash; the crashing input is still written here
	@if ls fuzz/artifacts/nauth/* >/dev/null 2>&1; then echo "failing inputs in fuzz/artifacts/nauth"; exit 1; fi

.PHONY: build-py
build-py: .uv ## Build the PyPI wheel, which holds only the binary, into ./dist
	uv run --locked maturin build --release --locked --out dist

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
