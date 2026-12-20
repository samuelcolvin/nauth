.DEFAULT_GOAL := all

.PHONY: format
format:
	cargo fmt

.PHONY: lint
lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings

.PHONY: test
test:
	cargo nextest run

.PHONY: cov
cov:
	cargo llvm-cov nextest --html

.PHONY: deny
deny:
	cargo deny --workspace check

.PHONY: mutants
mutants:
	cargo mutants -p nauth

.PHONY: mutants-diff
mutants-diff:
	git diff origin/main... > target/mutants.diff
	cargo mutants -p nauth --in-diff target/mutants.diff

N ?= 1
.PHONY: mutants-commits
mutants-commits:
	git diff HEAD~$(N) > target/mutants.diff
	cargo mutants -p nauth --in-diff target/mutants.diff

.PHONY: all
all: lint test deny
