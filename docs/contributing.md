# Contributing

```bash
make install    # fetch the dependencies and install the prek git hooks
make all        # fmt, pedantic clippy, nextest, cargo deny
make cov        # coverage with cargo llvm-cov
make miri       # the unit tests that miri can run; needs nightly with the miri component
make mutants    # cargo-mutants over the crate
make fuzz TIME=60   # cargo-fuzz; needs nightly and `cargo install cargo-fuzz`
make build-py   # the PyPI wheel, built with maturin into ./dist
make help       # every recipe; also what `make` alone prints
```

`fuzz/` holds one cargo-fuzz target.
It calls the parsing functions with every input, and sends an input that starts with `>` as raw bytes to a running
nauth, in front of an upstream that records what it receives and answers as the input says.
It then checks what the upstream received and what the client got back: no request without a credential off a
open path, no credential or proxy header forwarded, an identity only for the key that was sent, none of nauth's
cookies set by the upstream, no link response a shared cache would keep, no 500, and the request's place in
`limits.concurrency` free afterwards.
`make fuzz TIME=36000 FUZZ_ARGS=-fork=8` runs it for ten hours in eight processes; what it finds is kept in
`fuzz/corpus/nauth` for the next run.
`tests/properties.rs` checks the same rules with proptest on every test run.
