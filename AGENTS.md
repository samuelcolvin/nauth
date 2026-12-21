# Agent instructions

This file gives agents the commands, architecture and rules for working in this repository.
Keep it up to date when its guidance becomes stale.

nauth is a reverse proxy that signs people in before they reach one web application.
[`README.md`](README.md) is the user documentation: the configuration, the credentials, the HTTP endpoints and the CLI.
Read it before changing behaviour, and update it in the same change.

## Security comes first

nauth is the only thing between the internet and an application that trusts every request it receives.
A bug here is an authentication bypass or a leaked credential in every deployment.

Be conservative about adding features.
Each endpoint, option and dependency is more code to review, fuzz and keep correct.
Add one only when there is a caller for it today, and prefer removing code to adding it.
If a task seems to need a new feature, option or dependency that the user did not ask for, ask before adding it.

Risks to consider in every change:

- a request reaching the upstream without a valid credential, on a path that is not public
- nauth and the upstream reading the same path, query, header or cookie differently
- a client setting a header that only nauth may set: the identity JWT, `X-Forwarded-*`, method and URL overrides
- a credential of one kind accepted where only another is allowed, such as a link used as a bearer token
- a secret in a log line, a span attribute, an error message, a `Debug` output or a child's environment
- a redirect to another site, from `next` or an OAuth redirect URI
- a single-use code or refresh token used twice, including by two instances at once
- a response that tells a caller why a credential was refused
- a request that holds a concurrency permit or memory without limit

Rules the code already follows, which a change must not weaken:

- `unsafe` is forbidden by a crate-level lint. If a change needs it, ask the user first.
- All cryptography comes from `aws-lc-rs`, and outbound TLS uses the operating system's certificate store.
  `deny.toml` bans the alternatives.
- A path is never rewritten: `path::check` accepts it as it is or the request gets a 400.
- The site's scheme and host come from the configuration, never from a request header.
- No endpoint or command accepts a secret chosen by the caller. nauth generates every secret and shows it once.
- Comparisons against a secret are constant time (`crypto::eq`, `Secrets::verify_secret`).

## Commands

```bash
make format          # cargo fmt
make lint            # cargo fmt --check, and clippy on all targets with -D warnings
make test            # cargo nextest run
make deny            # cargo deny: advisories, banned crates, licences
make                 # lint, test and deny

cargo nextest run -E 'test(mcp_client_flow)'        # tests whose name contains the text
cargo nextest run --test oauth                      # one integration test file
cargo nextest run --lib path::                      # the unit tests of one module

make mutants-diff    # cargo-mutants on the lines changed against origin/main
make fuzz TARGET=headers TIME=60    # needs nightly and cargo-fuzz; targets: paths, headers, urls, decode, request
```

Run `make format` and `make lint` after every Rust change, and the relevant tests before finishing.
Clippy runs with `pedantic` denied; the exceptions and the reason for each are in `Cargo.toml`.
`unwrap`, `dbg!`, `println!` and `eprintln!` are denied outside tests; the CLI prints through `cli::out` and `cli::err`.

## Architecture

One crate builds one binary, `nauth`, whose entry point is `cli::main`.
The same binary is published to crates.io and, through maturin (`pyproject.toml`), as a PyPI wheel that holds only
the binary.
Each source file starts with a module doc that says what it contains, so this section covers only what spans files.

A request goes through these steps:

1. `server::handle` applies the concurrency limit, the header size limit and the body idle timeout.
2. `server::route` checks the path (`path::check`) and the host.
   A reserved path goes to `endpoints::router`: sign-in (`login`), the OAuth server (`oauth`) and the admin API
   (`admin`).
3. Any other path goes to `auth::Auth::proxy`, which takes one credential from the bearer header, the `auth` query
   parameter or the session cookie, and validates it with `Auth::check`.
4. With a valid credential, `identity::Signer` signs a short-lived RS256 JWT that says who the request is from.
5. `proxy::Proxy::forward` sends the request to the upstream.
   `headers::to_upstream` and `headers::to_client` rewrite the headers in each direction.

All state is in an object store (`store`): a directory, S3, GCS or Azure. There is no database.
`model` defines the records and their paths.
Several instances run against one store with no coordination, so uniqueness and single use depend on conditional
writes (`Store::create`, `Store::update`, `Store::consume`), and `Store::get` may return a record up to
`lifetimes.cache` old.
Code that must see the current record uses `Store::get_fresh`.

Every credential has the form `nauth_<kind>_<id>.<secret>` (`keys`).
The store holds an HMAC of the secret, never the secret, and every key in `crypto::Secrets` is derived from
`NAUTH_SECRET`.
An id carries a tag that only this `NAUTH_SECRET` can make, so an id nauth did not issue is refused without reading
the store.

`ops::Ops` holds the operations on users, credentials and clients.
The CLI and the admin API both call it, so a new operation goes there and not in a handler.

Configuration is `nauth.toml` for settings and `NAUTH_*` environment variables for secrets (`config`).
The TOML structs refuse unknown keys.

## Tests

Include a regression test with every behaviour change.

- Unit tests are in a `mod tests` at the end of the module they test.
- Integration tests in `tests/` start a real nauth on a loopback port in front of a test upstream, using the
  helpers in `tests/common/mod.rs`.
- `tests/properties.rs` holds proptest properties, and `fuzz/` the cargo-fuzz targets.
  Both check that nauth and an upstream cannot read the same bytes differently.
  A change to path, header, cookie or query handling needs a property or fuzz assertion, not only an example test.
- `tests/secrets.rs` checks that no secret appears in the log.
- CI runs cargo-mutants on the lines a pull request changes, so a changed line needs a test that fails when the line
  is wrong.

## Writing

Use the `/writing-style` skill, if it exists, before writing docstrings, comments, README text, commit messages or
PR descriptions.
In short: state the fact and the mechanism, name the things a sentence refers to, and do not write polished or
rhythmic sentences that say less than they seem to.

Every Rust file has a module doc (`//!`) that says what the file contains.
Every public function, and every private function that does real work, has a docstring.
One line is usual; a function docstring is at most five lines before any section.
Add an `# Arguments` section when the parameters need explaining.
Self-explanatory trait implementation methods do not need one.
A docstring must match the code: correct one that is out of date when you find it.

Rust lines are at most 120 characters, comments included.
Markdown files are wrapped at 120 characters with each sentence starting on a new line.

## Worktrees

Create git worktrees only under `./worktrees/`, for example `git worktree add worktrees/my-branch -b my-branch`.
Never create one anywhere else, inside or outside the repository.
The directory is ignored by git.

## Agent interaction

When the user asks a question, answer it rather than treating it as an instruction to change code.
