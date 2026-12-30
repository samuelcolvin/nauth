# Install

nauth runs on Linux and macOS, on x86-64 and arm64.
It does not run on Windows.

## uv

```bash
uv tool install nauth
```

The PyPI package holds the compiled `nauth` binary and no Python code.
To run nauth once without installing it, use `uvx nauth`.

## pip

```bash
pip install nauth
```

## Cargo

```bash
cargo install nauth
```

This compiles nauth, and needs Rust 1.95 or later.

## Check the installation

```bash
nauth --version
```

Then follow the [quick start](usage/quick-start.md).
To run nauth in a container, see [Deployment](usage/deployment.md#docker).
