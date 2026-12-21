# syntax=docker/dockerfile:1
FROM rust:1-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin nauth

FROM debian:trixie-slim
# nauth verifies Google, GitHub, the object store and Logfire with the system's certificates
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin nauth
COPY --from=build /src/target/release/nauth /usr/local/bin/nauth
USER nauth
EXPOSE 8080
ENTRYPOINT ["nauth"]
CMD ["serve", "--config", "/etc/nauth/nauth.toml"]
