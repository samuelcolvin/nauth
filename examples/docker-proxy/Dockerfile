# syntax=docker/dockerfile:1
# An example image that runs nauth as a proxy in front of an application elsewhere ([upstream] url).
# Build it from the root of the repository, and mount the configuration when running it:
#
#   docker build -f examples/docker-proxy/Dockerfile -t nauth .
#   docker run -p 8080:8080 -e NAUTH_SECRET -v ./nauth.toml:/etc/nauth/nauth.toml:ro nauth
#
# The certificates are those of the day the image was built, so rebuild it now and then.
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
