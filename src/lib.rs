//! nauth: a reverse proxy that signs people in with Google or GitHub, checks bearer tokens and OAuth 2.1 access
//! tokens, and forwards each request to the upstream with a signed identity JWT.
//!
//! The binary is [`cli::main`]. `docs.md` describes the configuration and the HTTP endpoints.

pub mod access;
pub mod acme;
pub mod admin;
pub mod cli;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod endpoints;
pub mod front;
pub mod gateway;
pub mod headers;
pub mod jwt;
pub mod outbound;
pub mod pages;
pub mod path;
pub mod reset;
pub mod server;
pub mod store;
pub mod table;
pub mod telemetry;
pub mod tls;
pub mod upstream;
