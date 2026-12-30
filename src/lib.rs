//! nauth: a reverse proxy that signs people in with Google or GitHub, checks bearer tokens and OAuth 2.1 access
//! tokens, and forwards each request to the upstream with a signed identity JWT.
//!
//! The binary is [`cli::main`]. `README.md` describes the configuration and the HTTP endpoints.

pub mod access;
pub mod admin;
pub mod assertion;
pub mod auth;
pub mod cli;
pub mod client;
pub mod client_auth;
pub mod config;
pub mod crypto;
pub mod endpoints;
pub mod front;
pub mod headers;
pub mod identity;
pub mod jwt;
pub mod keys;
pub mod login;
pub mod model;
pub mod oauth;
pub mod ops;
pub mod outbound;
pub mod pages;
pub mod path;
pub mod proxy;
pub mod recheck;
pub mod server;
pub mod store;
pub mod sweep;
pub mod table;
pub mod telemetry;
pub mod tls;
pub mod upstream;
