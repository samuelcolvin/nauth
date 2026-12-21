//! nauth: an identity-aware reverse proxy. See `README.md`.

pub mod admin;
pub mod auth;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod endpoints;
pub mod headers;
pub mod identity;
pub mod jwt;
pub mod keys;
pub mod login;
pub mod model;
pub mod oauth;
pub mod ops;
pub mod pages;
pub mod path;
pub mod proxy;
pub mod scim;
pub mod server;
pub mod store;
pub mod sweep;
pub mod telemetry;
pub mod tls;
pub mod upstream;
