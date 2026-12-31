//! The gateway side: who a request to the application is from.
//!
//! The caller is a user, who is a person. This side has sign-in, the OAuth server for the apps that act for a user, and
//! the check of the credential on every request that nauth forwards. It uses nothing of the admin side, which uses only
//! [`manage`] of this side: see `AGENTS.md`, and `tests/sides.rs`, which checks it.

pub mod auth;
pub mod credentials;
pub mod identity;
pub mod keys;
pub mod login;
pub mod manage;
pub mod model;
pub mod oauth;
pub mod proxy;
pub mod recheck;
pub mod router;
pub mod sweep;
pub mod user_id;
