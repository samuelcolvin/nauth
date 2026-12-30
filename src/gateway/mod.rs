//! The gateway side: who a request to the application is from. It has sign-in, the OAuth server, and the check of the
//! credential on every request that nauth forwards.

pub mod auth;
pub mod client_auth;
pub mod identity;
pub mod keys;
pub mod login;
pub mod manage;
pub mod model;
pub mod oauth;
pub mod proxy;
pub mod recheck;
pub mod sweep;
