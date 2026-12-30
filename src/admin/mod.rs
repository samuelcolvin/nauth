//! The admin side: who may control nauth, and what they do.
//!
//! The caller is an admin, who signs a JWT for each request. This side has the admins' records, the check of that JWT,
//! the admin API, and the client of it that the command line uses. It changes the records of the gateway side with
//! [`crate::gateway::manage`] and uses nothing else of that side: see `AGENTS.md`, and `tests/sides.rs`, which checks
//! it.

pub mod admins;
pub mod api;
pub mod caller;
pub mod client;
pub mod signing;
