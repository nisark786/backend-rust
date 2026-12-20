//! Application use cases and transaction orchestration boundary.
//!
//! Depends only on `domain` so business workflows stay decoupled from HTTP and SQLx.

pub mod auth;
pub mod error;
pub mod persistence;
