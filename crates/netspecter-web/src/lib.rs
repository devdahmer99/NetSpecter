//! # `netspecter-web`
//!
//! Embedded Axum HTTP server exposing a read-only REST API and a self-contained
//! dark-mode Web Dashboard (`dashboard.html`) for **NetSpecter**.
//!
//! Binds to `127.0.0.1:8080` by default and supports optional Bearer token authentication
//! (`--api-token`) for protected lab/VPS deployments.

pub mod server;

pub use server::{build_router, serve_web, WebServerConfig};
