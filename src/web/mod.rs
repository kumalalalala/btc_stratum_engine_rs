//! Zero-crate HTTP/1.1 + SSE server and Obsidian/Purple dashboard UI.

pub mod server;

pub use server::{ApiError, SseHub, WebBackend, WebServer};
