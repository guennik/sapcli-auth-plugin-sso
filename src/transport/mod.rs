//! The TLS + HTTP transport shared by macOS and Linux (rustls + reqwest).
//!
//! Windows keeps WinHTTP + SChannel (see [`crate::platform::windows`]).

pub mod rustls;
pub mod signing;
