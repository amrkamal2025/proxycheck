//! Concurrent proxy checking for HTTP and SOCKS5 proxies.
//!
//! The protocol handshakes are implemented directly on top of `tokio`
//! sockets, so the crate has no HTTP client dependency.

pub mod check;
pub mod proxy;

pub use check::{check, check_all, sort_results, CheckResult, Target};
pub use proxy::{Credentials, ParseError, Proxy, Scheme};
