use crate::proxy::{Credentials, Proxy, Scheme};
use serde::Serialize;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// The plain-HTTP URL that is requested through each proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Target {
    pub fn parse(url: &str) -> Result<Target, String> {
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            "target must start with http:// (HTTPS targets are not supported)".to_string()
        })?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
                let port = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{p}' in target"))?;
                (h, port)
            }
            _ => (authority, 80),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err("target is missing a host".to_string());
        }
        Ok(Target {
            host: host.to_string(),
            port,
            path: path.to_string(),
        })
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 80 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckResult {
    pub proxy: String,
    pub ok: bool,
    pub status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

/// Check a single proxy: connect, speak its protocol, request the target and
/// read the status line. A proxy is "ok" when the target answers 2xx or 3xx.
pub async fn check(proxy: &Proxy, target: &Target, timeout: Duration) -> CheckResult {
    let started = Instant::now();
    let outcome = tokio::time::timeout(timeout, probe(proxy, target)).await;
    let elapsed = started.elapsed().as_millis() as u64;
    let name = proxy.to_string();

    match outcome {
        Ok(Ok(status)) if (200..400).contains(&status) => CheckResult {
            proxy: name,
            ok: true,
            status: Some(status),
            latency_ms: Some(elapsed),
            error: None,
        },
        Ok(Ok(status)) => CheckResult {
            proxy: name,
            ok: false,
            status: Some(status),
            latency_ms: Some(elapsed),
            error: Some(format!("unexpected status {status}")),
        },
        Ok(Err(err)) => CheckResult {
            proxy: name,
            ok: false,
            status: None,
            latency_ms: None,
            error: Some(err.to_string()),
        },
        Err(_) => CheckResult {
            proxy: name,
            ok: false,
            status: None,
            latency_ms: None,
            error: Some(format!("timed out after {}ms", timeout.as_millis())),
        },
    }
}

/// Check many proxies with at most `concurrency` in flight. Results come back
/// in completion order; use [`sort_results`] to rank them.
pub async fn check_all(
    proxies: Vec<Proxy>,
    target: Target,
    timeout: Duration,
    concurrency: usize,
) -> Vec<CheckResult> {
    let permits = Arc::new(Semaphore::new(concurrency.max(1)));
    let target = Arc::new(target);
    let mut tasks = JoinSet::new();

    for proxy in proxies {
        let permits = Arc::clone(&permits);
        let target = Arc::clone(&target);
        tasks.spawn(async move {
            // The semaphore is never closed, so acquiring cannot fail.
            let _permit = permits.acquire_owned().await.expect("semaphore closed");
            check(&proxy, &target, timeout).await
        });
    }

    let mut results = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(result) = joined {
            results.push(result);
        }
    }
    results
}

/// Working proxies first, fastest to slowest; then the failures by name.
pub fn sort_results(results: &mut [CheckResult]) {
    results.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then(a.latency_ms.cmp(&b.latency_ms))
            .then_with(|| a.proxy.cmp(&b.proxy))
    });
}

async fn probe(proxy: &Proxy, target: &Target) -> io::Result<u16> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    stream.set_nodelay(true).ok();

    let request = match proxy.scheme {
        Scheme::Http => http_proxy_request(target, proxy.auth.as_ref()),
        Scheme::Socks5 => {
            socks5_connect(&mut stream, target, proxy.auth.as_ref()).await?;
            direct_request(target)
        }
    };
    stream.write_all(request.as_bytes()).await?;
    read_status(&mut stream).await
}

fn http_proxy_request(target: &Target, auth: Option<&Credentials>) -> String {
    let mut request = format!(
        "GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: proxycheck/{version}\r\nConnection: close\r\n",
        host = target.host_header(),
        path = target.path,
        version = env!("CARGO_PKG_VERSION"),
    );
    if let Some(a) = auth {
        let token = base64(format!("{}:{}", a.username, a.password).as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    request
}

fn direct_request(target: &Target) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: proxycheck/{version}\r\nConnection: close\r\n\r\n",
        host = target.host_header(),
        path = target.path,
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// Read until the first line break and parse the HTTP status from it.
async fn read_status(stream: &mut TcpStream) -> io::Result<u16> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    while !buf.windows(2).any(|w| w == b"\r\n") {
        if buf.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response line too long",
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before a response",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let line_end = buf
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(buf.len());
    let line = String::from_utf8_lossy(&buf[..line_end]);
    parse_status_line(&line)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not an HTTP response"))
}

/// `HTTP/1.1 200 OK` -> `Some(200)`.
pub fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let code: u16 = parts.next()?.parse().ok()?;
    (100..600).contains(&code).then_some(code)
}

fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Perform a SOCKS5 handshake (RFC 1928) and, if asked for, username/password
/// authentication (RFC 1929), then CONNECT to the target.
async fn socks5_connect(
    stream: &mut TcpStream,
    target: &Target,
    auth: Option<&Credentials>,
) -> io::Result<()> {
    let methods: &[u8] = if auth.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut greeting = vec![0x05, methods.len() as u8];
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting).await?;

    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice[0] != 0x05 {
        return Err(protocol_error("not a SOCKS5 server"));
    }
    match choice[1] {
        0x00 => {}
        0x02 => {
            let creds = auth.ok_or_else(|| protocol_error("proxy requires authentication"))?;
            let (user, pass) = (creds.username.as_bytes(), creds.password.as_bytes());
            if user.len() > 255 || pass.len() > 255 {
                return Err(protocol_error("credentials longer than 255 bytes"));
            }
            let mut request = vec![0x01, user.len() as u8];
            request.extend_from_slice(user);
            request.push(pass.len() as u8);
            request.extend_from_slice(pass);
            stream.write_all(&request).await?;

            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await?;
            if reply[1] != 0x00 {
                return Err(protocol_error("authentication failed"));
            }
        }
        0xFF => return Err(protocol_error("no acceptable authentication method")),
        other => {
            return Err(protocol_error(format!(
                "unsupported auth method {other:#04x}"
            )))
        }
    }

    let host = target.host.as_bytes();
    if host.len() > 255 {
        return Err(protocol_error("target host longer than 255 bytes"));
    }
    let mut connect = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    connect.extend_from_slice(host);
    connect.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&connect).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(protocol_error("malformed SOCKS5 reply"));
    }
    if head[1] != 0x00 {
        return Err(protocol_error(socks5_reply_message(head[1])));
    }
    let address_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize
        }
        other => return Err(protocol_error(format!("unknown address type {other:#04x}"))),
    };
    let mut rest = vec![0u8; address_len + 2]; // bound address + port
    stream.read_exact(&mut rest).await?;
    Ok(())
}

fn socks5_reply_message(code: u8) -> String {
    match code {
        0x01 => "general SOCKS server failure".into(),
        0x02 => "connection not allowed by ruleset".into(),
        0x03 => "network unreachable".into(),
        0x04 => "host unreachable".into(),
        0x05 => "connection refused".into(),
        0x06 => "TTL expired".into(),
        0x07 => "command not supported".into(),
        0x08 => "address type not supported".into(),
        other => format!("SOCKS5 error {other:#04x}"),
    }
}

/// Standard base64 with padding (enough for `Proxy-Authorization`).
fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn parses_status_lines() {
        assert_eq!(parse_status_line("HTTP/1.1 200 OK"), Some(200));
        assert_eq!(
            parse_status_line("HTTP/1.0 407 Proxy Authentication Required"),
            Some(407)
        );
        assert_eq!(parse_status_line("HTTP/2 204"), Some(204));
        assert_eq!(parse_status_line("SSH-2.0-OpenSSH"), None);
        assert_eq!(parse_status_line("HTTP/1.1 abc"), None);
        assert_eq!(parse_status_line("HTTP/1.1 999"), None);
        assert_eq!(parse_status_line(""), None);
    }

    #[test]
    fn parses_targets() {
        let t = Target::parse("http://example.com/").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("example.com", 80, "/")
        );

        let t = Target::parse("http://example.com:8080/a/b?c=1").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("example.com", 8080, "/a/b?c=1")
        );

        let t = Target::parse("http://example.com").unwrap();
        assert_eq!(t.path, "/");

        let t = Target::parse("http://[::1]:3000/x").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 3000));
    }

    #[test]
    fn rejects_bad_targets() {
        assert!(Target::parse("https://example.com/").is_err());
        assert!(Target::parse("example.com").is_err());
        assert!(Target::parse("http:///path").is_err());
        assert!(Target::parse("http://h:notaport/").is_err());
    }

    #[test]
    fn host_header_omits_default_port() {
        assert_eq!(
            Target::parse("http://a.test/").unwrap().host_header(),
            "a.test"
        );
        assert_eq!(
            Target::parse("http://a.test:81/").unwrap().host_header(),
            "a.test:81"
        );
    }

    #[test]
    fn sorts_working_by_latency_then_failures() {
        let mk = |proxy: &str, ok: bool, latency: Option<u64>| CheckResult {
            proxy: proxy.into(),
            ok,
            status: None,
            latency_ms: latency,
            error: None,
        };
        let mut results = vec![
            mk("dead-b", false, None),
            mk("slow", true, Some(300)),
            mk("dead-a", false, None),
            mk("fast", true, Some(20)),
        ];
        sort_results(&mut results);
        let order: Vec<_> = results.iter().map(|r| r.proxy.as_str()).collect();
        assert_eq!(order, ["fast", "slow", "dead-a", "dead-b"]);
    }
}
