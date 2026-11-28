//! End-to-end tests against mock proxies listening on localhost.

use proxycheck::{check, check_all, sort_results, Proxy, Target};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(2);

fn target() -> Target {
    Target::parse("http://example.test/ping?x=1").unwrap()
}

async fn listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Read bytes until the blank line that ends an HTTP request head.
async fn read_head(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// An HTTP proxy that records each request head and answers with `status`.
async fn mock_http_proxy(status: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let (listener, port) = listener().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                log.lock().unwrap().push(head);
                let reply = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

/// A SOCKS5 server that optionally demands user/pass, records the CONNECT
/// destination, then answers the tunnelled HTTP request with a 200.
async fn mock_socks5(
    required: Option<(&'static str, &'static str)>,
) -> (u16, Arc<Mutex<Vec<(String, u16, String)>>>) {
    let (listener, port) = listener().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                stream.read_exact(&mut head).await.unwrap();
                let mut methods = vec![0u8; head[1] as usize];
                stream.read_exact(&mut methods).await.unwrap();

                match required {
                    None => stream.write_all(&[5, 0]).await.unwrap(),
                    Some((user, pass)) => {
                        if !methods.contains(&2) {
                            stream.write_all(&[5, 0xFF]).await.unwrap();
                            return;
                        }
                        stream.write_all(&[5, 2]).await.unwrap();
                        let mut ver_len = [0u8; 2];
                        stream.read_exact(&mut ver_len).await.unwrap();
                        let mut u = vec![0u8; ver_len[1] as usize];
                        stream.read_exact(&mut u).await.unwrap();
                        let mut plen = [0u8; 1];
                        stream.read_exact(&mut plen).await.unwrap();
                        let mut p = vec![0u8; plen[0] as usize];
                        stream.read_exact(&mut p).await.unwrap();
                        let good = u == user.as_bytes() && p == pass.as_bytes();
                        stream
                            .write_all(&[1, if good { 0 } else { 1 }])
                            .await
                            .unwrap();
                        if !good {
                            return;
                        }
                    }
                }

                let mut req = [0u8; 5];
                stream.read_exact(&mut req).await.unwrap(); // ver cmd rsv atyp len
                assert_eq!(&req[..4], &[5, 1, 0, 3]);
                let mut host = vec![0u8; req[4] as usize];
                stream.read_exact(&mut host).await.unwrap();
                let mut port = [0u8; 2];
                stream.read_exact(&mut port).await.unwrap();
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90])
                    .await
                    .unwrap();

                let request = read_head(&mut stream).await;
                log.lock().unwrap().push((
                    String::from_utf8(host).unwrap(),
                    u16::from_be_bytes(port),
                    request,
                ));
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    (port, seen)
}

#[tokio::test]
async fn http_proxy_succeeds_and_receives_an_absolute_uri_request() {
    let (port, seen) = mock_http_proxy("200 OK").await;
    let proxy: Proxy = format!("127.0.0.1:{port}").parse().unwrap();

    let result = check(&proxy, &target(), TIMEOUT).await;

    assert!(result.ok, "{result:?}");
    assert_eq!(result.status, Some(200));
    assert!(result.latency_ms.is_some());

    let heads = seen.lock().unwrap();
    assert_eq!(heads.len(), 1);
    assert!(
        heads[0].starts_with("GET http://example.test/ping?x=1 HTTP/1.1\r\n"),
        "{}",
        heads[0]
    );
    assert!(heads[0].contains("Host: example.test\r\n"));
    assert!(!heads[0].contains("Proxy-Authorization"));
}

#[tokio::test]
async fn http_proxy_credentials_are_sent_as_basic_auth() {
    let (port, seen) = mock_http_proxy("200 OK").await;
    let proxy: Proxy = format!("http://user:pass@127.0.0.1:{port}")
        .parse()
        .unwrap();

    assert!(check(&proxy, &target(), TIMEOUT).await.ok);
    assert!(seen.lock().unwrap()[0].contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
}

#[tokio::test]
async fn redirects_count_as_working_but_errors_do_not() {
    let (redirect, _) = mock_http_proxy("302 Found").await;
    let proxy: Proxy = format!("127.0.0.1:{redirect}").parse().unwrap();
    assert!(check(&proxy, &target(), TIMEOUT).await.ok);

    let (denied, _) = mock_http_proxy("407 Proxy Authentication Required").await;
    let proxy: Proxy = format!("127.0.0.1:{denied}").parse().unwrap();
    let result = check(&proxy, &target(), TIMEOUT).await;
    assert!(!result.ok);
    assert_eq!(result.status, Some(407));
    assert_eq!(result.error.as_deref(), Some("unexpected status 407"));
}

#[tokio::test]
async fn closed_port_is_reported_as_an_error() {
    let (listener, port) = listener().await;
    drop(listener);
    let proxy: Proxy = format!("127.0.0.1:{port}").parse().unwrap();

    let result = check(&proxy, &target(), TIMEOUT).await;
    assert!(!result.ok);
    assert_eq!(result.status, None);
    assert!(result.error.is_some());
}

#[tokio::test]
async fn silent_proxy_times_out() {
    let (listener, port) = listener().await;
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream); // accept, then say nothing
        }
    });
    let proxy: Proxy = format!("127.0.0.1:{port}").parse().unwrap();

    let result = check(&proxy, &target(), Duration::from_millis(150)).await;
    assert!(!result.ok);
    assert_eq!(result.error.as_deref(), Some("timed out after 150ms"));
}

#[tokio::test]
async fn non_http_garbage_is_rejected() {
    let (listener, port) = listener().await;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
        }
    });
    let proxy: Proxy = format!("127.0.0.1:{port}").parse().unwrap();

    let result = check(&proxy, &target(), TIMEOUT).await;
    assert!(!result.ok);
    assert_eq!(result.error.as_deref(), Some("not an HTTP response"));
}

#[tokio::test]
async fn socks5_without_auth_tunnels_to_the_target() {
    let (port, seen) = mock_socks5(None).await;
    let proxy: Proxy = format!("socks5://127.0.0.1:{port}").parse().unwrap();

    let result = check(&proxy, &target(), TIMEOUT).await;

    assert!(result.ok, "{result:?}");
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].0, "example.test");
    assert_eq!(seen[0].1, 80);
    assert!(
        seen[0].2.starts_with("GET /ping?x=1 HTTP/1.1\r\n"),
        "{}",
        seen[0].2
    );
}

#[tokio::test]
async fn socks5_with_correct_credentials_works() {
    let (port, _) = mock_socks5(Some(("alice", "wonder"))).await;
    let proxy: Proxy = format!("socks5://alice:wonder@127.0.0.1:{port}")
        .parse()
        .unwrap();
    assert!(check(&proxy, &target(), TIMEOUT).await.ok);
}

#[tokio::test]
async fn socks5_with_wrong_or_missing_credentials_fails() {
    let (port, _) = mock_socks5(Some(("alice", "wonder"))).await;

    let wrong: Proxy = format!("socks5://alice:nope@127.0.0.1:{port}")
        .parse()
        .unwrap();
    let result = check(&wrong, &target(), TIMEOUT).await;
    assert!(!result.ok);
    assert_eq!(result.error.as_deref(), Some("authentication failed"));

    let missing: Proxy = format!("socks5://127.0.0.1:{port}").parse().unwrap();
    let result = check(&missing, &target(), TIMEOUT).await;
    assert!(!result.ok);
    assert_eq!(
        result.error.as_deref(),
        Some("no acceptable authentication method")
    );
}

#[tokio::test]
async fn socks5_reply_errors_are_explained() {
    let (listener, port) = listener().await;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 3];
                stream.read_exact(&mut buf).await.unwrap();
                stream.write_all(&[5, 0]).await.unwrap();
                let mut req = [0u8; 64];
                let _ = stream.read(&mut req).await;
                let _ = stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                // refused
            });
        }
    });
    let proxy: Proxy = format!("socks5://127.0.0.1:{port}").parse().unwrap();
    let result = check(&proxy, &target(), TIMEOUT).await;
    assert_eq!(result.error.as_deref(), Some("connection refused"));
}

#[tokio::test]
async fn check_all_ranks_working_proxies_first() {
    let (good, _) = mock_http_proxy("200 OK").await;
    let (bad, _) = mock_http_proxy("503 Service Unavailable").await;
    let (closed_listener, closed) = listener().await;
    drop(closed_listener);

    let proxies: Vec<Proxy> = [good, bad, closed]
        .iter()
        .map(|port| format!("127.0.0.1:{port}").parse().unwrap())
        .collect();

    let mut results = check_all(proxies, target(), TIMEOUT, 2).await;
    sort_results(&mut results);

    assert_eq!(results.len(), 3);
    assert!(results[0].ok);
    assert!(results[0].proxy.ends_with(&good.to_string()));
    assert!(results[1..].iter().all(|r| !r.ok));
}
