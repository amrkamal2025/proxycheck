# proxycheck

A fast, dependency-light proxy checker for HTTP and SOCKS5 lists. Feed it a
file of proxies and it tells you which ones work and how quickly they answer.

- **HTTP and SOCKS5**, with username/password auth for both.
- **Hundreds of checks at once** on a single `tokio` runtime.
- **No HTTP client library.** The proxy handshakes (RFC 1928 and RFC 1929 for
  SOCKS5, absolute-URI requests for HTTP) are written directly against TCP
  sockets, so the binary stays small and builds quickly.
- **Pipe-friendly output**: a table for people, JSON for scripts, and a plain
  list of working proxies for tools that want one proxy per line.

## Install

```sh
cargo install --git https://github.com/amrkamal2025/proxycheck
```

Or build from a checkout:

```sh
cargo build --release
./target/release/proxycheck --help
```

## Usage

```sh
proxycheck proxies.txt                 # table of every proxy, fastest first
proxycheck proxies.txt -f list > ok.txt # only the working ones, one per line
cat proxies.txt | proxycheck -f json   # machine-readable
proxycheck proxies.txt -c 200 -t 3000  # 200 at a time, 3 second timeout
proxycheck proxies.txt -u http://example.com:8080/health
```

```
OK     LATENCY  PROXY                           DETAIL
yes       42ms  http://203.0.113.7:8080         HTTP 200
yes      118ms  socks5://u:***@198.51.100.4:1080  HTTP 200
no            -  http://192.0.2.9:3128           timed out after 5000ms
2/3 proxies working
```

### Input format

One proxy per line. Blank lines and lines starting with `#` are ignored, and
duplicates are dropped.

```
1.2.3.4:8080                        # a bare host:port is treated as HTTP
http://5.6.7.8:3128
socks5://user:pass@9.9.9.9:1080
socks5://[2001:db8::1]:1080
```

### Options

| Flag                | Default               | Description                                    |
| ------------------- | --------------------- | ---------------------------------------------- |
| `-u, --url`         | `http://example.com/` | Plain-HTTP URL requested through each proxy.   |
| `-t, --timeout-ms`  | `5000`                | Give up on a proxy after this long.            |
| `-c, --concurrency` | `50`                  | Proxies checked at the same time.              |
| `-f, --format`      | `table`               | `table`, `json` or `list`.                     |

A proxy counts as working when the target answers with a 2xx or 3xx status.
Latency covers connecting to the proxy through to the first response line.

### Exit codes

| Code | Meaning                                              |
| ---- | ---------------------------------------------------- |
| `0`  | At least one proxy works.                            |
| `1`  | None of the proxies work.                            |
| `2`  | Bad input: unreadable file, no valid lines, bad URL. |

### Credentials

The table masks passwords (`user:***@host`). The `json` and `list` formats print
the full `scheme://user:pass@host:port` form so the output can be fed straight
back into other tools, so treat that output as sensitive.

## Limits

- The target must be plain `http://`. HTTPS targets would need a `CONNECT`
  tunnel plus TLS, which this tool deliberately does not do.
- It checks that a proxy relays a request, not whether it is anonymous or
  what country it exits from.

## Library

The checking logic is a library as well:

```rust
use proxycheck::{check, Proxy, Target};
use std::time::Duration;

#[tokio::main]
async fn main() {
    let proxy: Proxy = "socks5://127.0.0.1:9050".parse().unwrap();
    let target = Target::parse("http://example.com/").unwrap();
    let result = check(&proxy, &target, Duration::from_secs(5)).await;
    println!("{result:?}");
}
```

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The end-to-end tests start mock HTTP and SOCKS5 proxies on localhost, so they
need no network access.

## License

MIT, by Kimo.
