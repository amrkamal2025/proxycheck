use clap::{Parser, ValueEnum};
use proxycheck::{check_all, sort_results, CheckResult, Proxy, Target};
use std::collections::HashSet;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Format {
    /// Human-readable table of every proxy.
    Table,
    /// One JSON object per proxy, as an array.
    Json,
    /// Only the working proxies, one per line, fastest first.
    List,
}

/// Check a list of HTTP and SOCKS5 proxies and rank the working ones by latency.
///
/// Reads one proxy per line (host:port, http://host:port, socks5://user:pass@host:port)
/// from FILE, or from stdin when FILE is omitted or "-". Blank lines and lines
/// starting with # are ignored.
#[derive(Parser, Debug)]
#[command(name = "proxycheck", version)]
struct Cli {
    /// File with one proxy per line. Use "-" or omit for stdin.
    file: Option<PathBuf>,

    /// Plain-HTTP URL to request through each proxy.
    #[arg(short, long, default_value = "http://example.com/")]
    url: String,

    /// Give up on a proxy after this many milliseconds.
    #[arg(short, long, default_value_t = 5000)]
    timeout_ms: u64,

    /// Number of proxies checked at the same time.
    #[arg(short, long, default_value_t = 50)]
    concurrency: usize,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Table)]
    format: Format,
}

fn read_input(file: Option<&PathBuf>) -> std::io::Result<String> {
    let mut text = String::new();
    match file {
        Some(path) if path.as_os_str() != "-" => text = std::fs::read_to_string(path)?,
        _ => {
            std::io::stdin().read_to_string(&mut text)?;
        }
    }
    Ok(text)
}

/// Parse the proxy list, skipping duplicates and reporting bad lines on stderr.
fn parse_list(text: &str) -> Vec<Proxy> {
    let mut seen = HashSet::new();
    let mut proxies = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.parse::<Proxy>() {
            Ok(proxy) => {
                if seen.insert(proxy.to_string()) {
                    proxies.push(proxy);
                }
            }
            Err(err) => eprintln!("line {}: skipping {line:?}: {err}", number + 1),
        }
    }
    proxies
}

fn print_table(results: &[CheckResult], proxies: &[Proxy]) {
    // Show passwords as *** on screen; the result names carry the full form.
    let display = |result: &CheckResult| {
        proxies
            .iter()
            .find(|p| p.to_string() == result.proxy)
            .map(Proxy::redacted)
            .unwrap_or_else(|| result.proxy.clone())
    };
    let width = results
        .iter()
        .map(|r| display(r).len())
        .max()
        .unwrap_or(5)
        .max(5);

    println!("{:<5}  {:>8}  {:<width$}  DETAIL", "OK", "LATENCY", "PROXY");
    for result in results {
        let latency = result
            .latency_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| "-".to_string());
        let detail = match (&result.error, result.status) {
            (Some(err), _) => err.clone(),
            (None, Some(status)) => format!("HTTP {status}"),
            (None, None) => String::new(),
        };
        println!(
            "{:<5}  {:>8}  {:<width$}  {}",
            if result.ok { "yes" } else { "no" },
            latency,
            display(result),
            detail,
        );
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let target = match Target::parse(&cli.url) {
        Ok(target) => target,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let text = match read_input(cli.file.as_ref()) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("error: cannot read input: {err}");
            return ExitCode::from(2);
        }
    };

    let proxies = parse_list(&text);
    if proxies.is_empty() {
        eprintln!("error: no valid proxies in the input");
        return ExitCode::from(2);
    }

    let mut results = check_all(
        proxies.clone(),
        target,
        Duration::from_millis(cli.timeout_ms),
        cli.concurrency,
    )
    .await;
    sort_results(&mut results);

    let working = results.iter().filter(|r| r.ok).count();
    match cli.format {
        Format::Table => print_table(&results, &proxies),
        Format::Json => match serde_json::to_string_pretty(&results) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        },
        Format::List => {
            for result in results.iter().filter(|r| r.ok) {
                println!("{}", result.proxy);
            }
        }
    }
    eprintln!("{working}/{} proxies working", results.len());

    if working > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
