use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Socks5,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Socks5 => "socks5",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub auth: Option<Credentials>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    UnsupportedScheme(String),
    MissingHost,
    MissingPort,
    InvalidPort(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "empty proxy string"),
            ParseError::UnsupportedScheme(s) => write!(f, "unsupported scheme '{s}'"),
            ParseError::MissingHost => write!(f, "missing host"),
            ParseError::MissingPort => write!(f, "missing port"),
            ParseError::InvalidPort(p) => write!(f, "invalid port '{p}'"),
        }
    }
}

impl std::error::Error for ParseError {}

impl FromStr for Proxy {
    type Err = ParseError;

    /// Accepts `host:port`, `http://host:port`, `socks5://host:port` and any of
    /// them with `user:pass@` in front of the host. A bare `host:port` is HTTP.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let input = input.trim();
        if input.is_empty() {
            return Err(ParseError::Empty);
        }

        let (scheme, rest) = match input.split_once("://") {
            Some((scheme, rest)) => {
                let scheme = match scheme.to_ascii_lowercase().as_str() {
                    "http" => Scheme::Http,
                    "socks5" | "socks5h" => Scheme::Socks5,
                    other => return Err(ParseError::UnsupportedScheme(other.to_string())),
                };
                (scheme, rest)
            }
            None => (Scheme::Http, input),
        };
        let rest = rest.trim_end_matches('/');

        let (auth, host_port) = match rest.rsplit_once('@') {
            Some((credentials, host_port)) => {
                let (username, password) = credentials.split_once(':').unwrap_or((credentials, ""));
                let auth = Credentials {
                    username: username.to_string(),
                    password: password.to_string(),
                };
                (Some(auth), host_port)
            }
            None => (None, rest),
        };

        let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
            let (host, after) = bracketed.split_once(']').ok_or(ParseError::MissingHost)?;
            let port = after.strip_prefix(':').ok_or(ParseError::MissingPort)?;
            (host, port)
        } else {
            host_port.rsplit_once(':').ok_or(ParseError::MissingPort)?
        };

        if host.is_empty() {
            return Err(ParseError::MissingHost);
        }
        let port = match port.parse::<u16>() {
            Ok(p) if p != 0 => p,
            _ => return Err(ParseError::InvalidPort(port.to_string())),
        };

        Ok(Proxy {
            scheme,
            host: host.to_string(),
            port,
            auth,
        })
    }
}

impl Proxy {
    fn host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Like `Display`, but with the password hidden. Use this for anything
    /// meant to be read on screen.
    pub fn redacted(&self) -> String {
        match &self.auth {
            Some(a) => format!(
                "{}://{}:***@{}",
                self.scheme.as_str(),
                a.username,
                self.host_port()
            ),
            None => self.to_string(),
        }
    }
}

impl fmt::Display for Proxy {
    /// The full form, credentials included, so it can be parsed back.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.auth {
            Some(a) => write!(
                f,
                "{}://{}:{}@{}",
                self.scheme.as_str(),
                a.username,
                a.password,
                self.host_port()
            ),
            None => write!(f, "{}://{}", self.scheme.as_str(), self.host_port()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Proxy, ParseError> {
        s.parse()
    }

    #[test]
    fn bare_host_port_is_http() {
        let p = parse("1.2.3.4:8080").unwrap();
        assert_eq!(p.scheme, Scheme::Http);
        assert_eq!(p.host, "1.2.3.4");
        assert_eq!(p.port, 8080);
        assert_eq!(p.auth, None);
    }

    #[test]
    fn parses_schemes_case_insensitively() {
        assert_eq!(parse("HTTP://a:1").unwrap().scheme, Scheme::Http);
        assert_eq!(parse("socks5://a:1").unwrap().scheme, Scheme::Socks5);
        assert_eq!(parse("socks5h://a:1").unwrap().scheme, Scheme::Socks5);
    }

    #[test]
    fn parses_credentials() {
        let p = parse("socks5://user:p@ss:word@proxy.example:1080").unwrap();
        assert_eq!(p.host, "proxy.example");
        let auth = p.auth.unwrap();
        assert_eq!(auth.username, "user");
        assert_eq!(auth.password, "p@ss:word");
    }

    #[test]
    fn username_without_password() {
        let auth = parse("http://bob@h:1").unwrap().auth.unwrap();
        assert_eq!(
            (auth.username.as_str(), auth.password.as_str()),
            ("bob", "")
        );
    }

    #[test]
    fn parses_ipv6() {
        let p = parse("socks5://[::1]:9050").unwrap();
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, 9050);
        assert_eq!(p.to_string(), "socks5://[::1]:9050");
    }

    #[test]
    fn tolerates_whitespace_and_trailing_slash() {
        assert_eq!(parse("  http://h:80/  ").unwrap().port, 80);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(parse("   "), Err(ParseError::Empty));
        assert_eq!(
            parse("ftp://h:21"),
            Err(ParseError::UnsupportedScheme("ftp".into()))
        );
        assert_eq!(parse("hostonly"), Err(ParseError::MissingPort));
        assert_eq!(parse(":8080"), Err(ParseError::MissingHost));
        assert_eq!(parse("h:abc"), Err(ParseError::InvalidPort("abc".into())));
        assert_eq!(parse("h:0"), Err(ParseError::InvalidPort("0".into())));
        assert_eq!(
            parse("h:70000"),
            Err(ParseError::InvalidPort("70000".into()))
        );
    }

    #[test]
    fn display_round_trips_and_redacts() {
        let p = parse("socks5://u:secret@h:1080").unwrap();
        assert_eq!(parse(&p.to_string()).unwrap(), p);
        assert_eq!(p.redacted(), "socks5://u:***@h:1080");
        assert!(!p.redacted().contains("secret"));
    }
}
