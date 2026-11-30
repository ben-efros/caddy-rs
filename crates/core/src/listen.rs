//! Caddy listen-address parsing.
//!
//! Caddy listen addresses use the form `[network/]address`, where the network defaults to `tcp`.
//! Examples: `":443"`, `"localhost:2019"`, `"[::1]:443"`, `"tcp/0.0.0.0:8080"`,
//! `"udp/:443"`, `"unix//run/caddy.sock"` (the path is `/run/caddy.sock`).

use std::fmt;
use std::net::SocketAddr;

use crate::error::{Error, Result};

/// Network of a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// TCP (the default).
    Tcp,
    /// UDP, used by HTTP/3.
    Udp,
    /// Unix domain socket.
    Unix,
}

impl Network {
    /// The configuration spelling of this network.
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
            Network::Unix => "unix",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A parsed Caddy listen address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenAddr {
    /// Transport network.
    pub network: Network,
    /// Address portion: `host:port` for TCP/UDP, filesystem path for Unix.
    pub address: String,
    /// Explicit Unix socket mode suffix, if present.
    pub unix_mode: Option<u32>,
}

impl ListenAddr {
    /// Parse a Caddy listen-address string.
    pub fn parse(input: &str) -> std::result::Result<Self, String> {
        let (network, address) = match input.split_once('/') {
            Some((prefix, rest)) if matches!(prefix, "tcp" | "udp" | "unix") => match prefix {
                "tcp" => (Network::Tcp, rest),
                "udp" => (Network::Udp, rest),
                _ => (Network::Unix, rest),
            },
            _ => (Network::Tcp, input),
        };

        if address.trim().is_empty() {
            return Err("address is empty".to_string());
        }

        match network {
            Network::Unix => {
                let (path, explicit_mode) = if let Some((path, mode)) = address.split_once('|') {
                    if path.is_empty() {
                        return Err("unix socket mode suffix has an empty path".to_string());
                    }
                    if mode.is_empty() {
                        return Err("unix socket mode suffix is empty".to_string());
                    }
                    if !mode.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
                        return Err(format!(
                            "unsupported Unix socket mode suffix `|{mode}`; expected an octal mode"
                        ));
                    }
                    let mode = u32::from_str_radix(mode, 8).map_err(|_| {
                        format!(
                            "unsupported Unix socket mode suffix `|{mode}`; expected an octal mode"
                        )
                    })?;
                    if mode & 0o200 == 0 {
                        return Err(format!(
                            "unsupported Unix socket mode suffix `|{mode:o}`; owner write permission `-w-` is required"
                        ));
                    }
                    (path, Some(mode))
                } else {
                    (address, None)
                };
                if !path.starts_with('/') {
                    return Err("unix socket path must be absolute".to_string());
                }
                Ok(Self {
                    network,
                    address: path.to_string(),
                    unix_mode: explicit_mode,
                })
            }
            Network::Tcp | Network::Udp => {
                parse_host_port(address)?;
                Ok(Self {
                    network,
                    address: address.to_string(),
                    unix_mode: None,
                })
            }
        }
    }

    /// Parse a listen address, producing a located [`Error`].
    pub fn parse_at(input: &str, path: impl Into<String>) -> Result<Self> {
        Self::parse(input).map_err(|reason| Error::InvalidListen {
            value: input.to_string(),
            path: path.into(),
            reason,
        })
    }

    /// The host portion of a TCP/UDP address (`""` for a wildcard bind).
    pub fn host(&self) -> &str {
        match self.network {
            Network::Unix => "",
            _ => split_host_port(&self.address)
                .map(|(host, _)| host)
                .unwrap_or(""),
        }
    }

    /// The port portion of a TCP/UDP address.
    pub fn port(&self) -> Option<u16> {
        match self.network {
            Network::Unix => None,
            _ => split_host_port(&self.address).and_then(|(_, port)| port.parse().ok()),
        }
    }

    /// Resolve a concrete socket address when the host is an IP literal or empty (wildcard).
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        let (host, port) = split_host_port(&self.address)?;
        let port: u16 = port.parse().ok()?;
        if host.is_empty() {
            return Some(SocketAddr::from(([0, 0, 0, 0], port)));
        }
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let ip: std::net::IpAddr = host.parse().ok()?;
        Some(SocketAddr::new(ip, port))
    }

    /// Whether this listener uses TLS by convention (port 443).
    pub fn looks_https(&self) -> bool {
        self.port() == Some(443)
    }
}

fn parse_host_port(address: &str) -> std::result::Result<(), String> {
    let (_, port) = split_host_port(address).ok_or_else(|| {
        "expected `host:port` (IPv6 literals must be bracketed, e.g. `[::1]:443`)".to_string()
    })?;
    match port.parse::<u16>() {
        Ok(_) => Ok(()),
        Err(_) => Err(format!("port `{port}` is not a valid u16")),
    }
}

fn split_host_port(address: &str) -> Option<(&str, &str)> {
    if let Some(rest) = address.strip_prefix('[') {
        // INFEASIBLE: `end` is the byte offset of `]` inside `rest`, which is `address` minus the
        // stripped `[`, so `end + 2 <= address.len()` and both slices below stay in bounds.
        let end = rest.find(']')?;
        let host = &address[..end + 2];
        let port = address[end + 2..].strip_prefix(':')?;
        return Some((host, port));
    }
    let (host, port) = address.rsplit_once(':')?;
    if port.is_empty() {
        return None;
    }
    Some((host, port))
}

impl fmt::Display for ListenAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.network {
            Network::Tcp => f.write_str(&self.address),
            Network::Udp => write!(f, "{}/{}", self.network, self.address),
            Network::Unix => match self.unix_mode {
                Some(mode) => write!(f, "unix/{}|{mode:04o}", self.address),
                None => write!(f, "unix/{}", self.address),
            },
        }
    }
}

/// Normalize a Unix filesystem socket path for collision checks and binding.
///
/// This lexically removes `.`/`..`, canonicalizes an existing parent directory (including symlinks),
/// and deliberately does not canonicalize the final socket name, which need not exist yet.
pub fn normalized_unix_socket_path(path: &str) -> String {
    use std::path::{Component, Path, PathBuf};

    let path = Path::new(path);
    let components: Vec<Component<'_>> = path.components().collect();
    let mut resolved = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::RootDir => resolved.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                let candidate = resolved.join(name);
                let is_final_name = index + 1 == components.len();
                resolved = if is_final_name {
                    candidate
                } else {
                    std::fs::canonicalize(&candidate).unwrap_or(candidate)
                };
            }
        }
    }

    resolved.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_caddy_spellings() {
        let cases = [
            (":443", Network::Tcp, ":443"),
            ("localhost:2019", Network::Tcp, "localhost:2019"),
            ("[::1]:443", Network::Tcp, "[::1]:443"),
            ("tcp/0.0.0.0:8080", Network::Tcp, "0.0.0.0:8080"),
            ("udp/:443", Network::Udp, ":443"),
            ("unix//run/caddy.sock", Network::Unix, "/run/caddy.sock"),
        ];
        for (input, network, address) in cases {
            let parsed = ListenAddr::parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(parsed.network, network, "network for {input}");
            assert_eq!(parsed.address, address, "address for {input}");
        }
    }

    #[test]
    fn rejects_malformed_addresses_with_named_input() {
        for input in ["", "localhost", "tcp/", "unix/relative.sock", "[::1]"] {
            let err = ListenAddr::parse(input).expect_err(input);
            assert!(!err.is_empty(), "reason for {input}");
        }
    }

    #[test]
    fn parses_unix_socket_modes_and_rejects_malformed_suffixes() {
        let owner_write = ListenAddr::parse("unix//run/admin.sock|0200").unwrap();
        assert_eq!(owner_write.address, "/run/admin.sock");
        assert_eq!(owner_write.unix_mode, Some(0o200));

        let owner_rw = ListenAddr::parse("unix//run/admin.sock|0600").unwrap();
        assert_eq!(owner_rw.address, "/run/admin.sock");
        assert_eq!(owner_rw.unix_mode, Some(0o600));

        for input in [
            "unix//run/admin.sock|",
            "unix//run/admin.sock|abc",
            "unix//run/admin.sock|0888",
            "unix//run/admin.sock|1000",
            "unix//run/admin.sock|0400",
            "unix//run/admin.sock|0100",
            "unix//run/admin.sock|0522",
            "unix//run/admin.sock|0600|0700",
        ] {
            let err = ListenAddr::parse(input).expect_err(input);
            assert!(err.contains("mode suffix"), "{input}: {err}");
        }
    }

    #[test]
    fn extracts_host_and_port() {
        let addr = ListenAddr::parse("[::1]:8443").unwrap();
        assert_eq!(addr.host(), "[::1]");
        assert_eq!(addr.port(), Some(8443));
        assert_eq!(addr.socket_addr(), Some("[::1]:8443".parse().unwrap()));
    }

    /// Display impl for Unix addresses includes the network prefix for round-trip fidelity.
    #[test]
    fn displays_unix_address_with_network_prefix() {
        let addr = ListenAddr::parse("unix//run/caddy.sock").unwrap();
        assert_eq!(addr.to_string(), "unix//run/caddy.sock");
    }

    #[cfg(unix)]
    #[test]
    fn normalizes_dot_and_symlink_parent_unix_paths() {
        use std::os::unix::fs::symlink;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("caddy-rs-listen-{nanos}"));
        std::fs::create_dir(&directory).expect("create temp directory");
        let real = directory.join("real");
        std::fs::create_dir(&real).expect("create real directory");
        let alias = directory.join("alias");
        symlink(&real, &alias).expect("create parent symlink");

        let direct = normalized_unix_socket_path(&real.join("app.sock").display().to_string());
        let aliased = normalized_unix_socket_path(&alias.join("./app.sock").display().to_string());
        assert_eq!(
            direct, aliased,
            "dot and symlink-parent aliases must collide"
        );
        std::fs::remove_dir_all(directory).expect("cleanup temp directory");
    }

    #[cfg(unix)]
    #[test]
    fn resolves_dot_dot_after_a_symlink_in_posix_order() {
        use std::os::unix::fs::symlink;

        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("caddy-rs-listen-posix-{nanos}"));
        std::fs::create_dir(&directory).expect("create temp directory");
        let _cleanup = Cleanup(directory.clone());
        let real = directory.join("real");
        let nested = real.join("nested");
        std::fs::create_dir_all(&nested).expect("create real nested directory");
        let link = directory.join("link");
        symlink(&nested, &link).expect("create symlink");

        let aliased =
            normalized_unix_socket_path(&link.join("..").join("app.sock").display().to_string());
        let direct = normalized_unix_socket_path(&real.join("app.sock").display().to_string());
        assert_eq!(
            aliased, direct,
            "POSIX resolves link before `..`, so {link:?}/../app.sock is {direct:?}"
        );
    }
}
