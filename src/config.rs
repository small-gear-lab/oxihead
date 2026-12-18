use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Explicit proxy (HTTP proxy with CONNECT) listen address.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Transparent TLS listener: accepts redirected TCP 443 and reads the host from the SNI.
    pub listen_tls: Option<SocketAddr>,
    /// Transparent QUIC (HTTP/3) listener: accepts redirected UDP 443.
    pub listen_quic: Option<SocketAddr>,
    /// Where the local CA is kept. Default: `$XDG_DATA_HOME/hdr-proxy` or `~/.local/share/hdr-proxy`.
    pub ca_dir: Option<PathBuf>,
    /// The domains the CA may sign for (`example.com` stands for itself and its subdomains). They go into the
    /// certificate of the CA as name constraints: its key cannot sign for anything else that a verifier
    /// accepts. Hosts outside them are not decrypted, the proxy tunnels them as they are. Empty: no limit.
    /// Changing it needs a new CA: `hdr-proxy --new-ca`.
    #[serde(default)]
    pub ca_domains: Vec<String>,
    /// Remove `Alt-Svc` from responses, so that clients do not try to reach the origin over QUIC by themselves.
    #[serde(default)]
    pub strip_alt_svc: bool,
    /// Hosts that are never intercepted (CONNECT is tunnelled as it is, QUIC handshakes are refused).
    #[serde(default)]
    pub bypass: Vec<String>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<RuleConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    /// Which hosts the rule is for: `example.com` (exact), `*.example.com` (any subdomain), `*`
    /// (everything), or a regular expression between slashes, which has to match the whole host.
    /// A rule has either `domain` or `url`.
    pub domain: Option<String>,
    /// Which URLs the rule is for: a regular expression that has to match the whole URL, such as
    /// `^https?://example[.]com/app/.*$`. The scheme and the host are lowercased, a default port is dropped,
    /// the path and the query are kept as they are (the case counts there). It sees the URL inside the
    /// tunnel, so it cannot be used in `bypass`.
    pub url: Option<String>,
    /// Replace the header (or add it when it is absent).
    #[serde(default)]
    pub set: BTreeMap<String, String>,
    /// Append another value, keeping the existing ones.
    #[serde(default)]
    pub add: BTreeMap<String, String>,
    /// Remove the headers.
    #[serde(default)]
    pub remove: Vec<String>,
}

fn default_listen() -> SocketAddr {
    // Not 8080 and the like: other tools use them. This one is outside the ephemeral range of Linux too.
    SocketAddr::from(([127, 0, 0, 1], 29187))
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read the config {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("cannot parse the config {}", path.display()))
    }

    pub fn ca_dir(&self) -> Result<PathBuf> {
        match &self.ca_dir {
            Some(dir) => expand_tilde(dir),
            None => default_ca_dir(),
        }
    }
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

fn expand_tilde(path: &Path) -> Result<PathBuf> {
    match path.strip_prefix("~") {
        Ok(rest) => Ok(home()?.join(rest)),
        Err(_) => Ok(path.to_path_buf()),
    }
}

pub fn default_config_path() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => home()?.join(".config"),
    };
    Ok(base.join("hdr-proxy").join("config.toml"))
}

pub fn default_ca_dir() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_DATA_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => home()?.join(".local").join("share"),
    };
    Ok(base.join("hdr-proxy"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_example() {
        let text = r#"
            listen = "127.0.0.1:9000"
            listen_quic = "127.0.0.1:9443"
            bypass = ["*.bank.example"]

            [[rule]]
            domain = "*.example.com"
            set = { "X-Debug" = "1" }
            remove = ["Cookie"]
        "#;
        let config: Config = toml::from_str(text).unwrap();
        assert_eq!(config.listen.port(), 9000);
        assert_eq!(config.listen_tls, None);
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].set["X-Debug"], "1");
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(toml::from_str::<Config>("listn = \"127.0.0.1:1\"").is_err());
    }
}
