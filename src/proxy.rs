use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use anyhow::Result;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response, StatusCode, Uri, Version,
    body::Incoming,
    header::{CONNECTION, HeaderMap, HeaderName, UPGRADE},
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use rustls::{ClientConfig, RootCertStore};
use tracing::{debug, warn};

use crate::{
    ca::{Ca, provider},
    config::Config,
    rules::{Patterns, Rules},
};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

pub fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|never: Infallible| -> BoxError { match never {} })
        .boxed_unsync()
}

pub fn empty() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never: Infallible| -> BoxError { match never {} })
        .boxed_unsync()
}

pub fn from_incoming(body: Incoming) -> Body {
    body.map_err(|error| -> BoxError { Box::new(error) })
        .boxed_unsync()
}

pub fn error_response(status: StatusCode, message: impl Into<String>) -> Response<Body> {
    let mut response = Response::new(full(message.into()));
    *response.status_mut() = status;
    response
}

/// Everything the listeners share.
pub struct State {
    pub ca: Arc<Ca>,
    pub bypass: Arc<Patterns>,
    rules: Rules,
    /// The PAC file for browsers, or why there is none.
    pac: Result<String, String>,
    strip_alt_svc: bool,
    client: Client<HttpsConnector<HttpConnector>, Body>,
}

impl State {
    pub fn new(config: &Config, ca: Arc<Ca>) -> Result<Self> {
        let tls = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store())
            .with_no_client_auth();
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let rules = Rules::from_config(&config.rules)?;
        // Not being able to make the PAC file is not fatal: the proxy works without it.
        let pac = rules
            .pac(&proxy_address(config.listen))
            .map_err(|error| format!("{error:#}"));
        if let Err(reason) = &pac {
            warn!("no PAC file will be served: {reason}");
        }
        Ok(State {
            ca,
            bypass: Arc::new(Patterns::parse(&config.bypass)?),
            rules,
            pac,
            strip_alt_svc: config.strip_alt_svc,
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    /// The PAC file served at `/proxy.pac`, or the reason there is none.
    pub fn pac(&self) -> &Result<String, String> {
        &self.pac
    }

    /// Sends the request upstream (its URI must be absolute) after applying the header rules.
    pub async fn forward(&self, mut request: Request<Body>) -> Response<Body> {
        let Some(host) = request.uri().host().map(str::to_owned) else {
            return error_response(StatusCode::BAD_REQUEST, "an absolute URI is required\n");
        };
        if request.headers().contains_key(UPGRADE) {
            return error_response(
                StatusCode::NOT_IMPLEMENTED,
                "Upgrade (WebSocket) is not supported through hdr-proxy: add the host to `bypass`\n",
            );
        }

        strip_hop_by_hop(request.headers_mut());
        let url = match_url(request.uri());
        if self.rules.apply(&host, &url, request.headers_mut()) {
            debug!("rewrote the headers for {host}");
        }
        // Whatever the client spoke (h2, h3), the upstream connection decides its own version.
        *request.version_mut() = Version::HTTP_11;

        let method = request.method().clone();
        let uri = request.uri().clone();
        match self.client.request(request).await {
            Ok(response) => {
                let (mut parts, body) = response.into_parts();
                strip_hop_by_hop(&mut parts.headers);
                if self.strip_alt_svc {
                    parts.headers.remove("alt-svc");
                }
                Response::from_parts(parts, from_incoming(body))
            }
            Err(error) => {
                warn!("{method} {uri}: {error}");
                error_response(
                    StatusCode::BAD_GATEWAY,
                    format!("upstream error: {error}\n"),
                )
            }
        }
    }
}

/// Where a browser reaches the proxy: a wildcard address is not one, so it becomes the loopback.
fn proxy_address(listen: SocketAddr) -> String {
    match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => format!("127.0.0.1:{}", listen.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => format!("[::1]:{}", listen.port()),
        _ => listen.to_string(),
    }
}

fn root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for error in &native.errors {
        warn!("system certificates: {error}");
    }
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        warn!("no system certificates were usable: using the bundled roots");
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    roots
}

/// Removes the connection-specific headers (RFC 9110, section 7.6.1): they must not cross a proxy.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect();
    for name in listed {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

/// The URL the `url` rules are matched against: the scheme and the host lowercased, the default port
/// dropped, the path and the query as they are. (The fragment never reaches a server.)
pub fn match_url(uri: &Uri) -> String {
    let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
    let host = uri.host().unwrap_or("").to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = uri
        .port_u16()
        .filter(|port| *port != default_port)
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    format!("{scheme}://{host}{port}{path}")
}

/// The absolute URI of a request that arrived inside a tunnel (or an HTTP/3 connection) to `host:port`.
pub fn build_uri(host: &str, port: u16, original: &Uri) -> Result<Uri> {
    let path = original.path_and_query().map_or("/", |path| path.as_str());
    let host = host.trim_matches(['[', ']']);
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let authority = if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    };
    Ok(format!("https://{authority}{path}").parse()?)
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;

    #[test]
    fn strips_hop_by_hop_headers_and_the_ones_listed_in_connection() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "connection",
            HeaderValue::from_static("keep-alive, x-private"),
        );
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("x-private", HeaderValue::from_static("1"));
        headers.insert("x-kept", HeaderValue::from_static("2"));
        headers.insert("te", HeaderValue::from_static("trailers"));
        strip_hop_by_hop(&mut headers);
        assert!(!headers.contains_key("connection"));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("x-private"));
        assert_eq!(headers["x-kept"], "2");
        assert_eq!(headers["te"], "trailers", "te: trailers is needed by gRPC");
    }

    #[test]
    fn the_pac_names_an_address_a_browser_can_reach() {
        let address = |text: &str| proxy_address(text.parse().unwrap());
        assert_eq!(address("127.0.0.1:8080"), "127.0.0.1:8080");
        assert_eq!(address("0.0.0.0:8080"), "127.0.0.1:8080");
        assert_eq!(address("[::]:8080"), "[::1]:8080");
        assert_eq!(address("[::1]:8080"), "[::1]:8080");
        assert_eq!(address("192.168.0.2:3128"), "192.168.0.2:3128");
    }

    #[test]
    fn normalizes_the_url_the_rules_see() {
        let url = |text: &str| match_url(&text.parse::<Uri>().unwrap());
        assert_eq!(
            url("https://example.com/a?b=1"),
            "https://example.com/a?b=1"
        );
        assert_eq!(
            url("HTTPS://Example.COM:443/A?B=1"),
            "https://example.com/A?B=1"
        );
        assert_eq!(url("http://example.com:80/x"), "http://example.com/x");
        assert_eq!(
            url("http://example.com:8080/x"),
            "http://example.com:8080/x"
        );
        assert_eq!(url("https://example.com"), "https://example.com/");
        assert_eq!(url("https://[::1]:8443/x"), "https://[::1]:8443/x");
    }

    #[test]
    fn builds_absolute_uris() {
        let path: Uri = "/a/b?c=d".parse().unwrap();
        assert_eq!(
            build_uri("example.com", 443, &path).unwrap().to_string(),
            "https://example.com/a/b?c=d"
        );
        assert_eq!(
            build_uri("example.com", 8443, &path).unwrap().to_string(),
            "https://example.com:8443/a/b?c=d"
        );
        assert_eq!(
            build_uri("[::1]", 8443, &path).unwrap().to_string(),
            "https://[::1]:8443/a/b?c=d"
        );
        let root: Uri = "*".parse().unwrap();
        assert!(build_uri("example.com", 443, &root).is_ok());
    }
}
