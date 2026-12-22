use std::{convert::Infallible, io::Cursor, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, anyhow, bail};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue},
    server::conn::http1,
    service::service_fn,
    upgrade::Upgraded,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use rustls::server::Acceptor;
use socket2::SockRef;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout_at},
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::proxy::{Body, State, build_uri, empty, error_response, from_incoming, full};

const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// How long a redirected connection may take to say which host it is for.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

async fn accept_loop(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            Err(error) => {
                // Typically EMFILE: wait instead of spinning, and keep serving.
                warn!("accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// The explicit proxy: absolute-URI requests for http://, and CONNECT for everything else.
pub async fn run_explicit(addr: SocketAddr, state: Arc<State>) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    info!("explicit proxy on {addr} (set HTTP_PROXY / HTTPS_PROXY to it)");
    loop {
        let (stream, peer) = accept_loop(&listener).await;
        let state = state.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| handle_explicit(state.clone(), request));
            let served = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
            if let Err(error) = served {
                debug!("{peer}: {error}");
            }
        });
    }
}

async fn handle_explicit(
    state: Arc<State>,
    request: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    if request.method() == Method::CONNECT {
        let Some(authority) = request.uri().authority().cloned() else {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "CONNECT needs host:port\n",
            ));
        };
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        let port = authority.port_u16().unwrap_or(443);
        tokio::spawn(async move {
            match hyper::upgrade::on(request).await {
                Ok(upgraded) => {
                    if let Err(error) =
                        tunnel(state, TokioIo::new(upgraded), host.clone(), port).await
                    {
                        debug!("{host}:{port}: {error:#}");
                    }
                }
                Err(error) => debug!("{host}:{port}: the upgrade failed: {error}"),
            }
        });
        return Ok(Response::new(empty()));
    }

    if request.uri().scheme().is_none() {
        // Not a proxy request: a browser asking for the PAC file, which lists the hosts to send here.
        if request.method() == Method::GET && request.uri().path() == "/proxy.pac" {
            return Ok(pac_response(&state));
        }
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "this is a proxy: send an absolute URI, or CONNECT (the PAC file is at /proxy.pac)\n",
        ));
    }
    let (parts, body) = request.into_parts();
    Ok(state
        .forward(Request::from_parts(parts, from_incoming(body)))
        .await)
}

fn pac_response(state: &State) -> Response<Body> {
    match state.pac() {
        Ok(pac) => {
            let mut response = Response::new(full(pac.clone()));
            response.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-ns-proxy-autoconfig"),
            );
            // The rules change with the config: a browser must not keep an old list.
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            response
        }
        Err(reason) => error_response(
            StatusCode::NOT_FOUND,
            format!("there is no PAC file: {reason}\n"),
        ),
    }
}

async fn tunnel(
    state: Arc<State>,
    mut client: TokioIo<Upgraded>,
    host: String,
    port: u16,
) -> Result<()> {
    // What the CA may not sign for cannot be decrypted: it is tunnelled, as the bypassed hosts are.
    if state.bypass.matches(&host) || !state.ca.permits(&host) {
        let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
        copy_bidirectional(&mut client, &mut upstream).await?;
        return Ok(());
    }
    let config = state.ca.server_config(ALPN, Some(host.clone()), None);
    let tls = TlsAcceptor::from(config).accept(client).await?;
    serve_intercepted(tls, state, host, port).await
}

/// Transparent TLS: TCP 443 redirected here. The host comes from the SNI.
pub async fn run_transparent_tls(addr: SocketAddr, state: Arc<State>) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    info!("transparent TLS on {addr}");
    loop {
        let (stream, peer) = accept_loop(&listener).await;
        let state = state.clone();
        let original = original_destination(&stream);
        tokio::spawn(async move {
            if let Err(error) = transparent_connection(stream, state, original).await {
                debug!("{peer}: {error:#}");
            }
        });
    }
}

/// `original` is where the connection was going before the redirect.
async fn transparent_connection(
    mut stream: TcpStream,
    state: Arc<State>,
    original: Option<SocketAddr>,
) -> Result<()> {
    let (hello, host) = read_client_hello(&mut stream).await?;

    // What is not to be decrypted goes on to where the client was connecting, byte for byte.
    let intercepted = host
        .clone()
        .filter(|host| !state.bypass.matches(host) && state.ca.permits(host));
    let Some(intercepted) = intercepted else {
        let mut upstream = match (original, host) {
            (Some(addr), _) => TcpStream::connect(addr).await?,
            (None, Some(host)) => TcpStream::connect((host.as_str(), 443)).await?,
            (None, None) => bail!("no SNI, and the connection was not redirected"),
        };
        upstream.write_all(&hello).await?;
        copy_bidirectional(&mut stream, &mut upstream).await?;
        return Ok(());
    };

    let (read, write) = stream.into_split();
    let replayed = tokio::io::join(Cursor::new(hello).chain(read), write);
    let config = state
        .ca
        .server_config(ALPN, Some(intercepted.clone()), None);
    let tls = TlsAcceptor::from(config).accept(replayed).await?;
    serve_intercepted(tls, state, intercepted, 443).await
}

/// Where a redirected connection was going. None when it came to the listener by itself.
fn original_destination(stream: &TcpStream) -> Option<SocketAddr> {
    let local = stream.local_addr().ok()?;
    let socket = SockRef::from(stream);
    let original = if local.is_ipv4() {
        socket.original_dst_v4()
    } else {
        socket.original_dst_v6()
    };
    // Connecting to our own address would loop.
    original.ok()?.as_socket().filter(|addr| *addr != local)
}

/// Reads until the ClientHello is complete, and returns what was read and the SNI. What is not TLS, or is
/// silent (the server speaks first), has no SNI.
async fn read_client_hello(stream: &mut TcpStream) -> Result<(Vec<u8>, Option<String>)> {
    let mut read = Vec::new();
    let mut acceptor = Acceptor::default();
    let deadline = Instant::now() + HELLO_TIMEOUT;
    loop {
        let mut chunk = [0; 4096];
        let Ok(length) = timeout_at(deadline, stream.read(&mut chunk)).await else {
            return Ok((read, None));
        };
        let length = length?;
        if length == 0 {
            return Ok((read, None));
        }
        read.extend_from_slice(&chunk[..length]);
        let mut unread = &chunk[..length];
        while !unread.is_empty() {
            if !matches!(acceptor.read_tls(&mut unread), Ok(n) if n > 0) {
                return Ok((read, None));
            }
            match acceptor.accept() {
                Ok(Some(accepted)) => {
                    let host = accepted.client_hello().server_name().map(str::to_owned);
                    return Ok((read, host));
                }
                Ok(None) => {}
                Err(_) => return Ok((read, None)),
            }
        }
    }
}

/// Serves HTTP/1.1 or HTTP/2 on an already decrypted connection, forwarding to `host:port`.
async fn serve_intercepted<IO>(io: IO, state: Arc<State>, host: String, port: u16) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |request: Request<Incoming>| {
        let state = state.clone();
        let host = host.clone();
        async move { Ok::<_, Infallible>(handle_intercepted(state, host, port, request).await) }
    });
    auto::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(io), service)
        .await
        .map_err(|error| anyhow!("{error}"))
}

async fn handle_intercepted(
    state: Arc<State>,
    host: String,
    port: u16,
    request: Request<Incoming>,
) -> Response<Body> {
    let (mut parts, body) = request.into_parts();
    // The host is the one the tunnel was opened to, not what the request claims.
    match build_uri(&host, port, &parts.uri) {
        Ok(uri) => parts.uri = uri,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("bad request target: {error}\n"),
            );
        }
    }
    state
        .forward(Request::from_parts(parts, from_incoming(body)))
        .await
}

#[cfg(test)]
mod tests {
    use rustls::{ClientConfig, ClientConnection, RootCertStore, pki_types::ServerName};

    use super::*;
    use crate::{ca::Ca, ca::provider, config::Config};

    /// Sends `sent` to the transparent listener, as redirected from a server of our own, and checks that the
    /// server gets exactly those bytes and that its answer comes back.
    async fn assert_passed_through(name: &str, sent: &[u8]) {
        let dir = std::env::temp_dir().join(format!("oxihead-test-{name}-{}", std::process::id()));
        let config: Config = toml::from_str(r#"ca_domains = ["example.com"]"#).unwrap();
        let ca = Ca::load_or_create(&dir, &config.ca_domains).unwrap();
        let state = Arc::new(State::new(&config, ca).unwrap());

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let original = origin.local_addr().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(proxy.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = proxy.accept().await.unwrap();
        let served = tokio::spawn(transparent_connection(accepted, state, Some(original)));

        client.write_all(sent).await.unwrap();
        let (mut upstream, _) = origin.accept().await.unwrap();
        let mut received = vec![0; sent.len()];
        upstream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, sent);

        upstream.write_all(b"answer").await.unwrap();
        let mut answer = [0; 6];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"answer");

        drop((client, upstream));
        served.await.unwrap().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn client_hello(host: &'static str) -> Vec<u8> {
        let config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let name = ServerName::try_from(host).unwrap();
        let mut connection = ClientConnection::new(Arc::new(config), name).unwrap();
        let mut hello = Vec::new();
        connection.write_tls(&mut hello).unwrap();
        hello
    }

    #[tokio::test]
    async fn a_host_outside_ca_domains_is_passed_through() {
        assert_passed_through("outside", &client_hello("www.example.org")).await;
    }

    #[tokio::test]
    async fn what_is_not_tls_is_passed_through() {
        assert_passed_through("plain", b"SSH-2.0-test\r\n").await;
    }
}
