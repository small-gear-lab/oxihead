use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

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
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};
use tracing::{debug, info, warn};

use crate::proxy::{Body, State, build_uri, empty, error_response, from_incoming, full};

const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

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
        tokio::spawn(async move {
            if let Err(error) = transparent_connection(stream, state).await {
                debug!("{peer}: {error:#}");
            }
        });
    }
}

async fn transparent_connection(stream: TcpStream, state: Arc<State>) -> Result<()> {
    let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
    let Some(host) = start.client_hello().server_name().map(str::to_owned) else {
        bail!("the client sent no SNI");
    };
    let config = state.ca.server_config(ALPN, Some(host.clone()), None);
    let tls = start.into_stream(config).await?;
    serve_intercepted(tls, state, host, 443).await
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
