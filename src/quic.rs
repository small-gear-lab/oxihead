use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result, anyhow};
use bytes::{Buf, Bytes};
use h3::server::RequestResolver;
use http_body_util::{BodyExt, channel::Channel};
use hyper::{Request, Response, Version, header::CONTENT_LENGTH};
use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use tracing::{debug, info};

use crate::proxy::{BoxError, State, build_uri, empty};

/// HTTP/3 on a QUIC endpoint. It is meant for UDP 443 redirected here: the certificate comes from the SNI.
/// The upstream side is HTTP/1.1 or HTTP/2 over TLS.
pub async fn run(addr: SocketAddr, state: Arc<State>) -> Result<()> {
    // Hosts in `bypass` get no certificate: the handshake fails and clients fall back to TCP.
    let tls = state
        .ca
        .server_config(&[b"h3"], None, Some(state.bypass.clone()));
    let crypto =
        QuicServerConfig::try_from(tls).context("the TLS config cannot be used for QUIC")?;
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(server_config, addr)?;
    info!("transparent QUIC (HTTP/3) on {addr}");

    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_connection(incoming, state).await {
                debug!("quic connection: {error:#}");
            }
        });
    }
    Ok(())
}

async fn serve_connection(incoming: quinn::Incoming, state: Arc<State>) -> Result<()> {
    let connection = incoming.await?;
    let sni = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .and_then(|data| data.server_name.clone());

    let mut h3: h3::server::Connection<h3_quinn::Connection, Bytes> =
        h3::server::Connection::new(h3_quinn::Connection::new(connection)).await?;
    loop {
        match h3.accept().await {
            Ok(Some(resolver)) => {
                let state = state.clone();
                let sni = sni.clone();
                tokio::spawn(async move {
                    if let Err(error) = serve_request(resolver, state, sni).await {
                        debug!("h3 request: {error:#}");
                    }
                });
            }
            Ok(None) => return Ok(()),
            Err(error) => return Err(anyhow!("{error}")),
        }
    }
}

async fn serve_request(
    resolver: RequestResolver<h3_quinn::Connection, Bytes>,
    state: Arc<State>,
    sni: Option<String>,
) -> Result<()> {
    let (request, stream) = resolver.resolve_request().await?;
    let (mut send, mut receive) = stream.split();
    let (mut parts, ()) = request.into_parts();

    let host = parts
        .uri
        .host()
        .map(str::to_owned)
        .or(sni)
        .context("the request names no host")?;
    parts.uri = build_uri(&host, parts.uri.port_u16().unwrap_or(443), &parts.uri)?;

    // Without a Content-Length the body may be absent. A streamed body of unknown length would make the
    // upstream request chunked (even a GET), so the first frame decides: nothing there means no body.
    let mut first = None;
    let mut no_body = false;
    if !parts.headers.contains_key(CONTENT_LENGTH) {
        match receive.recv_data().await? {
            Some(mut data) => first = Some(data.copy_to_bytes(data.remaining())),
            None => no_body = true,
        }
    }

    let body = if no_body {
        empty()
    } else {
        // The request body is streamed, not buffered.
        let (mut sender, body) = Channel::<Bytes, BoxError>::new(8);
        tokio::spawn(async move {
            if let Some(chunk) = first
                && sender.send_data(chunk).await.is_err()
            {
                return;
            }
            loop {
                match receive.recv_data().await {
                    Ok(Some(mut data)) => {
                        let chunk = data.copy_to_bytes(data.remaining());
                        if sender.send_data(chunk).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => {
                        if let Ok(Some(trailers)) = receive.recv_trailers().await {
                            let _ = sender.send_trailers(trailers).await;
                        }
                        return;
                    }
                    Err(error) => {
                        sender.abort(Box::new(error));
                        return;
                    }
                }
            }
        });
        body.boxed_unsync()
    };

    let response = state.forward(Request::from_parts(parts, body)).await;
    let (mut parts, mut body) = response.into_parts();
    parts.version = Version::HTTP_3;
    send.send_response(Response::from_parts(parts, ())).await?;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| anyhow!("{error}"))?;
        match frame.into_data() {
            Ok(data) => send.send_data(data).await?,
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    send.send_trailers(trailers).await?;
                }
            }
        }
    }
    send.finish().await?;
    Ok(())
}
