# hdr-proxy

A local proxy that rewrites HTTP request headers per domain. It speaks HTTP/1.1 and HTTP/2 over TCP, and
HTTP/3 over QUIC, with [rustls](https://github.com/rustls/rustls) and [quinn](https://github.com/quinn-rs/quinn).

HTTPS has to be decrypted to change its headers, so hdr-proxy is a man-in-the-middle proxy with a CA of its own,
created on the first run. **Trust that CA only on machines you own, and keep `ca.key` private**: it can sign a
certificate for any site. The key is created with mode 0600.

```
client ──TLS/QUIC──▶ hdr-proxy ──HTTP/1.1 or HTTP/2 over TLS──▶ origin
         (leaf certificate        (rules rewrite the
          issued per host)         request headers)
```

## Use

```sh
cargo build --release
cp config.example.toml ~/.config/hdr-proxy/config.toml   # then edit it
hdr-proxy --check            # validate the config
hdr-proxy --print-ca         # create the CA if needed, print the path of ca.pem
hdr-proxy                    # run (RUST_LOG=debug for more)
```

Trust `ca.pem` where it is needed. For one command, `curl --cacert ca.pem` is enough. For the whole system on
Debian or Ubuntu: copy it to `/usr/local/share/ca-certificates/hdr-proxy.crt` and run `update-ca-certificates`.
Firefox and some runtimes keep their own store.

```sh
# explicit proxy
curl -x http://127.0.0.1:8080 --cacert ca.pem https://example.com/

# the other listeners, without any firewall rule, by pointing curl at them
curl --connect-to example.com:443:127.0.0.1:8444 --cacert ca.pem https://example.com/
curl --http3-only --connect-to example.com:443:127.0.0.1:8443 --cacert ca.pem https://example.com/
```

## Listeners

| key | takes | host comes from |
|---|---|---|
| `listen` | HTTP proxy requests and `CONNECT` | the request / the `CONNECT` target |
| `listen_tls` | TLS on redirected TCP 443 | the SNI |
| `listen_quic` | HTTP/3 on redirected UDP 443 | the SNI and `:authority` |

An explicit HTTP proxy cannot carry QUIC, so clients behind `HTTPS_PROXY` use TCP. To intercept HTTP/3 of
applications that do not know about the proxy, redirect UDP 443 to `listen_quic` with the firewall. The proxy
itself reaches the origins over TCP, so a UDP redirect cannot loop. Clients that cannot complete the QUIC handshake
fall back to TCP, as they do when UDP is blocked.

Redirecting TCP 443 to `listen_tls` does loop on the proxy's own upstream connections: run the proxy as a user of
its own and exclude that user in the rule (`meta skuid != <proxy user>` with nftables).

> The redirect rules were not tried by the author: the listeners were tested with `curl --connect-to` only.

## Limits

- Request headers only. The response headers are changed in one case: hop-by-hop headers are dropped, and
  `Alt-Svc` with `strip_alt_svc`.
- WebSocket and other `Upgrade` requests are answered with 501 when intercepted: put the host in `bypass`.
- Clients that pin certificates fail when intercepted: put them in `bypass`. For the transparent TLS listener
  `bypass` cannot tunnel (the handshake is already read), so exclude those destinations in the firewall.
- The upstream side is HTTP/1.1 or HTTP/2: an HTTP/3 request from the client is not sent to the origin as HTTP/3.
- Leaf certificates do not expire in a way that matters (rcgen's default validity). macOS and iOS reject that.
- TLS uses ring, which rustls has deprecated for lack of post-quantum key exchange.

## Licence

MIT OR Apache-2.0, at your option.
