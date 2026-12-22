# oxihead

A local proxy that rewrites HTTP request headers per domain. It speaks HTTP/1.1 and HTTP/2 over TCP, and
HTTP/3 over QUIC, with [rustls](https://github.com/rustls/rustls) and [quinn](https://github.com/quinn-rs/quinn).

HTTPS has to be decrypted to change its headers, so oxihead is a man-in-the-middle proxy with a CA of its own,
created on the first run. **Trust that CA only on machines you own, and keep `ca.key` private**: unless you limit
it with `ca_domains` (see [The CA](#the-ca)), it can sign a certificate for any site. The key is created with
mode 0600.

```
client ──TLS/QUIC──▶ oxihead ──HTTP/1.1 or HTTP/2 over TLS──▶ origin
         (leaf certificate        (rules rewrite the
          issued per host)         request headers)
```

## Use

```sh
cargo build --release
cp config.example.toml ~/.config/oxihead/config.toml   # then edit it
oxihead --check            # validate the config
oxihead --print-ca         # create the CA if needed, print the path of ca.pem
oxihead --new-ca           # replace the CA (needed when `ca_domains` changes)
oxihead                    # run (RUST_LOG=debug for more)
```

Trust `ca.pem` where it is needed. For one command, `curl --cacert ca.pem` is enough. For the whole system on
Debian or Ubuntu: copy it to `/usr/local/share/ca-certificates/oxihead.crt` and run `update-ca-certificates`.
Firefox and some runtimes keep their own store.

```sh
# explicit proxy
curl -x http://127.0.0.1:29187 --cacert ca.pem https://example.com/

# the other listeners, without any firewall rule, by pointing curl at them
curl --connect-to example.com:443:127.0.0.1:29188 --cacert ca.pem https://example.com/
curl --http3-only --connect-to example.com:443:127.0.0.1:29189 --cacert ca.pem https://example.com/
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
its own and exclude that user in the rule (see [As a transparent proxy](#as-a-transparent-proxy)).

`listen_tls` takes one address or a list. A connection that is not to be decrypted (a host in `bypass` or outside
`ca_domains`, no SNI, not TLS) is passed on to the address it was going to.

## The CA

A CA that can sign for any site is a heavy thing to trust: whoever gets `ca.key` can impersonate every site to the
machines that trust it. `ca_domains` takes most of that away:

```toml
ca_domains = ["example.com", "example.org"]   # "example.com" stands for itself and its subdomains
```

The domains go into the certificate of the CA as [name constraints](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10),
IP addresses are excluded, and a verifier refuses any other certificate that the key signs. This is tested against
rustls-webpki: a certificate for `www.example.org` from a CA limited to `example.com` is not accepted, the same
certificate from a CA without limits is. Hosts outside the list are not decrypted at all: CONNECT is tunnelled as it
is, and QUIC handshakes are refused so that the client falls back to TCP.

The list is part of the CA certificate, so changing it needs a new CA. The proxy refuses to start with a CA that does
not match the config, rather than failing later in the browser:

```sh
oxihead --new-ca      # removes the old CA, makes a new one, prints how to trust it
```

then trust the new certificate again and forget the old one, in every place that trusts it.

Name constraints are honoured by browsers and by rustls-webpki; a client that ignores them gains nothing from them.

## Browsers

Sending the whole browser through the proxy would decrypt every site it visits, break WebSocket, and stop
every page the day the proxy is down. So the proxy serves a PAC file, made from the rules of the config:
the hosts that have a rule go through the proxy, the others go direct.

```
http://127.0.0.1:29187/proxy.pac     # the address of `listen`
```

- A `domain` rule gives its pattern to the PAC as it is. A `url` rule gives the host that its expression spells
  out (`^https?://example[.]com/...` gives `example.com`). If the host of a `url` rule is a pattern, there is no
  PAC file and the reason is in the log and at `/proxy.pac`: write the rule so that its host is literal.
- The PAC answers `PROXY 127.0.0.1:29187; DIRECT`: with the proxy down, the browser connects direct.
- The PAC is made at the start, like the rules: restart the proxy after editing the config.

**Chrome and Edge** read the CAs they trust from the NSS database of the user, not from the system store:

```sh
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "oxihead local CA" -i ~/.local/share/oxihead/ca.pem
```

and take the PAC from a policy (for Chrome; Edge reads `/etc/opt/edge/policies/managed`):

```json
{ "ProxySettings": { "ProxyMode": "pac_script", "ProxyPacUrl": "http://127.0.0.1:29187/proxy.pac" } }
```

in `/etc/opt/chrome/policies/managed/oxihead.json`. A policy applies to every Chrome of the machine, the ones
started by automation tools too. Without root, start Chrome with `--proxy-pac-url=http://127.0.0.1:29187/proxy.pac`.

**Firefox** keeps its own store and its own settings: import `ca.pem` in the certificates of the preferences, and
set the automatic proxy configuration to the PAC address.

> Chrome was tried. Edge and Firefox follow the documentation of the browsers and were not tried by the author.

## As a service

`contrib/oxihead.service` is a systemd **user** unit. Put it in `~/.config/systemd/user/` (or in
`/usr/lib/systemd/user/`), point `ExecStart` at the binary (`~/.cargo/bin/oxihead` if you used `cargo install`), then:

```sh
systemctl --user daemon-reload
systemctl --user enable --now oxihead
journalctl --user -u oxihead -f
```

The config is read at the start: `systemctl --user restart oxihead` after editing it.

## As a transparent proxy

`contrib/transparent/` runs oxihead as a system service that takes the TCP 443 connections of the machine, so that
clients need no proxy setting. They do have to trust the CA.

```sh
sudo install -m755 target/release/oxihead /usr/local/bin/oxihead
sudo install -m644 contrib/transparent/oxihead.sysusers /etc/sysusers.d/oxihead.conf
sudo systemd-sysusers
sudo install -d -m750 -g oxihead /etc/oxihead
sudo install -m640 -g oxihead config.toml /etc/oxihead/config.toml
sudo install -m644 contrib/transparent/redirect.nft /etc/oxihead/redirect.nft
sudo install -m644 contrib/transparent/oxihead.service /etc/systemd/system/oxihead.service
sudo systemctl daemon-reload
sudo systemctl enable --now oxihead
sudo install -m644 /var/lib/oxihead/ca.pem /usr/local/share/ca-certificates/oxihead.crt   # as root
sudo update-ca-certificates
```

The config needs `ca_dir = "/var/lib/oxihead"` and `listen_tls = ["127.0.0.1:29188", "[::1]:29188"]`, and should
have `ca_domains`: without it every HTTPS connection of the machine is decrypted. Disable the user service first.
The redirect is removed when the service stops. It leaves alone the connections of root and of other network
namespaces (containers), plain HTTP, and HTTP/3 (UDP 443).

## Limits

- Request headers only. The response headers are changed in one case: hop-by-hop headers are dropped, and
  `Alt-Svc` with `strip_alt_svc`.
- WebSocket and other `Upgrade` requests are answered with 501 when intercepted: put the host in `bypass`.
- Clients that pin certificates fail when intercepted: put them in `bypass`. For the transparent TLS listener
  a connection without SNI is passed on only when it was redirected (its destination is known).
- The upstream side is HTTP/1.1 or HTTP/2: an HTTP/3 request from the client is not sent to the origin as HTTP/3.
- Leaf certificates do not expire in a way that matters (rcgen's default validity). macOS and iOS reject that.
- TLS uses ring, which rustls has deprecated for lack of post-quantum key exchange.

## Licence

MIT OR Apache-2.0, at your option.
