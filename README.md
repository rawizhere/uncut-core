# uncut-core

Stealth VPN node in one container: a relay core behind nginx on a single
host, several transports sharing TCP 443, an AmneziaWG (wireguard) endpoint
on its own UDP port, a Telegram proxy bridge, client subscriptions and
self-renewing TLS.

Handing this repository to an agent? Point it at AGENTS.md first.

SQLite holds node settings and clients. The install volume holds TLS material,
the generated service files and an optional sing-box binary override. nginx
serves generated subscriptions from the container filesystem.

Run the examples below inside the container. From the host, use
`docker exec uncut-node raw doctor` or `docker exec -it uncut-node raw menu`.
The [operations guide](deployments/OPERATIONS.md) includes a destructive
clean-install procedure. Skip that cleanup when updating an existing node.

## How it fits together

The firewall opens `80`, `443/tcp`, `443/udp`, the Hysteria2 UDP hop range
(`$HOP/udp`, default `20000:30000`) redirected onto `443/udp`, the AmneziaWG
UDP port (`45820` by default), and SSH. If you set a custom external TLS port
with `raw set-tls-port`, the firewall also opens `$TLSPORT/tcp` and redirects
it onto `443/tcp`. Nodes serve over IPv4 and IPv6 when the host has global IPv6
and an AAAA record. Every other listener stays on loopback:

| Port | Owner | What |
|------|-------|------|
| 80/tcp | nginx | ACME HTTP-01 challenge; everything else `301` to https |
| 443/tcp | nginx `stream` | split by TLS SNI with `proxy_protocol` |
| 443/udp | sing-box | Hysteria2 UDP relay; unauthenticated HTTP/3 probes get the same stock 404 as TCP (masquerade) |
| 45820/udp | sing-box | AmneziaWG (wireguard) relay; the default port, change with `raw set-awg-port` |
| 8443/tcp | sing-box | VLESS Reality inbound; reachable through `127.0.0.1:18443` stripper from the 443 SNI split |

nginx sits in front because sing-box cannot demultiplex one TCP port between
several inbounds. The splitter routes the Reality SNI via the `127.0.0.1:18443`
`proxy_protocol` stripper to `127.0.0.1:8443`, the optional MTProto FakeTLS
mask domain via `127.0.0.1:12399` stripper to `127.0.0.1:2399`, and everything
else to `127.0.0.1:8442`, where the node's own domain is served and any other
SNI is rejected with `ssl_reject_handshake on;`.

The remaining loopback listeners are `10001-10004` (VLESS transports), `8440`
(non-proxy_protocol HTTPS fallback for self-SNI Reality), `8441` (stock 404
for the Hysteria2 masquerade and wrong bridge capabilities), `2397`
(`webproxy-cascade` direct inbound when Telegram
routing is on), `2398` (plain `mtproto-proxy` backend for `tproxy-server` on
`8080`), `2400` (`egress-probe` socks inbound for `raw doctor`), and `3053`
(CoreDNS DoH).

The node also serves a **private DoH endpoint** at
`https://<domain><transport-random-path>/dns-query` (printed by `raw info`,
same random secret family as the subscription URLs; disable with
`raw set-doh --off` on exit nodes to save RAM). It is the operator's
reserve resolver: TLS terminates on the already-exposed 443, wrong paths are
404 (banned by fail2ban), and the upstream chain round-robins DoT resolvers
(`tls://9.9.9.9`, `tls://8.8.8.8`, `tls://1.1.1.1` by default, configurable
with `raw set-dns`) to avoid RU plain UDP/53 interception and stay independent
of popular public DoH.

The public listener has no landing page or health API. Unknown paths get
nginx's stock 404, and so does a wrong bridge capability. Subscription requests
skip access logging. Subscriptions and DoH have separate per-address rate limits.
With Reality on the node's own domain (no `set-sni`) nginx sees every TCP client
as `127.0.0.1`: these limits and fail2ban cannot tell clients apart there.
Known preview bots and crawlers receive 404. Treat the URL as a
credential even when a messenger preview fails. Unauthenticated HTTP/3
probes on UDP 443 get the same stock 404, through the Hysteria2 masquerade;
the masquerade is not rendered when a salamander obfs password is set,
because obfs hides the HTTP layer entirely.

## Deploy

One command deploys the node: it installs Docker if missing, fetches the
repository, writes `.env` from the flags, starts Compose, and waits for the
process probe:

```bash
curl -fsSL https://raw.githubusercontent.com/rawizhere/uncut-core/main/deployments/install.sh \
  | sudo sh -s -- --domain node.example.com --email admin@example.com
# optional: --bandwidth 500 --tag de --tz Europe/Moscow --ref main --image <image> --dir /opt/uncut
# roles:    --upstream '<hy2:// or vless:// link>' (repeatable)  --egress warp
```

The installer rewrites `deployments/.env` and runs `host.sh` on apt-based
hosts. Review local overrides before rerunning it. Production Compose uses
host networking and binds two existing host directories. For a manual
installation, review `deployments/host.sh` and prepare the host, then run
these commands from the repository root.

```bash
sudo mkdir -p /opt/uncut/data /opt/uncut/install
cp deployments/.env.example deployments/.env
$EDITOR deployments/.env          # DOMAIN and EMAIL are the only required values
docker compose -f deployments/docker-compose.yml up -d
```

`DOMAIN` must already have a DNS-only A record (and optionally AAAA matching
the host's global IPv6) pointing at the host. A Cloudflare-proxied record
breaks the transports. Ports 80, 443/tcp, and 443/udp must be reachable from
the internet for the certificate and the transports.

On first boot the node generates its relay keys, relay credentials, random
transport paths and proxy secrets, and seeds a client named `admin` (set
`CLIENTS` to a comma-separated list to seed different names).

### Environment and persistence

| Variable | When it takes effect |
|---|---|
| `DOMAIN`, `CLIENTS` | Initial domain and client seed. Restarting preserves later changes and deleted clients. |
| `BANDWIDTH` | Seeds missing Hysteria2 up/down limits, default 500 Mbps each. |
| `EMAIL`, `TAG` | Nonempty values update SQLite at daemon startup. |
| `LOG_LEVEL`, `SINGBOX_LOG_LEVEL` | Separate log levels for raw and sing-box, defaulting to info and warn. |
| `TZ` | Defaults to Europe/Moscow. |

The image builds sing-box Extended with local fixes for mux and reload leaks.
`raw singbox-version <ver>` installs an upstream binary on the persistent
volume. That override survives image updates and lacks the image patch.
`raw singbox-version --reset` selects the image binary again.

## Certificates

The daemon renews certificates in the last third of their lifetime (30 days
for a 90-day certificate). Automatic issuance uses Let's Encrypt HTTP-01 and
requires port 80. Installing a custom certificate leaves this renewal loop active.
On first
boot the nginx render omits the ssl server, and the sing-box render omits the
UDP relay, until the first certificate lands (HTTP-01 needs nginx up; both
need the cert). The TLS relay needs no certificate and works meanwhile. To
install a wildcard or private CA certificate instead:

```bash
raw set-cert --cert-base64 "$(base64 -w0 fullchain.pem)" \
               --key-base64  "$(base64 -w0 privkey.pem)"
raw renew-cert        # force a renewal now
```

## Commands

```bash
raw menu                    # interactive administration menu
raw daemon                  # the supervisor: sing-box, nginx, mtproto-proxy, tproxy, coredns
raw version                 # print the binary version
raw add phone               # inherit active protocols and print a subscription URL
raw add tablet --protocols vless-ws,hysteria2 # explicit allowlist
raw list                    # clients with subscription URLs and disabled markers
raw qr phone                # print a client's subscription URL as an ASCII QR code
raw awg-conf router         # print an AmneziaWG 3.1 .conf for routers and native clients
raw disable phone           # turn a client off without losing UUID, AWG keys or sub token
raw enable phone            # re-enable a disabled client
raw del phone --yes         # remove a client and its subscription file
raw rotate-sub phone --yes  # new subscription token for one client; the old URL dies
raw set-protocols --protocols ...             # set active server transports
raw set-client-protocols phone --protocols ... # explicit per-client allowlist (or --inherit)
raw set-client-egress macbook direct|inherit  # bypass node WARP egress for one client (or inherit)
raw set-webproxy --off|--on                   # toggle Telegram Web Proxy bridge
raw set-doh --off|--on                        # toggle CoreDNS and private DoH endpoint
raw set-dns [--upstream ...] [--awg ...]      # show or override CoreDNS upstreams and AWG DNS (--clear resets)
raw set-telegram-route --on|--off             # toggle Telegram cascade routing and WARP bypass
raw set-webproxy-secrets <hex>...             # allow entry nodes' webproxy secrets on exit mtproto-proxy (--clear)
raw set-upstream '<link>'...                  # cascade traffic through hy2:// or vless:// (--clear for direct)
raw set-egress warp                           # exit traffic through Cloudflare WARP (--clear for direct)
raw set-sni example.com --yes                 # set Reality SNI
raw set-mtproto-tls mask.com --yes            # set MTProto FakeTLS mask (--clear drops it)
raw set-obfs <pass> --yes                     # set Hysteria2 salamander obfs (--clear drops it)
raw set-hop-ports 30000:40000 --yes           # set Hysteria2 UDP hop range (--default resets)
raw set-awg-port 51820 --yes                  # new AmneziaWG UDP port; issued wireguard:// links die
raw set-tls-port 8443 --yes                   # external TCP TLS port for links and subs (0 or 443 resets)
raw hysteria2-bandwidth 500 500               # set brutal caps <up> <down> in Mbps (0 0 = BBR)
raw singbox-version <ver>                     # install upstream release (--reset restores image muxfix)
raw info                    # version, tag, egress, DoH endpoint, tg links, transport rev, cert expiry
raw doctor                  # health checks: daemon, configs, revision, dns, ports, cert, transports, tg bridge, egress, subs, sysctls, swap
raw set-cert --cert-base64 <b64> --key-base64 <b64> # install custom/wildcard TLS certificate
raw renew-cert              # force SSL/TLS certificate renewal now
raw rotate-paths --yes      # re-generate random paths; re-issue subscriptions
raw change-domain node2.example.com --yes     # new domain + a fresh certificate
raw sync-ip [--force <ip>]                    # pin the detected public IP
raw backup                  # snapshot SQLite store to --data-dir/backup_<ts>.db
raw restore <file> --yes    # restore SQLite store from backup and rebuild
```

Every command takes `--data-dir` and `--install-dir`; `info`, `list`, `add`,
`disable`, `enable`, `set-protocols`, `set-client-protocols`, `set-client-egress`,
`backup`, and
`doctor` also take `--json`. Commands that kill or overwrite issued client
links/state (`del`, `rotate-sub`, `rotate-paths`, `change-domain`, `set-sni`,
`set-mtproto-tls`, `set-obfs`, `set-hop-ports`, `set-awg-port`, `set-tls-port`,
`restore`) refuse to run without `--yes`.

### Client settings

The default protocol order is `xhttp-stealth`, `vless-ws`, `vless-httpupgrade`,
`vless-grpc`, `vless-reality`, `hysteria2`, `amneziawg`. The server set limits
every client. Inherited clients pick up new server protocols. An explicit
allowlist stays fixed until changed or reset with
`raw set-client-protocols phone --inherit`. Disabled clients keep their
subscription URL and receive an empty payload.

`raw list --json` returns the stored protocols. Missing `protocols_explicit`
means inheritance, missing `egress` means node policy, and missing `disabled`
means enabled. The output contains credentials. The QR code encodes the
subscription URL. The AWG export contains private key material.

`raw set-client-egress phone direct` takes precedence over WARP routing rules,
including IP-checker and BitTorrent rules. It matches authenticated users
and AmneziaWG peer addresses. An upstream takes precedence over WARP, so
this override has no effect on a cascade entry. Use `inherit` to clear it.

### Applying changes

The CLI saves settings and clients in SQLite and requests a rebuild via
`POST 127.0.0.1:8088/reload`. The daemon reads one snapshot, renders the
files, runs the applicable `sing-box check` and `nginx -t` checks, then
updates services. It checks process status and the configured sing-box
loopback listener before publishing changed subscriptions. Certificate or
key changes refresh both TLS consumers. A forced reload remains available
under **Maintenance → Rebuild & Reload Configs**.

A failed apply attempts to restore generated files and service settings.
SQLite changes remain pending. A previous subscription can still work
after a failed deletion or rotation. Check the logs and `raw doctor --json`
before retrying a rebuild. File replacement is atomic per file. The rollback
journal lives in memory and excludes certificates and installed binaries.

`raw doctor` compares the current SQLite and TLS inputs with the last
successful apply recorded in `/opt/uncut/data/applied.rev`. It also verifies
subscription filenames and payloads against the current database. The
transport revision in `raw info` fingerprints client paths separately.

## Telegram bridge

The node runs a Telegram proxy and a tdesktop-web-proxy bridge behind it. The
bridge page is served at `/?bridge=<capability>`, where the capability is
HMAC-SHA256 over the domain keyed with the node's `webproxy_secret`, so the
page is unreachable without the secret and nginx never logs that request. Turn
the bridge off or back on with `raw set-webproxy --off` / `--on`. Disabling it
removes the bridge routes and stops `tproxy-server` while keeping the secret.
Local `mtproto-proxy` can stay active for extra entry secrets. The optional FakeTLS branch (`raw set-mtproto-tls`) is
sing-box's `mtproxy` inbound with its own `mtproto_raw_secret`, so the two
links never share a key. `raw info` prints both links.

## Cascade & egress

- **Cascade entry.** `raw set-upstream '<link>' ...` forwards client traffic
  from all sing-box inbounds, including AmneziaWG and MTProto FakeTLS, through
  one or more `hy2://` or `vless://` links from other nodes. Links sit in a
  sing-box `urltest` group (`2m` interval, `100ms` tolerance), so dead or
  degraded exits drop out automatically. A domain `hy2://` link expands into
  IPv6 and IPv4 members. Russian traffic stays local: `ru-only`,
  `.ru`/`.рф`/`.su`, and `geoip-ru` go direct, while `ru-blocked-all` and
  everything else go upstream. By default, `tproxy-server` and `mtproto-proxy`
  still dial Telegram direct; enable `raw set-telegram-route --on` to cascade
  the Web Proxy Bridge as well. Run `raw set-upstream --clear` to return to
  direct.
- **Cloudflare WARP egress.** `raw set-egress warp` registers a free WARP
  device and routes client traffic out through it, so the node's own IP does
  not appear as the exit. If WARP goes down, that traffic stops instead of
  falling back to direct. Sites in `ru-blocked-all` exit direct from the node,
  while BitTorrent and listed IP-checker domains use WARP for clients
  inheriting node policy. An active upstream
  overrides WARP egress. Run `raw set-egress --clear` to return to direct.
- **Telegram routing.** `raw set-telegram-route --on` / `--off` is off by
  default. On a cascade entry node, it pins Telegram CIDRs and domains to
  `upstream` before Russian bypass rules, stops local `mtproto-proxy`, and
  forwards `tproxy-server` through a `sing-box` direct inbound on
  `127.0.0.1:2397` to `127.0.0.1:2398` on the exit node. On a WARP exit node,
  it routes Telegram CIDRs, Telegram domains, and cascaded webproxy traffic
  (`127.0.0.1:2398`) direct instead of through WARP. Every exit node in the
  cascade needs the entry node's 32-hex `webproxy_secret` registered via
  `raw set-webproxy-secrets <hex>...` (up to 15 extra secrets, keeping
  `mtproto-proxy` on `127.0.0.1:2398` even when `raw set-webproxy --off`
  disables `tproxy-server` and `/api/v1/`). Run `raw set-telegram-route --off`
  to revert to default routing and local `mtproto-proxy`.

sing-box refreshes the routing rule sets every 24 hours and caches them in
`cache.db`. The image includes fallback copies in `/usr/share/uncut/rules` for
cold starts when a download fails. `install.sh` accepts `--upstream` and
`--egress warp`, and `raw menu` (`15. Cascade & Egress`) manages upstream
links, WARP egress, Telegram routing, and extra webproxy secrets.

## Ops notes

- `raw doctor --json` writes an array of checks and exits nonzero on any
  failure. With WARP or an upstream, the egress check verifies the exit and
  times a 64 KiB download through the local SOCKS listener. This measures
  the node-to-exit path. Client-to-node performance requires a separate
  measurement from the client network.
- The container healthcheck curls the daemon's own `/healthz` (every managed
  process up); it does not touch the public 443 listener.
- `deployments/install.sh` is the one-command bootstrap the README deploy
  section pipes curl into.
- `deployments/host.sh` sets up the host side (ufw, Hysteria2 port hopping,
  `AWGPORT`, optional `TLSPORT` redirect, conntrack/BBR sysctls, fail2ban, time
  sync, `jq`). Keep `HOP`, `AWGPORT` and `TLSPORT` in sync with the node.
  Changing SQLite settings alone leaves host firewall rules unchanged.
- `deployments/fail2ban` bans on the first 404 from a known probe path. The
  package default sshd jail covers SSH brute force; `host.sh` pins its port
  when SSH runs off 22.
- `deployments/logrotate.conf` rotates the nginx and process logs (daily, 14 kept, compressed).
- Back up `/opt/uncut/data` (SQLite) and `/opt/uncut/install` (the host path of
  the `/opt/sing-box` volume: keys, certs, generated configs). Losing
  `/opt/uncut/install/certs` means re-issuing every certificate.

## Development

Use Go 1.27 and golangci-lint v2. Run from the repository root.

```bash
make check
go test -race -count=1 ./...
go test ./internal/setup -run '^$' -bench BenchmarkSubscriptions -benchmem
```

`make check` checks formatting, module files, compilation, vet, lint,
tests and shell syntax. The benchmark reports subscription file writes for
100 and 1,000 clients with either unchanged inputs or one edited client.
Tests use temporary files and simulated service callbacks. Verify real
process reloads in a disposable deployment before rolling out changes.
