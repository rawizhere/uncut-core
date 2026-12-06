# AGENTS.md

Operator and navigation guide for `uncut-core`. Local fleet notes (if present
under `docs/`, gitignored): read `docs/fleet.md` before touching live nodes.

## What this is

One Go binary (`raw`) renders nginx, sing-box, and tproxy configs from a local
SQLite store, serves subscriptions and a TUI, and ships in one container.

## Codebase & host layout

- `cmd/uncut/main.go` defines CLI commands and the `breaking()` `--yes` wrapper.
- `internal/config/` defines protocol sets (`DefaultProtocols`), `LoopbackPorts`, and settings.
- `internal/db/` holds the SQLite store and numbered schema migrations.
- `internal/core/` manages client lifecycles, AmneziaWG key and IP allocation, and subscription generation.
- `internal/setup/` handles bootstrap, settings loading, `RebuildAll`, and daemon reload triggers.
- `internal/nodeops/` runs the daemon loop, `raw doctor`, and command handlers.
- `internal/nginx/` and `internal/singbox/` render service configs.
- `internal/supervisor/` manages child processes (`sing-box`, `nginx`, `mtproto-proxy`, `tproxy-server`, `coredns`).
- `internal/transport/` and `internal/links/` generate random paths and Telegram proxy links.
- `internal/tui/` implements the interactive `raw menu`.
- `deployments/` contains `Dockerfile`, `docker-compose.yml`, `install.sh`, `host.sh`, `start.sh`, `logrotate.conf`, and `fail2ban/`.
- Live node paths: compose dir `/opt/uncut/uncut-core/deployments` (`.env`), volumes `/opt/uncut/data` (`uncut.db`, `logs/`, backups) and `/opt/uncut/install` (`/opt/sing-box` in the container: rendered sing-box `config.json`, `certs/`, optional `bin/sing-box`), container nginx stream `/etc/nginx/stream-conf.d/uncut-stream.conf`, and container subscriptions `/var/www/cdn/subs/<sub_hash>` (base64 link list).
- `raw list --json` is `{clients:[{name, uuid, sub_hash, subscription, protocols, disabled}], domain, mtproto_raw_secret}` with no links; a client's `hy2://`, `wireguard://` and other links: `docker exec uncut-node base64 -d /var/www/cdn/subs/<sub_hash>`.

## Local checks before push

```sh
gofmt -l ./cmd ./internal
go mod tidy -diff
go build ./... && go vet ./...
golangci-lint run ./...
go test ./...
sh -n deployments/*.sh
```

Unit tests live in `internal/singbox/` (`upstream_test.go`, `telegram_test.go`).

## Deploying a node on a server

Collect all 6 answers from the operator before running any host command:

1. SSH access: user, host, port.
2. Domain that already has a DNS-only A record (and optionally AAAA) pointing to that server.
   A Cloudflare-proxied record breaks the transports.
3. Email for Let's Encrypt.
4. Node tag, a short label appended to client links (default: de).
5. Fresh server, or a previous release on it (clean it first, see below).
6. MTProto FakeTLS mask domain, if wanted; pick a well-known non-Russian site.

Then run these steps in order:

    # 1. Clean any previous release on the host:
    docker rm -f uncut-node 2>/dev/null || true
    docker image prune -af
    rm -rf /opt/uncut                 # irreversible: removes all client state
    systemctl stop fail2ban 2>/dev/null || true
    rm -f /etc/fail2ban/jail.d/uncut-* /etc/fail2ban/filter.d/uncut-*

    # 2. Install (runs deployments/host.sh: ufw, port hopping, fail2ban, time sync):
    curl -fsSL https://raw.githubusercontent.com/rawizhere/uncut-core/main/deployments/install.sh \
      | sh -s -- --domain <domain> --email <email> --tag <tag> \
                 --image ghcr.io/rawizhere/uncut-core:latest
    # Optional roles: --upstream '<hy2://or vless://link>' (repeat, preferred first) for a cascade
    # entry, --egress warp for an exit through Cloudflare WARP; both are set after start.

    # 3. Verify, stopping at the first failure:
    docker ps --format '{{.Names}} {{.Status}}'   # uncut-node, healthy
    docker exec uncut-node raw doctor             # all PASS
    ufw status                                    # ssh, 80/tcp, 443/tcp, 443/udp, AWGPORT/udp, HOP/udp (+ TLSPORT/tcp if set)
    fail2ban-client status                        # sshd + uncut-dos + uncut-honeypot

`raw doctor` (`--json` for a machine-readable list) checks the daemon, configs,
DNS (an optional AAAA must match the host's global IPv6), ports, certificate,
transports, the Telegram bridge, the egress (WARP or upstream: checks exit IP and downloads 64 KB
under 2s through the loopback socks inbound `egress-probe` on 127.0.0.1:2400), subscriptions,
sysctls, and swap. Host-level `ufw` and `fail2ban` live outside the container, hence those last two checks.

    # 4. Add clients and report URLs to the operator:
    docker exec uncut-node raw add <name>
    docker exec uncut-node raw list --json        # subscription URLs
    docker exec uncut-node raw info               # doh, tg web proxy, mtproto

## Node operations (quick reference)

- Update: run `docker compose pull && docker compose up -d` from
  `/opt/uncut/uncut-core/deployments` on the node. State lives in bind-backed
  volumes, so recreation is safe.
- Container image ships `sing-box-extended` built with `patches/sing-vmess-muxfix.patch`.
  `raw singbox-version <ver>` or TUI installs an unpatched upstream binary to
  `/opt/sing-box/bin/sing-box`, which shadows the image binary. Run
  `raw singbox-version --reset` (or "Use image version" in TUI) to return to the
  patched image binary.
- Protocols: `raw set-protocols --protocols ...` (and TUI `6. Inbound Protocols`)
  toggles active server transports (for example, turning off `vless-ws` and
  `vless-grpc` without code changes).
- Telegram Web Proxy: `raw set-webproxy --off` / `--on` (and TUI `Maintenance`)
  stops or starts `tproxy-server` + `mtproto-proxy` and removes or restores the
  `/?bridge=` nginx route while keeping `webproxy_secret` intact.
- Private DoH: `raw set-doh --off` / `--on` stops or starts `coredns` and
  removes or restores the nginx `/dns-query` route (useful on exit nodes to
  save ~30-50 MiB RAM).
- Cascade & Egress (also in TUI `15. Cascade & Egress`):
  - Cascade: `raw set-upstream '<link>' ['<link>'...]` sends client traffic
    from all sing-box inbounds (including AWG and MTProto FakeTLS) through
    other nodes' `hy2://` or `vless://` links from their subscription files.
    `vless://` supports Reality or TLS over tcp, xhttp, ws, httpupgrade, and
    grpc, so list TCP links after `hy2://` as a QUIC-block fallback. Links sit
    in a sing-box `urltest` group (`2m` interval, `100ms` tolerance,
    `https://www.gstatic.com/generate_204`). A domain `hy2://` link expands
    into IPv6 then IPv4 members. Russian traffic stays local: `ru-only`,
    `.ru`/`.рф`/`.su`, and `geoip-ru` (runetfreedom) go direct, while
    `ru-blocked-all` (forkop-lists) and everything else go upstream. By
    default, `tproxy-server` and `mtproto-proxy` still dial Telegram direct.
    Clear with `raw set-upstream --clear`.
  - WARP egress: `raw set-egress warp` registers a free Cloudflare WARP device
    and routes client traffic out through it (wireguard endpoint `warp`, route
    `final`, fail-closed if WARP is down). Use it on cascade exit nodes.
    `ru-blocked-all` exits direct from the node, and BitTorrent stays on WARP.
    An active upstream overrides WARP egress. Clear with `raw set-egress --clear`.
  - Telegram routing: `raw set-telegram-route --on` / `--off` (off by default).
    On a cascade entry node, it pins Telegram CIDRs and domains to `upstream`
    before RU rules, stops local `mtproto-proxy`, and forwards `tproxy-server`
    through `sing-box` `webproxy-cascade` from `127.0.0.1:2397` through
    `upstream` to `127.0.0.1:2398` on the exit node. On a WARP exit node, it
    routes Telegram CIDRs, Telegram domains, and `127.0.0.1:2398` direct
    instead of WARP. Every exit node in the cascade must accept the entry node's
    32-hex `webproxy_secret` via `raw set-webproxy-secrets <hex>...` (up to 15
    extra; `--clear` removes them), which keeps `mtproto-proxy` running on
    `127.0.0.1:2398` even when `raw set-webproxy --off` disables `tproxy-server`
    and nginx `/api/v1/`.
  - Rule sets refresh every 24h via sing-box (`cache.db`). Fallback copies in
    `/usr/share/uncut/rules` serve when no cached copy exists and a download fails.
- Client toggle: `raw disable <name>` and `raw enable <name>` (and TUI
  `Client Details`) turn a client off in `sing-box` and empty its subscription
  while preserving its UUID, AWG keys, and subscription URL.
- Backups: `raw backup` writes `backup_<timestamp>.db` in `--data-dir`;
  `raw restore <file> --yes` restores it and rebuilds configs.
- Change node tag: set a non-empty `TAG=` in `deployments/.env` and recreate the
  container (empty `TAG=` is ignored by setup).
- `DOMAIN=` in `.env` only seeds a fresh node; change domains via
  `raw change-domain --yes`, then update `DOMAIN=` to match.
- Commands update SQLite and ask the daemon to reload; when the daemon is down,
  they report it and changes apply on its next start.
- Re-running `install.sh` rewrites `.env` from flags. Never use it to update.
- Host layer (ufw, `$HOP/udp` redirect onto 443, `AWGPORT/udp`, optional `TLSPORT/tcp` redirect onto 443, fail2ban, time
  sync) lives in `deployments/host.sh`. It is idempotent and resets ufw to the
  node rule set. Re-run it after changing ports:
  `curl -fsSL https://raw.githubusercontent.com/rawizhere/uncut-core/main/deployments/host.sh | HOP=<from:to> AWGPORT=<port> TLSPORT=<port> sh`.
  Never install `iptables-persistent`, because `apt` removes `ufw` for it.

## Breaking operations

These overwrite or invalidate issued client state and links, and refuse to run
without `--yes`. Run them only on explicit operator request:

- `raw rotate-paths` regenerates all transport paths and invalidates every issued link.
- `raw change-domain` sets a new domain and requests a fresh certificate.
- `raw set-sni` sets a new Reality SNI (`--host` or arg).
- `raw set-mtproto-tls` changes or clears the MTProto FakeTLS mask (`--domain`).
- `raw set-obfs` changes or clears Hysteria2 salamander obfs (`--clear`).
- `raw set-hop-ports` sets a new Hysteria2 UDP hop range (`from:to`); issued `hy2://` links keep the old `mport=` range.
- `raw set-awg-port` sets a new AmneziaWG UDP port and invalidates issued `wireguard://` links.
- `raw set-tls-port` sets a new external TCP TLS port for links, subscriptions, DoH, and Telegram proxy URLs (0 or 443 resets to 443).
- `raw del`, `raw rotate-sub` affect one client.
- `raw restore <file>` replaces SQLite settings and clients from a backup.
