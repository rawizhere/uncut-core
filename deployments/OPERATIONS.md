# Node Deployment & Operations

Generic runbook for deploying and operating `uncut-core` nodes.

## Deploying a node on a server

Collect all 6 answers from the operator before running any host command:

1. SSH access: user, host, port.
2. Domain that already has a DNS-only A record (and optionally AAAA) pointing to that server.
   A Cloudflare-proxied record breaks the transports.
3. Email for Let's Encrypt.
4. Node tag, a short label appended to client links (default: `de`).
5. Fresh server, or a previous release on it (clean it first, see below).
6. MTProto FakeTLS mask domain, if wanted; pick a well-known non-Russian site.

Then run these steps in order:

```sh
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
# Optional roles: --upstream '<hy2:// or vless:// link>' (repeat, preferred first) for a cascade
# entry, --egress warp for an exit through Cloudflare WARP; both are set after start.

# 3. Verify, stopping at the first failure:
docker ps --format '{{.Names}} {{.Status}}'   # uncut-node, healthy
docker exec uncut-node raw doctor             # all PASS
ufw status                                    # ssh, 80/tcp, 443/tcp, 443/udp, AWGPORT/udp, HOP/udp (+ TLSPORT/tcp if set)
fail2ban-client status                        # sshd + uncut-dos + uncut-honeypot
```

`raw doctor` (`--json` for a machine-readable list) checks the daemon, configs,
DNS (an optional AAAA must match the host's global IPv6), ports, certificate,
transports, the Telegram bridge, egress (WARP or upstream: checks exit IP and downloads 64 KB
under 2s through loopback socks inbound `egress-probe` on `127.0.0.1:2400`), subscriptions,
sysctls, and swap. Host-level `ufw` and `fail2ban` live outside the container, hence those last two checks.

```sh
# 4. Add clients and report URLs to the operator:
docker exec uncut-node raw add <name>
docker exec uncut-node raw list --json        # subscription URLs
docker exec uncut-node raw info               # doh, tg web proxy, mtproto
```

## Node operations (quick reference)

- **Update:** run `docker compose pull && docker compose up -d` from `/opt/uncut/uncut-core/deployments` on the node. State lives in bind-backed volumes, so recreation is safe. Re-running `install.sh` rewrites `.env` from flags; never use it to update.
- **`sing-box` binary:** container image ships `sing-box-extended` built with `patches/sing-vmess-muxfix.patch`. `raw singbox-version <ver>` installs an unpatched upstream binary to `/opt/sing-box/bin/sing-box`, shadowing the image binary. Run `raw singbox-version --reset` to return to the patched image binary.
- **Protocols:** `raw set-protocols --protocols ...` (and TUI `6. Inbound Protocols`) toggles active server transports.
- **Telegram Web Proxy:** `raw set-webproxy --off` / `--on` stops or starts `tproxy-server` + `mtproto-proxy` and removes or restores the `/?bridge=` nginx route while keeping `webproxy_secret` intact.
- **Private DoH:** `raw set-doh --off` / `--on` stops or starts `coredns` and removes or restores the nginx `/dns-query` route (saves ~30-50 MiB RAM on exit nodes).
- **DNS:** `raw set-dns [--upstream ...] [--awg ...]` shows or overrides CoreDNS DoT upstreams and AmneziaWG client DNS IPs (`--clear` resets to defaults).
- **Cascade & Egress** (also in TUI `15. Cascade & Egress`):
  - **Cascade:** `raw set-upstream '<link>' ['<link>'...]` routes all sing-box inbounds through `hy2://` or `vless://` links (`urltest` `2m`/`100ms`, `gstatic.com/generate_204`). Domain `hy2://` expands into IPv6 then IPv4 members. RU traffic (`ru-only`, `.ru`/`.рф`/`.su`, `geoip-ru`) stays direct; `ru-blocked-all` and the rest go upstream. Clear with `raw set-upstream --clear`.
  - **WARP egress:** `raw set-egress warp` registers a free Cloudflare WARP device and routes client traffic through it (fail-closed if WARP is down; `ru-blocked-all` exits direct, BitTorrent stays on WARP). Active upstream overrides WARP. Clear with `raw set-egress --clear`.
  - **Telegram routing:** `raw set-telegram-route --on` / `--off` (off by default). On a cascade entry node, pins Telegram CIDRs/domains to `upstream`, stops local `mtproto-proxy`, and forwards `tproxy-server` (`127.0.0.1:2397`) through `upstream` to `127.0.0.1:2398` on the exit. On a WARP exit node, routes Telegram + `127.0.0.1:2398` direct. Every exit must accept the entry's 32-hex `webproxy_secret` via `raw set-webproxy-secrets <hex>...` (keeps backend `mtproto-proxy` running even when `set-webproxy --off`).
  - **Rule sets:** refresh every 24h via `sing-box` (`cache.db`); fallback copies live in `/usr/share/uncut/rules`.
- **Client toggle:** `raw disable <name>` / `raw enable <name>` turns a client off in `sing-box` and empties its subscription while preserving UUID, AWG keys, and `sub_hash`.
- **Backups:** `raw backup` writes `backup_<timestamp>.db` in `--data-dir`; `raw restore <file> --yes` restores it and rebuilds configs.
- **Tag & domain:** set non-empty `TAG=` in `deployments/.env` and recreate the container (empty `TAG=` is ignored). `DOMAIN=` in `.env` only seeds a fresh node; change domains via `raw change-domain --yes`, then update `DOMAIN=`.
- **Host layer:** `deployments/host.sh` (ufw, `$HOP/udp` redirect onto 443, `AWGPORT/udp`, optional `TLSPORT/tcp` redirect onto 443, fail2ban with optional `IGNOREIP`, time sync) is idempotent and resets ufw to the node rule set. Re-run after changing ports:
  `curl -fsSL https://raw.githubusercontent.com/rawizhere/uncut-core/main/deployments/host.sh | HOP=<from:to> AWGPORT=<port> TLSPORT=<port> IGNOREIP="<ip1> <ip2>" sh`.
  Never install `iptables-persistent` (`apt` removes `ufw` for it).
