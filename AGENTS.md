# AGENTS.md

Operator and navigation guide for `uncut-core`: one Go binary (`raw`) renders nginx, sing-box, and tproxy configs from a local SQLite store, serves subscriptions and a TUI, and ships in one container.

## Read first (by task)

- Touching any live VPS, home router, or monitoring host → read `docs/fleet.md` (local, gitignored, if present).
- Deploying a new node or running `raw` operational commands (cascade, WARP, Telegram routing, host layer) → read `deployments/OPERATIONS.md`.
- Debugging `sing-box` memory leaks / OOM → read `docs/singbox-leak-oom.md` (if present).
- Debugging DPI camouflage or MTProto FakeTLS → read `docs/camouflage.md` or `docs/mtproxy-tls.md` (if present).

## Codebase & host layout

- `cmd/uncut/main.go` — CLI commands and the `breaking()` `--yes` wrapper.
- `internal/config/` — protocol sets (`DefaultProtocols`), `LoopbackPorts`, and settings.
- `internal/db/` — SQLite store and numbered schema migrations.
- `internal/core/` — client lifecycles, AmneziaWG key/IP allocation, subscription generation.
- `internal/setup/` — bootstrap, settings loading, `RebuildAll`, daemon reload triggers.
- `internal/nodeops/` — daemon loop, `raw doctor`, and command handlers.
- `internal/nginx/` and `internal/singbox/` — service config renderers (unit tests in `internal/singbox/upstream_test.go`, `telegram_test.go`).
- `internal/supervisor/` — child process manager (`sing-box`, `nginx`, `mtproto-proxy`, `tproxy-server`, `coredns`).
- `internal/transport/` and `internal/links/` — random transport paths and Telegram proxy links.
- `internal/tui/` — interactive `raw menu`.
- `deployments/` — `Dockerfile`, `docker-compose.yml`, `install.sh`, `host.sh`, `start.sh`, `logrotate.conf`, `fail2ban/`, `OPERATIONS.md`.
- Live node paths: compose dir `/opt/uncut/uncut-core/deployments` (`.env`), volumes `/opt/uncut/data` (`uncut.db`, `logs/`, backups) and `/opt/uncut/install` (`/opt/sing-box` in container: `config.json`, `certs/`, optional `bin/sing-box`), container nginx stream `/etc/nginx/stream-conf.d/uncut-stream.conf`, subscriptions `/var/www/cdn/subs/<sub_hash>` (base64).
- `raw list --json` returns `{clients:[{name, uuid, sub_hash, subscription, protocols, disabled}], domain, mtproto_raw_secret}` without links; decode links via `docker exec uncut-node base64 -d /var/www/cdn/subs/<sub_hash>`.

## Local checks before push

Run `make check` (runs `gofmt -l`, `go mod tidy -diff`, `go build ./...`, `go vet ./...`, `golangci-lint run ./...`, `go test ./...`, and `sh -n deployments/*.sh`).

## Breaking operations

These overwrite or invalidate issued client state and links, and refuse to run without `--yes`. Run them only on explicit operator request:

- `raw rotate-paths` — regenerates all transport paths, invalidates every issued link.
- `raw change-domain` — sets a new domain and requests a fresh certificate.
- `raw set-sni` — sets a new Reality SNI (`--host` or arg).
- `raw set-mtproto-tls` — changes or clears the MTProto FakeTLS mask (`--domain`).
- `raw set-obfs` — changes or clears Hysteria2 salamander obfs (`--clear`).
- `raw set-hop-ports` — sets a new Hysteria2 UDP hop range (`from:to`); issued `hy2://` links keep the old `mport=` range.
- `raw set-awg-port` — sets a new AmneziaWG UDP port, invalidates issued `wireguard://` links.
- `raw set-tls-port` — sets a new external TCP TLS port for links, subscriptions, DoH, and Telegram proxy URLs (`0` or `443` resets to `443`).
- `raw del`, `raw rotate-sub` — affect one client.
- `raw restore <file>` — replaces SQLite settings and clients from a backup.
