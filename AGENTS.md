# AGENTS.md

Operator and navigation guide for `uncut-core`: one Go binary (`raw`) renders nginx, sing-box, and tproxy configs from a local SQLite store, writes subscriptions for nginx and provides a TUI, and ships in one container.

## Read first (by task)

- Touching any live VPS, home router, or monitoring host → read `docs/fleet.md` (local, gitignored, if present).
- Deploying a new node or running `raw` operational commands (cascade, WARP, Telegram routing, host layer) → read `deployments/OPERATIONS.md`.
- Debugging `sing-box` memory leaks / OOM → read `docs/singbox-leak-oom.md` (if present).
- Debugging DPI camouflage or MTProto FakeTLS → read `docs/camouflage.md` or `docs/mtproxy-tls.md` (if present).

## Codebase & host layout

- `cmd/uncut/main.go` — CLI commands and the `breaking()` `--yes` wrapper.
- `internal/config/` — protocol sets (`DefaultProtocols`), `LoopbackPorts`, and settings.
- `internal/db/` — SQLite store and numbered schema migrations.
- `internal/setup/` — bootstrap, client/AWG key provisioning, IP sync, settings loading, `RebuildAll`, and subscription publishing.
- `internal/nodeops/` — daemon loop and process reconciliation in `daemon.go`, diagnostics in `doctor.go`, commands in `clients.go`, `protocols.go`, `maintenance.go` and `nodeops.go`.
- `internal/nginx/` and `internal/singbox/` — service config renderers (unit tests in `internal/singbox/upstream_test.go`, `telegram_test.go`).
- `internal/supervisor/` — child process manager (`sing-box`, `nginx`, `mtproto-proxy`, `tproxy-server`, `coredns`).
- `internal/transport/` and `internal/links/` — random transport paths, client links, subscriptions, AmneziaWG `.conf`, Telegram proxy URLs, and ASCII QR codes.
- `internal/tui/` — interactive `raw menu`, client details, maintenance and egress screens. Use the same nodeops handlers as the CLI.
- `internal/acme/` — certificate issuance and renewal in the final third of certificate lifetime. `internal/updater/` selects the optional volume binary ahead of the patched image build.
- `internal/tproxy/` — bridge files, token provisioning and backend checks. `internal/system/` collects host information.
- `patches/sing-vmess-muxfix.patch` — applied during the image build. Its regression test runs during that build. `patches/sing-box-reload-leak.patch` frees the endpoints sing-box builds only to check a config on reload, covered by `TestReload` in `internal/leaktest`. Check Dockerfile pins together with the patches. A volume override survives image updates.
- `internal/leaktest/` — abandons client sessions on every protocol except AmneziaWG against a real nginx and sing-box. Skipped by `go test`, run it on a built image with `deployments/leaktest.sh <image> [sessions]`.
- `deployments/` — `Dockerfile`, `docker-compose.yml`, `install.sh`, `host.sh`, `start.sh`, `leaktest.sh`, `logrotate.conf`, `fail2ban/`, `OPERATIONS.md`.
- Live node paths: compose dir `/opt/uncut/uncut-core/deployments` (`.env`), volumes `/opt/uncut/data` (`uncut.db`, `logs/`, backups) and `/opt/uncut/install` (`/opt/sing-box` in container: `config.json`, `certs/`, optional `bin/sing-box`), container nginx stream `/etc/nginx/stream-conf.d/uncut-stream.conf`, subscriptions `/var/www/cdn/subs/<sub_hash>` (base64).
- `raw list --json` returns `clients`, `domain` and `mtproto_raw_secret`. Each client has `name`, `uuid`, `sub_hash`, `subscription` and optional `protocols`, `protocols_explicit`, `disabled`, `egress`. Keep credentials, QR payloads and private keys out of logs and examples.

## Changing behavior

- Trace a new setting through `internal/config/settings.go` (`Key*`, `ParseSettings`, validators), `setup.Bootstrap`, the affected renderers and `nodeops.Node`. Append schema migrations in order. Update CLI help, the TUI and README together.
- Use `config.EffectiveProtocols` for client access and link rendering. Inheritance follows the server set. Disabled clients retain their token and get an empty file. WARP client overrides use `direct` or the empty stored value for `inherit`. Check both authenticated users and AWG addresses when changing routing.
- `setup.ReadSnapshot` reads clients and settings in one transaction. `setup/rebuild.go` checks generated files and calls the daemon to activate services. `setup/files.go` journals replacements and publishes subscriptions. Keep the same snapshot through all three steps.
- The daemon serializes rebuilds on a `0600` Unix socket (`daemon.sock` in the data directory). Loopback port 8088 serves only read-only `/healthz`, which reports managed processes. `raw doctor --json` also checks the applied revision and subscription contents. The marker `applied.rev` belongs to the data directory. It differs from the transport path revision.
- Deployment uses host networking. Port changes also affect `deployments/host.sh` and its `HOP`, `AWGPORT` and `TLSPORT` settings. Compose bind paths are fixed in `deployments/docker-compose.yml`. The installer rewrites `.env`.

## Local checks before push

Run `make check` (runs `gofmt -l`, `go mod tidy -diff`, `go build ./...`, `go vet ./...`, `golangci-lint run ./...`, `go test ./...`, and `sh -n deployments/*.sh`).

For supervisor or rebuild changes, run `go test -race -count=1 ./...`. Measure subscription writes with `go test ./internal/setup -run '^$' -bench BenchmarkSubscriptions -benchmem`. The tests simulate service activation. They do not run production daemons.

## Breaking operations

These overwrite or invalidate issued client state and links, and refuse to run without `--yes`. Run them only on explicit operator request:

- `raw rotate-paths` — regenerates all transport paths, invalidates every issued link.
- `raw change-domain` — sets a new domain and requests a fresh certificate.
- `raw set-sni` — sets a new Reality SNI (`--host` or arg).
- `raw set-mtproto-tls` — changes or clears the MTProto FakeTLS mask (`<domain>` / `--domain`, or `--clear`).
- `raw set-obfs` — changes or clears Hysteria2 salamander obfs (`--clear`).
- `raw set-hop-ports` — sets a new Hysteria2 UDP hop range (`from:to`); issued `hy2://` links keep the old `mport=` range.
- `raw set-awg-port` — sets a new AmneziaWG UDP port, invalidates issued `wireguard://` links.
- `raw set-tls-port` — sets a new external TCP TLS port for links, subscriptions, DoH, and Telegram proxy URLs (`0` or `443` resets to `443`).
- `raw del`, `raw rotate-sub` — affect one client.
- `raw restore <file>` — replaces SQLite settings and clients from a backup.
