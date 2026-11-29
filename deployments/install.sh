#!/bin/sh
# Uncut Core node bootstrap: one command deploys the whole node. curl -fsSL https://raw.githubusercontent.com/rawizhere/uncut-core/main/deployments/install.sh \ | sh -s -- --domain node-eu-1.example.com --email admin@example.com Flags: --domain FQDN        required: the node's public domain (DNS A record must point here) --email ADDR         required: ACME account email --tag TAG            optional: label tail on client links (default: de) --tz ZONE            optional: timezone (default: Europe/Moscow) --ref GITREF         optional: branch/tag to fetch (default: main) --image IMAGE        optional: pull a prebuilt image instead of building --dir DIR            optional: install root (default: /opt/uncut) --upstream LINK      optional, repeatable: cascade entry, send client traffic through these hy2:// or vless:// links, preferred first --egress warp        optional: exit client traffic through Cloudflare WARP

set -eu

DIR=/opt/uncut
REF=main
IMAGE=
DOMAIN=
EMAIL=
TAG=de
TZ=Europe/Moscow
BANDWIDTH=500
UPSTREAMS=
EGRESS=

usage() {
	echo "usage: install.sh --domain FQDN --email ADDR [--bandwidth MBPS] [--tag TAG] [--tz ZONE] [--ref REF] [--image IMAGE] [--dir DIR] [--upstream LINK]... [--egress warp]" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--domain) DOMAIN=$2; shift 2 ;;
	--email) EMAIL=$2; shift 2 ;;
	--bandwidth) BANDWIDTH=$2; shift 2 ;;
	--tag) TAG=$2; shift 2 ;;
	--tz) TZ=$2; shift 2 ;;
	--ref) REF=$2; shift 2 ;;
	--image) IMAGE=$2; shift 2 ;;
	--dir) DIR=$2; shift 2 ;;
	--upstream) UPSTREAMS="$UPSTREAMS
$2"; shift 2 ;;
	--egress) EGRESS=$2; shift 2 ;;
	--help) usage ;;
	*) usage ;;
	esac
done

[ -n "$DOMAIN" ] || usage
[ -n "$EMAIL" ] || usage
case "$EGRESS" in "" | warp) ;; *) usage ;; esac

if [ "$(id -u)" != 0 ]; then
	echo "run as root (or pipe to: sudo sh)" >&2
	exit 1
fi

# Docker: install when missing.
if ! command -v docker >/dev/null 2>&1; then
	echo "==> installing docker"
	curl -fsSL https://get.docker.com | sh
fi
if ! docker compose version >/dev/null 2>&1; then
	echo "docker compose plugin missing" >&2
	exit 1
fi

# The compose bind volumes need the device dirs before the first up.
mkdir -p "$DIR/data" "$DIR/install"

if ! command -v git >/dev/null 2>&1; then
	if command -v apt-get >/dev/null 2>&1; then
		echo "==> installing git"
		export DEBIAN_FRONTEND=noninteractive
		apt-get update -qq >/dev/null
		apt-get install -y -qq git >/dev/null
	else
		echo "git missing; install git first" >&2
		exit 1
	fi
fi

# Fetch the repository that carries the compose file and the build context.
SRC="$DIR/uncut-core"
if [ -d "$SRC/.git" ]; then
	git -C "$SRC" fetch --depth 1 origin "$REF"
	git -C "$SRC" checkout --detach FETCH_HEAD
else
	git clone --depth 1 --branch "$REF" https://github.com/rawizhere/uncut-core "$SRC"
fi

# Host layer: time sync, ufw, port hopping, fail2ban (apt systems).
if command -v apt-get >/dev/null 2>&1; then
	REF=$REF sh "$SRC/deployments/host.sh"
else
	echo "apt-get not found: set up ufw, the UDP 20000:30000 redirect and fail2ban by hand (see deployments/host.sh)" >&2
fi

# Best-effort sanity: the domain should resolve to this host's public address.
PUBIP=$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)
DOMIP=$(getent hosts "$DOMAIN" 2>/dev/null | awk '{print $1; exit}' || true)
if [ -n "$PUBIP" ] && [ -n "$DOMIP" ] && [ "$PUBIP" != "$DOMIP" ]; then
	echo "WARNING: $DOMAIN resolves to $DOMIP but this host's address is $PUBIP" >&2
fi

# .env from flags.
ENVFILE="$SRC/deployments/.env"
{
	echo "DOMAIN=$DOMAIN"
	echo "EMAIL=$EMAIL"
	echo "TAG=$TAG"
	echo "TZ=$TZ"
	echo "BANDWIDTH=$BANDWIDTH"
	echo "LOG_LEVEL=info"
} > "$ENVFILE"

cd "$SRC/deployments"

echo "==> building and starting the node"
if [ -n "$IMAGE" ]; then
	UNCUT_IMAGE=$IMAGE docker compose up -d
else
	docker compose up -d --build
fi

echo "==> waiting for the node to come up"
i=0
while [ $i -lt 120 ]; do
	if curl -fsS --max-time 3 http://127.0.0.1:8088/healthz >/dev/null 2>&1; then
		break
	fi
	i=$((i + 1))
	sleep 1
done
if [ $i -ge 120 ]; then
	echo "node did not answer /healthz in 120s; logs:" >&2
	docker compose logs --tail 50 uncut >&2 || true
	exit 1
fi

echo "node is up."

# Roles live in the store, not .env: set them once the daemon answers, as an operator would.
if [ -n "$UPSTREAMS" ]; then
	echo "==> cascade entry: setting upstream"
	(IFS='
'
		set -f
		docker exec uncut-node raw set-upstream $UPSTREAMS)
fi
if [ -n "$EGRESS" ]; then
	echo "==> egress: $EGRESS"
	docker exec uncut-node raw set-egress "$EGRESS"
fi

echo "next steps:"
echo "  docker exec uncut-node raw info                 # revision, cert expiry, proxy links"
echo "  docker exec uncut-node raw add <name>           # add a client, prints its subscription URL"
