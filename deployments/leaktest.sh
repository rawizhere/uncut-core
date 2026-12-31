#!/bin/sh
set -eu
image=${1:?usage: leaktest.sh <image> [sessions]}
sessions=${2:-50}
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=$(docker image inspect --format '{{.Architecture}}' "$image") \
    go test -c -o "$tmp/leak.test" ./internal/leaktest

pids=""
for proto in xhttp-stealth vless-ws vless-httpupgrade vless-grpc vless-reality hysteria2 reload; do
    run="TestAbandonedSessions/^$proto\$"
    [ "$proto" != reload ] || run=TestReload
    docker run --rm --entrypoint /leak.test --ulimit nofile=200000 -v "$tmp/leak.test:/leak.test:ro" \
        -e LEAKTEST_SINGBOX=/usr/local/bin/sing-box -e LEAKTEST_SESSIONS="$sessions" \
        "$image" -test.v -test.timeout 3h -test.run "$run" >"$tmp/$proto.log" 2>&1 &
    pids="$pids $!"
done
failed=0
for pid in $pids; do
    wait "$pid" || failed=1
done
cat "$tmp"/*.log
exit "$failed"
