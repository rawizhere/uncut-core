#!/bin/sh
# Idempotent host setup: time sync, conntrack, BBR, ufw, port redirects, and fail2ban.
set -eu

REF=${REF:-main}
RAW=https://raw.githubusercontent.com/rawizhere/uncut-core/$REF/deployments
HOP=${HOP:-20000:30000}
AWGPORT=${AWGPORT:-45820}
TLSPORT=${TLSPORT:-443}
IGNOREIP=${IGNOREIP:-}
LOGS=/opt/uncut/data/logs/nginx
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)

if [ "$(id -u)" != 0 ]; then
	echo "run as root" >&2
	exit 1
fi

valid_port() {
	case "$1" in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

case "$HOP" in
	*:*)
		HOP_START=${HOP%:*}
		HOP_END=${HOP#*:}
		if ! valid_port "$HOP_START" || ! valid_port "$HOP_END" || [ "$HOP_START" -ge "$HOP_END" ]; then
			echo "invalid HOP range: $HOP (expected from:to)" >&2
			exit 1
		fi
		;;
	*)
		echo "invalid HOP range: $HOP (expected from:to)" >&2
		exit 1
		;;
esac
if ! valid_port "$AWGPORT"; then
	echo "invalid AWGPORT: $AWGPORT" >&2
	exit 1
fi
if ! valid_port "$TLSPORT"; then
	echo "invalid TLSPORT: $TLSPORT" >&2
	exit 1
fi

SSH_PORTS=$(sshd -T 2>/dev/null | awk '/^port /{print $2}' | sort -u)
if [ -z "$SSH_PORTS" ]; then
	echo "cannot read the sshd port, refusing to touch the firewall" >&2
	exit 1
fi

if [ "$TLSPORT" != 443 ]; then
	if [ "$TLSPORT" = 80 ]; then
		echo "TLSPORT=$TLSPORT conflicts with HTTP (80)" >&2
		exit 1
	fi
	for p in $SSH_PORTS; do
		if [ "$TLSPORT" = "$p" ]; then
			echo "TLSPORT=$TLSPORT conflicts with SSH ($p)" >&2
			exit 1
		fi
	done
fi

apply_sysctl() {
	key=$1
	val=$2
	path="/proc/sys/$(printf '%s' "$key" | tr '.' '/')"
	if [ -e "$path" ]; then
		sysctl -w "$key=$val" >/dev/null 2>&1 || true
	fi
}

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# iptables-persistent conflicts with ufw, so ufw owns filter rules and systemd owns nat redirects.
apt-get install -y -qq ufw fail2ban jq >/dev/null
apt-get purge -y -qq iptables-persistent netfilter-persistent >/dev/null 2>&1 || true

# Keep host clock synced so sing-box timers and TLS checks do not drift.
if ! systemctl is-active --quiet chrony && ! systemctl is-active --quiet systemd-timesyncd; then
	apt-get install -y -qq chrony >/dev/null 2>&1 || true
	systemctl enable --now chrony 2>/dev/null || systemctl enable --now systemd-timesyncd 2>/dev/null || true
fi

echo "==> conntrack"
modprobe nf_conntrack 2>/dev/null || true
apply_sysctl net.netfilter.nf_conntrack_max 65536
if [ -f /sys/module/nf_conntrack/parameters/hashsize ]; then
	echo 16384 > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true
fi
mkdir -p /etc/modprobe.d
printf 'options nf_conntrack hashsize=16384\n' > /etc/modprobe.d/uncut-conntrack.conf
apply_sysctl net.ipv4.tcp_tw_reuse 1
apply_sysctl net.netfilter.nf_conntrack_tcp_timeout_time_wait 30
apply_sysctl net.netfilter.nf_conntrack_tcp_timeout_fin_wait 60
apply_sysctl net.netfilter.nf_conntrack_tcp_timeout_close_wait 45
apply_sysctl net.netfilter.nf_conntrack_udp_timeout_stream 60
printf 'net.netfilter.nf_conntrack_max = 65536\nnet.ipv4.tcp_tw_reuse = 1\nnet.netfilter.nf_conntrack_tcp_timeout_time_wait = 30\nnet.netfilter.nf_conntrack_tcp_timeout_fin_wait = 60\nnet.netfilter.nf_conntrack_tcp_timeout_close_wait = 45\nnet.netfilter.nf_conntrack_udp_timeout_stream = 60\n' > /etc/sysctl.d/99-uncut-conntrack.conf

echo "==> network tuning (bbr, udp and tcp socket buffers)"
modprobe tcp_bbr 2>/dev/null || true
apply_sysctl net.core.rmem_max 16777216
apply_sysctl net.core.wmem_max 16777216
apply_sysctl net.core.default_qdisc fq
apply_sysctl net.ipv4.tcp_congestion_control bbr
apply_sysctl net.ipv4.tcp_rmem "4096 262144 16777216"
apply_sysctl net.ipv4.tcp_wmem "4096 262144 16777216"
apply_sysctl net.ipv4.tcp_slow_start_after_idle 0
apply_sysctl net.ipv4.tcp_notsent_lowat 16384
apply_sysctl net.ipv4.tcp_mtu_probing 1
apply_sysctl net.core.somaxconn 4096
apply_sysctl net.core.netdev_max_backlog 4096
apply_sysctl vm.min_free_kbytes 32768
apply_sysctl vm.swappiness 10
printf 'net.core.rmem_max = 16777216\nnet.core.wmem_max = 16777216\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\nnet.ipv4.tcp_rmem = 4096 262144 16777216\nnet.ipv4.tcp_wmem = 4096 262144 16777216\nnet.ipv4.tcp_slow_start_after_idle = 0\nnet.ipv4.tcp_notsent_lowat = 16384\nnet.ipv4.tcp_mtu_probing = 1\nnet.core.somaxconn = 4096\nnet.core.netdev_max_backlog = 4096\nvm.min_free_kbytes = 32768\nvm.swappiness = 10\n' > /etc/sysctl.d/99-uncut-network.conf

echo "==> firewall"
ufw --force reset >/dev/null
rm -f /etc/ufw/*.rules.[0-9]*
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
for p in $SSH_PORTS; do
	ufw allow "$p/tcp" >/dev/null
done
for rule in 80/tcp 443/tcp 443/udp "$AWGPORT/udp" "$HOP/udp"; do
	ufw allow "$rule" >/dev/null
done
if [ "$TLSPORT" != 443 ]; then
	ufw allow "$TLSPORT/tcp" >/dev/null
fi
ufw --force enable >/dev/null
if ! ufw status | grep -q "Status: active"; then
	ufw disable >/dev/null
	ufw --force enable >/dev/null
fi
ufw status | grep -q "Status: active" || { echo "ufw did not activate" >&2; exit 1; }

cat > /etc/systemd/system/uncut-hop.service <<EOF
[Unit]
Description=Hysteria2 port hopping: UDP $HOP onto 443

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -t nat -S PREROUTING | while read -r op chain rest; do case "\$op \$chain \$rest" in "-A PREROUTING "*"-p udp"*"-j REDIRECT --to-ports 443"*) iptables -t nat -D "\$chain" \$rest ;; esac; done; iptables -t nat -A PREROUTING -p udp --dport $HOP -j REDIRECT --to-ports 443; if command -v ip6tables >/dev/null 2>&1 && ip6tables -t nat -S PREROUTING >/dev/null 2>&1; then ip6tables -t nat -S PREROUTING | while read -r op chain rest; do case "\$op \$chain \$rest" in "-A PREROUTING "*"-p udp"*"-j REDIRECT --to-ports 443"*) ip6tables -t nat -D "\$chain" \$rest ;; esac; done; ip6tables -t nat -A PREROUTING -p udp --dport $HOP -j REDIRECT --to-ports 443; fi'

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable uncut-hop.service >/dev/null 2>&1
systemctl restart uncut-hop.service

if [ "$TLSPORT" != 443 ]; then
	cat > /etc/systemd/system/uncut-tls-port.service <<EOF
[Unit]
Description=External TLS port redirect: TCP $TLSPORT onto 443

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -t nat -S PREROUTING | while read -r op chain rest; do case "\$op \$chain \$rest" in "-A PREROUTING "*"-p tcp"*"-j REDIRECT --to-ports 443"*) iptables -t nat -D "\$chain" \$rest ;; esac; done; iptables -t nat -A PREROUTING -p tcp --dport $TLSPORT -j REDIRECT --to-ports 443; if command -v ip6tables >/dev/null 2>&1 && ip6tables -t nat -S PREROUTING >/dev/null 2>&1; then ip6tables -t nat -S PREROUTING | while read -r op chain rest; do case "\$op \$chain \$rest" in "-A PREROUTING "*"-p tcp"*"-j REDIRECT --to-ports 443"*) ip6tables -t nat -D "\$chain" \$rest ;; esac; done; ip6tables -t nat -A PREROUTING -p tcp --dport $TLSPORT -j REDIRECT --to-ports 443; fi'

[Install]
WantedBy=multi-user.target
EOF
	systemctl daemon-reload
	systemctl enable uncut-tls-port.service >/dev/null 2>&1
	systemctl restart uncut-tls-port.service
else
	systemctl disable --now uncut-tls-port.service >/dev/null 2>&1 || true
	rm -f /etc/systemd/system/uncut-tls-port.service
	systemctl daemon-reload
	for t in iptables ip6tables; do
		if command -v "$t" >/dev/null 2>&1 && "$t" -t nat -S PREROUTING >/dev/null 2>&1; then
			"$t" -t nat -S PREROUTING | while read -r op chain rest; do
				case "$op $chain $rest" in
					"-A PREROUTING "*"-p tcp"*"-j REDIRECT --to-ports 443"*) "$t" -t nat -D "$chain" $rest ;;
				esac
			done
		fi
	done
fi

echo "==> fail2ban"
mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d "$LOGS"
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/fail2ban/filter.d/uncut-honeypot.conf" ] && [ -f "$SCRIPT_DIR/fail2ban/jail.d/uncut-nginx.local" ]; then
	cp "$SCRIPT_DIR/fail2ban/filter.d/uncut-honeypot.conf" /etc/fail2ban/filter.d/uncut-honeypot.conf
	cp "$SCRIPT_DIR/fail2ban/jail.d/uncut-nginx.local" /etc/fail2ban/jail.d/uncut-nginx.local
else
	curl -fsSL "$RAW/fail2ban/filter.d/uncut-honeypot.conf" -o /etc/fail2ban/filter.d/uncut-honeypot.conf
	curl -fsSL "$RAW/fail2ban/jail.d/uncut-nginx.local" -o /etc/fail2ban/jail.d/uncut-nginx.local
fi
# fail2ban refuses to start when a jail's log file is missing before nginx first runs.
touch "$LOGS/access.log" "$LOGS/error.log"
SSH_PORTS_CSV=$(printf '%s\n' $SSH_PORTS | paste -sd ',' -)
if [ "$SSH_PORTS_CSV" != 22 ]; then
	printf '[sshd]\nport = %s\n' "$SSH_PORTS_CSV" > /etc/fail2ban/jail.d/sshd-port.local
else
	rm -f /etc/fail2ban/jail.d/sshd-port.local
fi
if [ -n "$IGNOREIP" ]; then
	printf '[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 %s\n' "$IGNOREIP" > /etc/fail2ban/jail.d/99-ignoreip.local
fi
systemctl enable fail2ban >/dev/null 2>&1
systemctl restart fail2ban

if [ "$TLSPORT" != 443 ]; then
	echo "host layer applied: ufw allows ssh($SSH_PORTS_CSV)/tcp 80/tcp 443/tcp $TLSPORT/tcp 443/udp $AWGPORT/udp $HOP/udp (TCP $TLSPORT -> 443)"
else
	echo "host layer applied: ufw allows ssh($SSH_PORTS_CSV)/tcp 80/tcp 443/tcp 443/udp $AWGPORT/udp $HOP/udp"
fi
