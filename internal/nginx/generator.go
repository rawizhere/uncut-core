package nginx

import (
	"cmp"
	"fmt"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/rawizhere/uncut-core/internal/config"
)

const (
	subsZoneName = "anti_subs"
	subsRate     = "10r/s"
	dohZoneName  = "anti_doh"
	dohRate      = "50r/s"

	DefaultConfDir = "/etc/nginx/conf.d"
	// StreamConfDir sits at nginx MAIN context; conf.d is http-only.
	StreamConfDir  = "/etc/nginx/stream-conf.d"
	StreamFileName = "uncut-stream.conf"
)

// RenderOptions supplies the persisted settings and filesystem layout for pure nginx config rendering.
type RenderOptions struct {
	Settings      config.Settings
	InstallDir    string
	SubsDir       string
	LogDir        string
	WebRoot       string
	ConfDir       string
	StreamConfDir string
	HasCert       bool
}

// nginx rejects map_hash_bucket_size after any map.
const limitsConf = `map_hash_bucket_size 64;
map $remote_addr $uncut_limit_key {
    default   $binary_remote_addr;
    127.0.0.1 "";
}
limit_req_zone $uncut_limit_key zone=%s:10m rate=%s;
limit_req_zone $uncut_limit_key zone=%s:10m rate=%s;
`

// Files renders all nginx config files by target path with no filesystem side effects.
func Files(opts RenderOptions) (map[string][]byte, error) {
	confDir := cmp.Or(opts.ConfDir, DefaultConfDir)
	streamDir := cmp.Or(opts.StreamConfDir, StreamConfDir)
	streamBody, err := GenerateStreamConfig(opts.Settings)
	if err != nil {
		return nil, err
	}
	serverBody, err := GenerateServerConfig(opts)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		filepath.Join(confDir, "uncut.conf"):           []byte(serverBody),
		filepath.Join(streamDir, StreamFileName):       []byte(streamBody),
		filepath.Join(confDir, "00-uncut-limits.conf"): fmt.Appendf(nil, limitsConf, subsZoneName, subsRate, dohZoneName, dohRate),
	}, nil
}

// GenerateStreamConfig splits TCP 443 by SNI between Reality, MTProto FakeTLS, and HTTPS.
func GenerateStreamConfig(s config.Settings) (string, error) {
	sni := strings.ToLower(strings.TrimSpace(s.RealityServerName))
	tlsDomain := strings.ToLower(strings.TrimSpace(s.MTProtoTLSDomain))

	if err := config.ValidateSNIPair("", sni, tlsDomain); err != nil {
		return "", err
	}
	// Skip FakeTLS rather than breaking TCP 443 if an older DB stored a domain matching s.Domain.
	if tlsDomain != "" && tlsDomain == strings.ToLower(strings.TrimSpace(s.Domain)) {
		tlsDomain = ""
	}

	active := make(map[string]bool, len(s.Protocols))
	for _, p := range config.ResolveProtocols(s.Protocols) {
		active[p] = true
	}
	realityActive := sni != "" && active[string(config.ProtoVLESSReality)]

	var mapBody strings.Builder
	var strippers strings.Builder
	if realityActive {
		fmt.Fprintf(&mapBody, "        %s 127.0.0.1:%d;\n", sni, config.Ports.RealityProxyStrip)
		fmt.Fprintf(&strippers, `
    server {
        listen 127.0.0.1:%d proxy_protocol;
        proxy_pass 127.0.0.1:%d;
    }
`, config.Ports.RealityProxyStrip, config.Ports.Reality)
	}
	if tlsDomain != "" {
		fmt.Fprintf(&mapBody, "        %s 127.0.0.1:%d;\n", tlsDomain, config.Ports.MTProtoProxyStrip)
		fmt.Fprintf(&strippers, `
    server {
        listen 127.0.0.1:%d proxy_protocol;
        proxy_pass 127.0.0.1:%d;
    }
`, config.Ports.MTProtoProxyStrip, config.Ports.MTProtoTLS)
	}
	fmt.Fprintf(&mapBody, "        default 127.0.0.1:%d;\n", config.Ports.HTTPSBackend)

	body := `# SNI splitter: TCP 443 is fanned out by TLS server name. proxy_protocol preserves real client IPs for the https server while local strippers unwrap it for Reality and MTProto FakeTLS; UDP 443 stays with Hysteria2 - the stream module is TCP only.
stream {
    map_hash_bucket_size 64;
    map $ssl_preread_server_name $uncut_tls_backend {
` + mapBody.String() + `    }

    server {
        listen 0.0.0.0:443;
        listen [::]:443;
        ssl_preread on;
        proxy_protocol on;
        proxy_pass $uncut_tls_backend;
    }
` + strippers.String() + `}
`
	return body, nil
}

func GenerateServerConfig(opts RenderOptions) (string, error) {
	s := opts.Settings
	active := make(map[string]bool, len(s.Protocols))
	for _, p := range config.ResolveProtocols(s.Protocols) {
		active[p] = true
	}

	var sb strings.Builder
	if err := serverTemplate.Execute(&sb, serverData{
		XHTTP:        active[string(config.ProtoXHTTPStealth)],
		WS:           active[string(config.ProtoVLESSWS)],
		Upgrade:      active[string(config.ProtoVLESSHTTPUpgrade)],
		GRPC:         active[string(config.ProtoVLESSGRPC)],
		WebProxy:     s.WebProxyEnabled(),
		DoH:          s.DoHEnabled(),
		Cert:         opts.HasCert,
		Domain:       s.Domain,
		WebRoot:      opts.WebRoot,
		LogDir:       opts.LogDir,
		InstallDir:   opts.InstallDir,
		SubLocation:  s.Transport.SubLocation(),
		SubsZone:     subsZoneName,
		DoHZone:      dohZoneName,
		SubsDir:      opts.SubsDir,
		DoHPath:      s.Transport.DoHPath(),
		XHTTPPath:    s.Transport.XHTTP,
		WSPath:       s.Transport.WS,
		UpgradePath:  s.Transport.Upgrade,
		GRPCService:  s.Transport.GRPC,
		TelegramPort: config.DefaultTelegramProxyPort,
		Ports:        config.Ports,
	}); err != nil {
		return "", fmt.Errorf("render server template: %w", err)
	}
	return sb.String(), nil
}

// serverTemplate renders the whole server config: the 80/8442 head always; the 443 server, with a location per active protocol, only once the certificate files exist.
// The xhttp upstream (packet-up + keepalive: no fresh TCP dial per POST) must live at http level.
var serverTemplate = template.Must(template.New("uncut").Parse(`{{if .XHTTP}}upstream xhttp_backend {
    server 127.0.0.1:{{.Ports.XHTTP}};
    keepalive 64;
    keepalive_requests 10000;
    keepalive_timeout 360s;
}

{{end}}{{if .DoH}}upstream doh_backend {
    server 127.0.0.1:{{.Ports.DoH}};
    keepalive 16;
    keepalive_requests 10000;
    keepalive_timeout 120s;
}

{{end}}{{if .WebProxy}}upstream tproxy_backend {
    server 127.0.0.1:{{.TelegramPort}};
    keepalive 32;
    keepalive_requests 10000;
    keepalive_timeout 120s;
}

{{end}}server_names_hash_bucket_size 64;

map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

map $status $log_probe {
    ~^4    1;
    default 0;
}

# Block messenger link-preview bots and crawlers from scraping subscription payloads.
map $http_user_agent $sub_bot {
    default 0;
    ~*(vkShare|TelegramBot|WhatsApp|Viber|Discordbot|Slackbot|Twitterbot|facebookexternalhit|LinkedInBot|Yandex|Mail\.RU|Googlebot|bingbot|Applebot|Embedly|BitlyBot|SkypeUriPreview|Snapchat|Pinterest|crawler|spider|preview|bot\b) 1;
}

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    server_tokens off;
    access_log off;
    error_log {{.LogDir}}/error.log warn;

    location ^~ /.well-known/acme-challenge/ {
        root {{.WebRoot}};
        allow all;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 80;
    listen [::]:80;
    server_name {{.Domain}};
    server_tokens off;
    access_log off;
    error_log {{.LogDir}}/error.log warn;

    location ^~ /.well-known/acme-challenge/ {
        root {{.WebRoot}};
        allow all;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 127.0.0.1:{{.Ports.Stock404}};
    server_tokens off;
    access_log off;
    error_log {{.LogDir}}/error.log warn;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;

    location / {
        return 404;
    }
}

server {
    listen 127.0.0.1:{{.Ports.HTTPSBackend}} ssl proxy_protocol default_server;
    listen 127.0.0.1:{{.Ports.HTTPSFallback}} ssl default_server;
    server_name _;
    server_tokens off;
    access_log off;
    error_log {{.LogDir}}/error.log warn;
    ssl_reject_handshake on;
    # The default server's SSL context answers the ClientHello before SNI switches it, so the group list must be pinned here too.
    ssl_ecdh_curve X25519:prime256v1;
}

{{if .Cert}}server {
    # TCP 443 is owned by the stream splitter; nginx sits on loopback, no QUIC (UDP 443 belongs to Hysteria2).
    listen 127.0.0.1:{{.Ports.HTTPSBackend}} ssl proxy_protocol;
    listen 127.0.0.1:{{.Ports.HTTPSFallback}} ssl;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    http2 on;
    http2_max_concurrent_streams 256;
    keepalive_timeout 300s;
    keepalive_requests 100000;
    server_name {{.Domain}};
    server_tokens off;

    access_log {{.LogDir}}/access.log;
    access_log {{.LogDir}}/probe.log combined if=$log_probe;
    error_log {{.LogDir}}/error.log warn;

    ssl_certificate {{.InstallDir}}/certs/certificates/{{.Domain}}.crt;
    ssl_certificate_key {{.InstallDir}}/certs/certificates/{{.Domain}}.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    # Telegram Android's web proxy client fails when X25519MLKEM768 is offered, which newer OpenSSL enables by default.
    ssl_ecdh_curve X25519:prime256v1;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1h;
    ssl_session_tickets off;
    # No OCSP stapling: Let's Encrypt shut its OCSP responders down in 2025.

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;

    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_buffers 4 16k;
    proxy_buffer_size 16k;
    client_body_buffer_size 64k;
    client_max_body_size 1m;

    error_page 400 403 404 405 500 502 503 504 =404 /_404;

    location = /_404 {
        internal;
        return 404;
    }

    location ~ "{{.SubLocation}}" {
        if ($sub_bot) {
            return 404;
        }
        access_log off;
        limit_req zone={{.SubsZone}} burst=20 nodelay;
        alias {{.SubsDir}}/$1;
        default_type "application/octet-stream";
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Content-Disposition "inline";
        add_header Cache-Control "private, no-cache, no-store, must-revalidate" always;
    }

{{if .DoH}}    location = {{.DoHPath}} {
        access_log off;
        limit_req zone={{.DoHZone}} burst=200 nodelay;
        # fail2ban's nginx-limit-req filter bans on every logged limit line.
        limit_req_log_level info;
        proxy_pass http://doh_backend/dns-query;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
    }

{{end}}{{if .XHTTP}}    location ^~ {{.XHTTPPath}} {
        proxy_pass http://xhttp_backend;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_next_upstream off;
        tcp_nodelay on;
        client_max_body_size 0;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        access_log {{.LogDir}}/probe.log combined if=$log_probe;
    }

{{end}}{{if .WS}}    location = {{.WSPath}} {
        proxy_pass http://127.0.0.1:{{.Ports.WS}};
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_request_buffering off;
        tcp_nodelay on;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 300s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        access_log {{.LogDir}}/probe.log combined if=$log_probe;
    }

{{end}}{{if .Upgrade}}    location = {{.UpgradePath}} {
        proxy_pass http://127.0.0.1:{{.Ports.Upgrade}};
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_request_buffering off;
        tcp_nodelay on;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        access_log {{.LogDir}}/probe.log combined if=$log_probe;
    }

{{end}}{{if .GRPC}}    location /{{.GRPCService}}/ {
        grpc_pass grpc://127.0.0.1:{{.Ports.GRPC}};
        client_max_body_size 0;
        client_body_buffer_size 64k;
        grpc_buffer_size 64k;
        grpc_read_timeout 1h;
        grpc_send_timeout 1h;
        grpc_set_header Host $host;
        grpc_set_header X-Real-IP $remote_addr;
        access_log {{.LogDir}}/probe.log combined if=$log_probe;
    }

{{end}}{{if .WebProxy}}    location /api/v1/ {
        access_log off;
        proxy_pass http://tproxy_backend;
        # tproxy's own error page must not stand out from any other miss; error_page maps it to stock 404.
        proxy_intercept_errors on;
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_request_buffering off;
        client_max_body_size 0;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        # tproxy takes one address and rejects a list, so the appending form would make a client arriving with its own header lose the bridge.
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
    }

    location = / {
        proxy_intercept_errors on;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
        if ($arg_bridge != "") {
            # The query carries the bridge capability; a log line would leak it.
            access_log off;
            proxy_pass http://tproxy_backend;
            break;
        }
        return 404;
    }

{{end}}    # Nothing is published; a stock 404 is the norm and doesn't correlate nodes.
    location / {
        return 404;
    }
}
{{end}}`))

// serverData carries every named field the server template renders; the named form kills the positional-argument bug class the Sprintf chain had.
type serverData struct {
	XHTTP, WS, Upgrade, GRPC bool
	WebProxy                 bool
	DoH                      bool
	Cert                     bool
	Domain                   string
	WebRoot                  string
	LogDir                   string
	InstallDir               string
	SubLocation              string
	SubsZone                 string
	DoHZone                  string
	SubsDir                  string
	DoHPath                  string
	XHTTPPath                string
	WSPath                   string
	UpgradePath              string
	GRPCService              string
	TelegramPort             string
	Ports                    config.LoopbackPorts
}
