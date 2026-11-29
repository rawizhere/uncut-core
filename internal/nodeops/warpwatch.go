package nodeops

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/setup"
)

// A few misses before leaving WARP: a lost handshake heals on its own, a switch reloads sing-box and drops every client connection.
const (
	warpProbeEvery = 30 * time.Second
	warpDownAfter  = 3
	warpUpAfter    = 2
	// A stalled WARP handshake can stay unanswered until sing-box re-creates the endpoint, so while down it reloads this often, in probes.
	warpRetryEvery = 10
)

// watchWARP probes WARP through the loopback probe inbound and flips egress_down, so a dead WARP costs the exit node minutes, not the whole cascade.
func watchWARP(ctx context.Context, store *db.Store, opts setup.Options, rebuild func(context.Context, []string) error) {
	proxy := &url.URL{Scheme: "socks5", Host: "127.0.0.1:" + strconv.Itoa(config.Ports.WARPProbe)}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	fails, oks := 0, 0
	ticker := time.NewTicker(warpProbeEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s, err := setup.Load(store, opts)
		if err != nil || s.Egress == "" || s.Upstream != "" {
			fails, oks = 0, 0
			continue
		}
		if probeWARP(ctx, client) {
			fails, oks = 0, oks+1
		} else {
			fails, oks = fails+1, 0
		}
		down := s.EgressDown
		switch {
		case !down && fails == warpDownAfter:
			down = true
		case down && oks == warpUpAfter:
			down = false
		case down && fails > 0 && fails%warpRetryEvery == 0:
			if err := rebuild(ctx, nil); err != nil {
				slog.Warn("Failed to reload sing-box to retry WARP", "error", err)
			}
			continue
		default:
			continue
		}
		value := ""
		if down {
			value = "1"
		}
		if err := store.SetSetting("egress_down", value); err != nil {
			slog.Warn("Failed to save WARP egress state", "error", err)
			continue
		}
		if err := rebuild(ctx, nil); err != nil {
			slog.Warn("Failed to rebuild after a WARP egress switch", "error", err)
			continue
		}
		if down {
			slog.Warn("WARP is down, client traffic now exits direct", "failed_probes", warpDownAfter)
		} else {
			slog.Info("WARP is back, client traffic exits through it again")
		}
	}
}

// probeWARP asks Cloudflare's trace page whether the request arrived through WARP.
func probeWARP(ctx context.Context, client *http.Client) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return err == nil && strings.Contains(string(body), "warp=on")
}
