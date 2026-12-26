package nodeops

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/rawizhere/uncut-core/internal/config"
)

// SetProtocols replaces the server protocol set and marks it explicit so daemon restarts do not merge defaults back.
func (n *Node) SetProtocols(ctx context.Context, protocols []string) ([]string, error) {
	resolved, err := config.CleanProtocols(protocols)
	if err != nil {
		return nil, err
	}
	if len(resolved) == 0 {
		return nil, errors.New("at least one protocol is required")
	}

	// Keep writing "true" so rolling back to an older image preserves the explicit marker.
	if err := n.store.SetSettings(map[string]string{
		config.KeyProtocols:         strings.Join(resolved, ","),
		config.KeyProtocolsExplicit: "true",
	}); err != nil {
		return nil, fmt.Errorf("save protocols: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return resolved, nil
}

// SetHysteria2Bandwidth stores brutal-CC caps in Mbps; zero values clear them back to BBR.
func (n *Node) SetHysteria2Bandwidth(ctx context.Context, up, down int) error {
	kv := map[string]string{}
	for key, val := range map[string]int{config.KeyHysteria2UpMbps: up, config.KeyHysteria2DownMbps: down} {
		if val < 0 {
			return fmt.Errorf("bandwidth must be >= 0")
		}
		kv[key] = ""
		if val > 0 {
			kv[key] = strconv.Itoa(val)
		}
	}
	if err := n.store.SetSettings(kv); err != nil {
		return fmt.Errorf("save bandwidth: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetHysteria2Obfs switches UDP 443 between salamander obfs and h3 masquerade; empty clears obfs.
func (n *Node) SetHysteria2Obfs(ctx context.Context, password string) error {
	if err := config.ValidateObfsPassword(password); err != nil {
		return err
	}
	if err := n.store.SetSetting(config.KeyHysteria2Obfs, password); err != nil {
		return fmt.Errorf("save hysteria2 obfs: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetAmneziaWGPort stores the UDP listen port; 0 clears back to the default.
func (n *Node) SetAmneziaWGPort(ctx context.Context, port int) error {
	settings, err := n.LoadSettings()
	if err != nil {
		return err
	}
	value, effective := "", config.DefaultAmneziaWGPort
	if port != 0 {
		value, effective = strconv.Itoa(port), port
	}
	if err := config.ValidateAWGPortForHop(effective, settings.Hysteria2HopPorts); err != nil {
		return err
	}
	if err := n.store.SetSetting(config.KeyAWGPort, value); err != nil {
		return fmt.Errorf("save awg port: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetTLSPort stores the external TCP port used in links, subscriptions, DoH, and Telegram URLs; 0 or 443 resets to 443.
func (n *Node) SetTLSPort(ctx context.Context, port int) (int, error) {
	value := ""
	applied := config.DefaultTLSPort
	if port != 0 && port != config.DefaultTLSPort {
		if err := config.ValidateTLSPort(port); err != nil {
			return 0, err
		}
		value = strconv.Itoa(port)
		applied = port
	}
	if err := n.store.SetSetting(config.KeyTLSPort, value); err != nil {
		return 0, fmt.Errorf("save tls port: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return 0, fmt.Errorf("rebuild configs: %w", err)
	}
	return applied, nil
}
