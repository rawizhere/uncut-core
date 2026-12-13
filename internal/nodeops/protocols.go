package nodeops

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/setup"
)

// SetProtocols replaces the server set; the explicit marker keeps the next daemon start from merging defaults back (which resurrected disabled ones).
func SetProtocols(ctx context.Context, store *db.Store, opts setup.Options, protocols []string) ([]string, error) {
	resolved, err := config.CleanProtocols(protocols)
	if err != nil {
		return nil, err
	}
	if len(resolved) == 0 {
		return nil, errors.New("at least one protocol is required")
	}

	if err := store.SetSettings(map[string]string{"protocols": strings.Join(resolved, ","), "protocols_explicit": "true"}); err != nil {
		return nil, fmt.Errorf("save protocols: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return resolved, nil
}

// SetHysteria2Bandwidth stores the brutal-CC caps; zero values clear them back to BBR.
func SetHysteria2Bandwidth(ctx context.Context, store *db.Store, opts setup.Options, up, down int) error {
	kv := map[string]string{}
	for key, val := range map[string]int{"hysteria2_up_mbps": up, "hysteria2_down_mbps": down} {
		if val < 0 {
			return fmt.Errorf("bandwidth must be >= 0")
		}
		kv[key] = ""
		if val > 0 {
			kv[key] = strconv.Itoa(val)
		}
	}
	if err := store.SetSettings(kv); err != nil {
		return fmt.Errorf("save bandwidth: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetHysteria2Obfs switches UDP 443 between the salamander layer and the h3 masquerade posture; an empty password clears obfs. Either side of the switch makes issued hy2 links stale until clients refresh their subscriptions.
func SetHysteria2Obfs(ctx context.Context, store *db.Store, opts setup.Options, password string) error {
	if strings.ContainsFunc(password, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return fmt.Errorf("obfs password must be printable ASCII without spaces")
	}
	if len(password) > 128 {
		return fmt.Errorf("obfs password is too long, 128 characters at most")
	}
	if err := store.SetSetting("hysteria2_obfs", password); err != nil {
		return fmt.Errorf("save hysteria2 obfs: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetAmneziaWGPort stores the UDP listen port; 0 clears back to the default. The port is not a transport path, so subscriptions re-render but the rev holds.
func SetAmneziaWGPort(ctx context.Context, store *db.Store, opts setup.Options, port int) error {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return err
	}
	value := ""
	if port != 0 {
		if err := config.ValidateAWGPortForHop(port, settings.Hysteria2HopPorts); err != nil {
			return err
		}
		value = strconv.Itoa(port)
	}
	if err := store.SetSetting("awg_port", value); err != nil {
		return fmt.Errorf("save awg port: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetTLSPort stores the external TCP port used in client links, subscriptions, DoH, and Telegram proxy URLs;
// 0 or 443 resets to the default 443. Non-443 ports rely on a host iptables REDIRECT onto 443.
func SetTLSPort(ctx context.Context, store *db.Store, opts setup.Options, port int) (int, error) {
	value := ""
	applied := config.DefaultTLSPort
	if port != 0 && port != config.DefaultTLSPort {
		if err := config.ValidateTLSPort(port); err != nil {
			return 0, err
		}
		value = strconv.Itoa(port)
		applied = port
	}
	if err := store.SetSetting("tls_port", value); err != nil {
		return 0, fmt.Errorf("save tls port: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return 0, fmt.Errorf("rebuild configs: %w", err)
	}
	return applied, nil
}
