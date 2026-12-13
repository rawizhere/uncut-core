package nodeops

import (
	"context"
	"errors"
	"fmt"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/core"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/qrcode"
	"github.com/rawizhere/uncut-core/internal/setup"
)

// AddClient creates the client and rebuilds.
func AddClient(ctx context.Context, store *db.Store, opts setup.Options, name string, protos []string) (*ClientView, error) {
	if name == "" {
		return nil, errors.New("client name is required")
	}

	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}

	// An operator-passed --protocols is an explicit allowlist; none is a default snapshot.
	client, err := core.AddClient(store, name, protos)
	if err != nil {
		return nil, err
	}

	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}

	view := NewClientView(*client, settings.HTTPSHost(), settings.Transport)
	return &view, nil
}

// RotateSub replaces the client's subscription token and rebuilds; the old subscription URL dies.
func RotateSub(ctx context.Context, store *db.Store, opts setup.Options, name string) (*ClientView, error) {
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}

	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}

	client, err = core.RotateClientSub(store, client.UUID)
	if err != nil {
		return nil, err
	}

	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}

	view := NewClientView(*client, settings.HTTPSHost(), settings.Transport)
	return &view, nil
}

// findClient resolves a client by exact name or UUID.
func findClient(store *db.Store, name string) (*config.Client, error) {
	clients, err := store.GetClients()
	if err != nil {
		return nil, err
	}
	for i := range clients {
		if clients[i].Name == name || clients[i].UUID == name {
			return &clients[i], nil
		}
	}
	return nil, fmt.Errorf("client not found: %s", name)
}

// ClientQR renders the client's subscription URL and an ASCII QR code so operators can hand off subscriptions without sending links through messengers.
func ClientQR(store *db.Store, opts setup.Options, name string) (subURL, qr string, err error) {
	client, err := findClient(store, name)
	if err != nil {
		return "", "", err
	}
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", "", err
	}
	subURL = settings.Transport.SubURL(settings.HTTPSHost(), client.SubHash)
	qr, err = qrcode.GenerateASCII(subURL)
	if err != nil {
		return "", "", fmt.Errorf("render qr: %w", err)
	}
	return subURL, qr, nil
}

// ClientAWGConf renders a standard AmneziaWG .conf file for the named client.
func ClientAWGConf(store *db.Store, opts setup.Options, name string) (string, error) {
	client, err := findClient(store, name)
	if err != nil {
		return "", err
	}
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", err
	}
	conf := core.GenerateAmneziaWGConf(*client, settings)
	if conf == "" {
		return "", fmt.Errorf("client %s has no AmneziaWG private key", client.Name)
	}
	return conf, nil
}

// SetClientProtocols makes an explicit allowlist: off stays off for the client.
func SetClientProtocols(ctx context.Context, store *db.Store, opts setup.Options, name string, protocols []string) (*ClientView, error) {
	sanitized, err := config.CleanProtocols(protocols)
	if err != nil {
		return nil, err
	}
	if len(sanitized) == 0 {
		return nil, errors.New("at least one protocol is required; --inherit goes back to the server set")
	}
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}
	if _, err := core.UpdateClientProtocols(store, client.UUID, sanitized); err != nil {
		return nil, err
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return clientViewAfter(ctx, store, opts, client.UUID)
}

// InheritClientProtocols clears the explicit choice: the server's set flows again.
func InheritClientProtocols(ctx context.Context, store *db.Store, opts setup.Options, name string) (*ClientView, error) {
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}
	if _, err := core.InheritClientProtocols(store, client.UUID); err != nil {
		return nil, err
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return clientViewAfter(ctx, store, opts, client.UUID)
}

// SetClientDisabled disables or re-enables a client while preserving its UUID, AWG keys, and subscription token.
func SetClientDisabled(ctx context.Context, store *db.Store, opts setup.Options, name string, disabled bool) (*ClientView, error) {
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}
	if _, err := core.SetClientDisabled(store, client.UUID, disabled); err != nil {
		return nil, err
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return clientViewAfter(ctx, store, opts, client.UUID)
}

// SetClientEgress sets a per-client egress override ("direct" to bypass node WARP egress, or "inherit"/"" to follow the node).
func SetClientEgress(ctx context.Context, store *db.Store, opts setup.Options, name, egress string) (*ClientView, error) {
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}
	if _, err := core.SetClientEgress(store, client.UUID, egress); err != nil {
		return nil, err
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return clientViewAfter(ctx, store, opts, client.UUID)
}

func clientViewAfter(ctx context.Context, store *db.Store, opts setup.Options, uuid string) (*ClientView, error) {
	client, err := store.GetClientByUUID(uuid)
	if err != nil {
		return nil, err
	}
	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}
	view := NewClientView(*client, settings.HTTPSHost(), settings.Transport)
	return &view, nil
}

// DeleteClient removes the client by name or UUID, including its subscription files, and rebuilds the configs.
func DeleteClient(ctx context.Context, store *db.Store, opts setup.Options, name string) error {
	if name == "" {
		return errors.New("client name or UUID is required")
	}
	client, err := findClient(store, name)
	if err != nil {
		return err
	}
	if err := core.DeleteClient(store, client.UUID); err != nil {
		return err
	}
	return setup.Reload(ctx)
}

// ListClients returns the node's clients plus the fqdn and raw secret link builders need.
func ListClients(ctx context.Context, store *db.Store, opts setup.Options) (*ClientList, error) {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}
	clients, err := store.GetClients()
	if err != nil {
		return nil, err
	}

	out := &ClientList{Domain: settings.Domain, MTProtoRawSecret: settings.MTProtoRawSecret}
	for _, c := range clients {
		out.Clients = append(out.Clients, NewClientView(c, settings.HTTPSHost(), settings.Transport))
	}
	return out, nil
}
