package nodeops

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/setup"
)

// AddClient creates the client and rebuilds.
func (n *Node) AddClient(ctx context.Context, name string, protos []string) (*ClientView, error) {
	if name == "" {
		return nil, errors.New("client name is required")
	}

	settings, err := n.LoadSettings()
	if err != nil {
		return nil, err
	}

	client, err := setup.AddClient(n.store, name, protos)
	if err != nil {
		return nil, err
	}

	if err := n.reloader.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}

	view := NewClientView(*client, settings.HTTPSHost(), settings.Transport)
	return &view, nil
}

// RotateSub replaces the client's subscription token and rebuilds; the old subscription URL dies.
func (n *Node) RotateSub(ctx context.Context, name string) (*ClientView, error) {
	return n.mutateClient(ctx, name, func(c *config.Client) error {
		c.SubHash = setup.RandomHex(16)
		slog.Info("Client subscription rotated", "name", c.Name, "uuid", c.UUID)
		return nil
	})
}

func (n *Node) findClient(name string) (*config.Client, error) {
	clients, err := n.store.GetClients()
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

func (n *Node) mutateClient(ctx context.Context, name string, mutate func(*config.Client) error) (*ClientView, error) {
	client, err := n.findClient(name)
	if err != nil {
		return nil, err
	}
	settings, err := n.LoadSettings()
	if err != nil {
		return nil, err
	}
	if err := mutate(client); err != nil {
		return nil, err
	}
	if err := n.store.AddClient(*client); err != nil {
		return nil, fmt.Errorf("update client: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	view := NewClientView(*client, settings.HTTPSHost(), settings.Transport)
	return &view, nil
}

// ClientQR renders the client's subscription URL and an ASCII QR code.
func (n *Node) ClientQR(name string) (subURL, qr string, err error) {
	client, err := n.findClient(name)
	if err != nil {
		return "", "", err
	}
	settings, err := n.LoadSettings()
	if err != nil {
		return "", "", err
	}
	subURL = settings.Transport.SubURL(settings.HTTPSHost(), client.SubHash)
	qr, err = links.RenderASCIIQR(subURL)
	if err != nil {
		return "", "", fmt.Errorf("render qr: %w", err)
	}
	return subURL, qr, nil
}

// ClientAWGConf renders a standard AmneziaWG .conf file for the named client.
func (n *Node) ClientAWGConf(name string) (string, error) {
	client, err := n.findClient(name)
	if err != nil {
		return "", err
	}
	settings, err := n.LoadSettings()
	if err != nil {
		return "", err
	}
	conf := links.GenerateAmneziaWGConf(*client, settings)
	if conf == "" {
		return "", fmt.Errorf("client %s has no AmneziaWG private key", client.Name)
	}
	return conf, nil
}

// SetClientProtocols sets an explicit protocol allowlist for one client.
func (n *Node) SetClientProtocols(ctx context.Context, name string, protocols []string) (*ClientView, error) {
	sanitized, err := config.CleanProtocols(protocols)
	if err != nil {
		return nil, err
	}
	if len(sanitized) == 0 {
		return nil, errors.New("at least one protocol is required; --inherit goes back to the server set")
	}
	return n.mutateClient(ctx, name, func(c *config.Client) error {
		c.Protocols = sanitized
		c.ProtocolsExplicit = true
		slog.Info("Client protocols updated", "name", c.Name, "uuid", c.UUID, "protocols", sanitized)
		return nil
	})
}

// InheritClientProtocols clears the explicit choice so the server protocol set applies again.
func (n *Node) InheritClientProtocols(ctx context.Context, name string) (*ClientView, error) {
	return n.mutateClient(ctx, name, func(c *config.Client) error {
		c.Protocols = nil
		c.ProtocolsExplicit = false
		slog.Info("Client protocols reset to inherit", "name", c.Name, "uuid", c.UUID)
		return nil
	})
}

// SetClientDisabled disables or re-enables a client while keeping its UUID, keys, and token.
func (n *Node) SetClientDisabled(ctx context.Context, name string, disabled bool) (*ClientView, error) {
	return n.mutateClient(ctx, name, func(c *config.Client) error {
		c.Disabled = disabled
		slog.Info("Client state updated", "name", c.Name, "uuid", c.UUID, "disabled", disabled)
		return nil
	})
}

// SetClientEgress sets a per-client egress override ("direct" or "inherit"/"").
func (n *Node) SetClientEgress(ctx context.Context, name, egress string) (*ClientView, error) {
	egress = strings.ToLower(strings.TrimSpace(egress))
	if egress == "inherit" {
		egress = ""
	}
	if egress != "" && egress != "direct" {
		return nil, fmt.Errorf("unsupported client egress %q: use direct or inherit", egress)
	}
	return n.mutateClient(ctx, name, func(c *config.Client) error {
		c.Egress = egress
		slog.Info("Client egress updated", "name", c.Name, "uuid", c.UUID, "egress", egress)
		return nil
	})
}

// DeleteClient removes the client by name or UUID and rebuilds configs.
func (n *Node) DeleteClient(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("client name or UUID is required")
	}
	client, err := n.findClient(name)
	if err != nil {
		return err
	}
	if err := n.store.DeleteClient(client.UUID); err != nil {
		return fmt.Errorf("delete client: %w", err)
	}
	slog.Info("Client deleted", "name", client.Name, "uuid", client.UUID)
	return n.reloader.Reload(ctx)
}

// ListClients returns all clients plus the domain and raw MTProto secret.
func (n *Node) ListClients(ctx context.Context) (*ClientList, error) {
	settings, err := n.LoadSettings()
	if err != nil {
		return nil, err
	}
	clients, err := n.store.GetClients()
	if err != nil {
		return nil, err
	}

	out := &ClientList{Domain: settings.Domain, MTProtoRawSecret: settings.MTProtoRawSecret}
	for _, c := range clients {
		out.Clients = append(out.Clients, NewClientView(c, settings.HTTPSHost(), settings.Transport))
	}
	return out, nil
}
