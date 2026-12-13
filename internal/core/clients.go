package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
)

var clientNameRegex = regexp.MustCompile(`^[a-z0-9_-]+$`)

var (
	ErrInvalidClientName = errors.New("invalid client name: must match ^[a-z0-9_-]+$")
	ErrClientExists      = errors.New("client with this name already exists")
	ErrClientNotFound    = errors.New("client not found")
)

func ValidateClientName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || !clientNameRegex.MatchString(name) {
		return ErrInvalidClientName
	}
	return nil
}

func GenerateUUID() string {
	return uuid.NewString()
}

// RandomHex returns n random bytes as hex: passwords, subscription tokens (16 bytes match transport.SubHashPattern), node secrets.
func RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails; it crashes the process instead.
	return hex.EncodeToString(b)
}

// AddClient creates a client: no protocols means a default snapshot that inherits the server's set; a list is an explicit allowlist.
func AddClient(store *db.Store, name string, protocols []string) (*config.Client, error) {
	if err := ValidateClientName(name); err != nil {
		return nil, err
	}
	protos, err := config.CleanProtocols(protocols)
	if err != nil {
		return nil, err
	}
	explicit := len(protos) > 0
	if !explicit {
		protos = config.DefaultProtocolNames()
	}

	clients, err := store.GetClients()
	if err != nil {
		return nil, fmt.Errorf("fetch clients: %w", err)
	}

	for _, c := range clients {
		if c.Name == name {
			return nil, ErrClientExists
		}
	}

	awgIP, err := nextAWGAddress(usedAWGAddresses(clients))
	if err != nil {
		return nil, err
	}
	awgPriv, awgPub, err := randomWGKeyPair()
	if err != nil {
		return nil, err
	}

	clientUUID := GenerateUUID()
	client := config.Client{
		UUID:              clientUUID,
		Name:              name,
		Password:          RandomHex(16),
		SubHash:           RandomHex(16),
		ProtocolsExplicit: explicit,
		Protocols:         protos,
		CreatedAt:         time.Now().UTC(),
		AWG:               &config.ClientAWG{PrivKey: awgPriv, PubKey: awgPub, PSK: RandomAWGSecret(), IP: awgIP},
	}

	if err := store.AddClient(client); err != nil {
		return nil, fmt.Errorf("save client: %w", err)
	}

	slog.Info("Client created", "name", name, "uuid", clientUUID)
	return &client, nil
}

// RotateClientSub replaces the per-client subscription token; the rebuild sweeps the file under the old hash, so the old URL dies.
func RotateClientSub(store *db.Store, clientUUID string) (*config.Client, error) {
	client, err := store.GetClientByUUID(clientUUID)
	if err != nil {
		return nil, fmt.Errorf("client not found: %w", err)
	}

	client.SubHash = RandomHex(16)
	if err := store.AddClient(*client); err != nil {
		return nil, fmt.Errorf("rotate sub token: %w", err)
	}

	slog.Info("Client subscription rotated", "name", client.Name, "uuid", clientUUID)
	return client, nil
}

// DeleteClient removes the client; the rebuild sweeps its subscription file.
func DeleteClient(store *db.Store, clientUUID string) error {
	client, err := store.GetClientByUUID(clientUUID)
	if err != nil {
		return fmt.Errorf("client not found: %w", err)
	}

	if err := store.DeleteClient(clientUUID); err != nil {
		return fmt.Errorf("delete client: %w", err)
	}

	slog.Info("Client deleted", "name", client.Name, "uuid", clientUUID)
	return nil
}

// UpdateClientProtocols makes the list the client's explicit allowlist.
func UpdateClientProtocols(store *db.Store, clientUUID string, protocols []string) (*config.Client, error) {
	protos, err := config.CleanProtocols(protocols)
	if err != nil {
		return nil, err
	}
	client, err := store.GetClientByUUID(clientUUID)
	if err != nil {
		return nil, fmt.Errorf("client not found: %w", err)
	}

	client.Protocols = protos
	client.ProtocolsExplicit = true
	if err := store.AddClient(*client); err != nil {
		return nil, fmt.Errorf("update client: %w", err)
	}

	slog.Info("Client protocols updated", "name", client.Name, "uuid", clientUUID, "protocols", protos)
	return client, nil
}

func usedAWGAddresses(clients []config.Client) map[string]bool {
	used := make(map[string]bool, len(clients))
	for _, c := range clients {
		if c.AWG != nil && c.AWG.IP != "" {
			used[c.AWG.IP] = true
		}
	}
	return used
}

// InheritClientProtocols resets to snapshot semantics: the stored list clears, the server's set flows.
func InheritClientProtocols(store *db.Store, clientUUID string) (*config.Client, error) {
	client, err := store.GetClientByUUID(clientUUID)
	if err != nil {
		return nil, fmt.Errorf("client not found: %w", err)
	}
	client.Protocols = nil
	client.ProtocolsExplicit = false
	if err := store.AddClient(*client); err != nil {
		return nil, fmt.Errorf("update client: %w", err)
	}
	slog.Info("Client protocols reset to inherit", "name", client.Name, "uuid", clientUUID)
	return client, nil
}

// SetClientDisabled toggles whether the client is active without removing its UUID, keys, or subscription token.
func SetClientDisabled(store *db.Store, clientUUID string, disabled bool) (*config.Client, error) {
	client, err := store.GetClientByUUID(clientUUID)
	if err != nil {
		return nil, fmt.Errorf("client not found: %w", err)
	}
	client.Disabled = disabled
	if err := store.AddClient(*client); err != nil {
		return nil, fmt.Errorf("update client: %w", err)
	}
	slog.Info("Client state updated", "name", client.Name, "uuid", clientUUID, "disabled", disabled)
	return client, nil
}

// SetClientEgress sets a per-client egress override ("direct" to bypass node WARP egress, or "" to inherit).
func SetClientEgress(store *db.Store, clientUUID, egress string) (*config.Client, error) {
	egress = strings.ToLower(strings.TrimSpace(egress))
	if egress == "inherit" {
		egress = ""
	}
	if egress != "" && egress != "direct" {
		return nil, fmt.Errorf("unsupported client egress %q: use direct or inherit", egress)
	}
	client, err := store.GetClientByUUID(clientUUID)
	if err != nil {
		return nil, fmt.Errorf("client not found: %w", err)
	}
	client.Egress = egress
	if err := store.AddClient(*client); err != nil {
		return nil, fmt.Errorf("update client: %w", err)
	}
	slog.Info("Client egress updated", "name", client.Name, "uuid", clientUUID, "egress", egress)
	return client, nil
}
