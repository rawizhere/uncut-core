package setup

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

// RandomHex returns n random bytes as lowercase hex for passwords, tokens, and node secrets.
func RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// AddClient creates a client with fresh credentials and an allocated AmneziaWG peer address.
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
	awgPriv, awgPub, err := RandomWGKeyPair()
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

func usedAWGAddresses(clients []config.Client) map[string]bool {
	used := make(map[string]bool, len(clients))
	for _, c := range clients {
		if c.AWG != nil && c.AWG.IP != "" {
			used[c.AWG.IP] = true
		}
	}
	return used
}
