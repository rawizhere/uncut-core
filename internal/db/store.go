package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	_ "modernc.org/sqlite"
)

type Store struct {
	path string
	db   *sql.DB
}

// migrations are schema steps keyed off PRAGMA user_version: entry i is version i+1, so versions stay contiguous.
// v1 reproduces the original CREATE TABLE block; schema edits append versions instead of editing old ones.
var migrations = []string{`
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT
);

CREATE TABLE IF NOT EXISTS clients (
	uuid TEXT PRIMARY KEY,
	name TEXT,
	password TEXT,
	sub_hash TEXT,
	protocols TEXT,
	created_at DATETIME
);`,
	// v2 renamed the country token to a free-form tag; the old key dies.
	`
INSERT INTO settings (key, value)
SELECT 'tag', value FROM settings WHERE key = 'country'
  AND NOT EXISTS (SELECT 1 FROM settings WHERE key = 'tag');

DELETE FROM settings WHERE key = 'country';
`,
	// v3 persists the per-client allowlist marker; before it every reload reverted to inherit.
	`ALTER TABLE clients ADD COLUMN protocols_explicit INTEGER NOT NULL DEFAULT 0`,
	// v4 backfills the subscription token of pre-token rows, which the render path used to write on the fly.
	`UPDATE clients SET sub_hash = lower(hex(randomblob(16))) WHERE sub_hash IS NULL OR sub_hash = ''`,
	// v5 stores the AmneziaWG peer material (curve25519 pair, preshared key, tunnel address) as one JSON blob.
	`ALTER TABLE clients ADD COLUMN awg TEXT NOT NULL DEFAULT ''`,
	// v6 allows disabling a client without deleting its UUID, AWG keys, or subscription token.
	`ALTER TABLE clients ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`,
	// v7 stores per-client egress overrides ("direct" bypasses node WARP egress; empty inherits).
	`ALTER TABLE clients ADD COLUMN egress TEXT NOT NULL DEFAULT ''`,
	`CREATE UNIQUE INDEX clients_name ON clients(name);
    CREATE UNIQUE INDEX clients_token ON clients(sub_hash);
    CREATE UNIQUE INDEX clients_awg_ip ON clients(json_extract(awg, '$.ip')) WHERE awg <> '' AND json_extract(awg, '$.ip') <> '';`,
}

func fileURI(path string) string { return (&url.URL{Scheme: "file", Path: path}).String() }

// New opens the node database: WAL, 5s busy timeout, one pinned connection, 0600, migrated.
func New(dbPath string) (*Store, error) {
	dbPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(f.Chmod(0600), f.Close()); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", fileURI(dbPath)+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("open sqlite db: %w", err)
	}
	db.SetMaxOpenConns(1)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite db: %w", err)
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate %s: %w", dbPath, err)
	}
	return &Store{db: db, path: dbPath}, nil
}

func immediate(ctx context.Context, db *sql.DB, fn func(*sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()
	if err = fn(conn); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	return err
}

func migrate(db *sql.DB) error {
	ctx := context.Background()
	return immediate(ctx, db, func(conn *sql.Conn) error {
		var current int
		if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
			return err
		}
		if current < 0 || current > len(migrations) {
			return fmt.Errorf("unsupported schema version %d", current)
		}
		for v := current + 1; v <= len(migrations); v++ {
			if _, err := conn.ExecContext(ctx, migrations[v-1]); err != nil {
				return fmt.Errorf("migration v%d: %w", v, err)
			}
			if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) Close() error {
	return s.db.Close()
}

// Backup writes a consistent snapshot to path, WAL included; a plain file copy would miss the pages still in the -wal.
func (s *Store) Backup(path string) error {
	dir, err := os.MkdirTemp(filepath.Dir(path), ".backup-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	tmp := filepath.Join(dir, "snapshot.db")
	if _, err = s.db.Exec("VACUUM INTO ?", tmp); err != nil {
		return err
	}
	if err = os.Chmod(tmp, 0600); err != nil {
		return err
	}
	// A hard link publishes the snapshot without overwriting an existing backup.
	return os.Link(tmp, path)
}

func inspectBackup(path string) error {
	src, err := sql.Open("sqlite", fileURI(path)+"?mode=ro")
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	var version, tables int
	if err = src.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 1 || version > len(migrations) {
		return fmt.Errorf("unsupported backup schema version %d", version)
	}
	if err = src.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('settings','clients')").Scan(&tables); err != nil {
		return err
	}
	if tables != 2 {
		return errors.New("backup lacks settings or clients")
	}
	return nil
}

var tokenPattern = regexp.MustCompile("^[0-9a-f]{32}$")

func validateBackup(staged *Store) error {
	values, clients, err := staged.Snapshot(context.Background())
	if err != nil {
		return err
	}
	for _, key := range []string{config.KeyDomain, config.KeyTransport, config.KeyRealityPrivateKey, config.KeyRealityPublicKey} {
		if strings.TrimSpace(values[key]) == "" {
			return fmt.Errorf("backup lacks %s", key)
		}
	}
	settings, err := config.ParseSettings(values, "warn")
	if err != nil {
		return err
	}
	if err = settings.Transport.Validate(); err != nil {
		return err
	}
	if !strings.Contains(settings.Transport.Sub, "{hash}") {
		return errors.New("invalid subscription path")
	}
	for _, c := range clients {
		if strings.TrimSpace(c.Name) == "" || c.UUID == "" || !tokenPattern.MatchString(c.SubHash) || c.ProtocolsExplicit && len(c.Protocols) == 0 {
			return errors.New("invalid client record in backup")
		}
		if _, err = config.CleanProtocols(c.Protocols); err != nil {
			return err
		}
	}
	return nil
}

func stageBackup(path, tmp string) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("expected a nonempty backup file")
	}
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if err = errors.Join(err, dst.Close()); err != nil {
		return err
	}
	if err = inspectBackup(tmp); err != nil {
		return err
	}
	staged, err := New(tmp)
	if err != nil {
		return err
	}
	return errors.Join(validateBackup(staged), staged.Close())
}

// Restore validates a private copy before replacing live rows.
func (s *Store) Restore(path string) error {
	dir, err := os.MkdirTemp(filepath.Dir(s.path), ".restore-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	tmp := filepath.Join(dir, "snapshot.db")
	if err = stageBackup(path, tmp); err != nil {
		return fmt.Errorf("stage backup: %w", err)
	}
	ctx := context.Background()
	// ATTACH is per connection: pin one for the attach, the transaction and the detach.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE ? AS b", tmp); err != nil {
		return fmt.Errorf("attach backup: %w", err)
	}
	defer func() { _, _ = conn.ExecContext(ctx, "DETACH DATABASE b") }()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM main.settings`,
		`INSERT INTO main.settings (key, value) SELECT key, value FROM b.settings`,
		`DELETE FROM main.clients`,
		`INSERT INTO main.clients (` + clientColumns + `) SELECT ` + clientColumns + ` FROM b.clients ORDER BY rowid`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("restore: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) GetSetting(key string) (string, error) {
	var val string
	err := s.db.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&val)
	if err != nil {
		return "", err
	}
	return val, nil
}

const upsertSetting = `INSERT INTO settings (key, value) VALUES (?, ?)
	ON CONFLICT(key) DO UPDATE SET value = excluded.value`

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(upsertSetting, key, value)
	return err
}

// SetSettings writes several keys in one transaction: a multi-key change lands whole or not at all.
func (s *Store) SetSettings(kv map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for k, v := range kv {
		if _, err := tx.Exec(upsertSetting, k, v); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("set %s: %w", k, err)
		}
	}
	return tx.Commit()
}

const clientColumns = `uuid, name, password, sub_hash, protocols, protocols_explicit, awg, disabled, egress, created_at`

func scanClient(row interface{ Scan(...any) error }) (config.Client, error) {
	var c config.Client
	var protosJSON, awgJSON string
	var createdAt any
	if err := row.Scan(&c.UUID, &c.Name, &c.Password, &c.SubHash, &protosJSON, &c.ProtocolsExplicit, &awgJSON, &c.Disabled, &c.Egress, &createdAt); err != nil {
		return c, err
	}
	if protosJSON != "" {
		if err := json.Unmarshal([]byte(protosJSON), &c.Protocols); err != nil {
			return c, fmt.Errorf("decode client Protocols: %w", err)
		}
	}
	if awgJSON != "" {
		if err := json.Unmarshal([]byte(awgJSON), &c.AWG); err != nil {
			return c, fmt.Errorf("decode client AWG: %w", err)
		}
	}
	if c.ProtocolsExplicit && len(c.Protocols) == 0 {
		return c, errors.New("empty explicit protocol list")
	}
	if c.Protocols == nil {
		c.Protocols = []string{}
	}
	c.CreatedAt = parseTime(createdAt)
	return c, nil
}

func (s *Store) GetClients() ([]config.Client, error) {
	return clientsFrom(s.db)
}

type queryer interface {
	Query(string, ...any) (*sql.Rows, error)
}

func (s *Store) Settings() (map[string]string, error) { return settingsFrom(s.db) }

func settingsFrom(q queryer) (map[string]string, error) {
	rows, err := q.Query("SELECT key, COALESCE(value, '') FROM settings")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	values := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		values[k] = v
	}
	return values, rows.Err()
}

func (s *Store) Snapshot(ctx context.Context) (map[string]string, []config.Client, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	values, err := settingsFrom(tx)
	if err != nil {
		return nil, nil, err
	}
	clients, err := clientsFrom(tx)
	if err != nil {
		return nil, nil, err
	}
	return values, clients, tx.Commit()
}

func clientsFrom(q queryer) ([]config.Client, error) {
	rows, err := q.Query(`SELECT ` + clientColumns + ` FROM clients ORDER BY rowid ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var clients []config.Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		clients = append(clients, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return clients, nil
}

func (s *Store) GetClientByUUID(uuid string) (*config.Client, error) {
	c, err := scanClient(s.db.QueryRow(`SELECT `+clientColumns+` FROM clients WHERE uuid = ?`, uuid))
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) CountClients(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM clients").Scan(&count)
	return count, err
}

func (s *Store) GetClientByName(ctx context.Context, name string) (*config.Client, error) {
	c, err := scanClient(s.db.QueryRowContext(ctx, `SELECT `+clientColumns+` FROM clients WHERE name=?`, name))
	if err != nil {
		return nil, err
	}
	return &c, nil
}

const insertClient = `INSERT INTO clients (` + clientColumns + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
const updateClient = `UPDATE clients SET name=?2,password=?3,sub_hash=?4,protocols=?5,protocols_explicit=?6,awg=?7,disabled=?8,egress=?9,created_at=?10 WHERE uuid=?1`

func (s *Store) AddClient(c config.Client) error {
	return writeClient(context.Background(), s.db, insertClient+`
		ON CONFLICT(uuid) DO UPDATE SET
			name = excluded.name,
			password = excluded.password,
			sub_hash = excluded.sub_hash,
			protocols = excluded.protocols,
			protocols_explicit = excluded.protocols_explicit,
			awg = excluded.awg,
			disabled = excluded.disabled,
			egress = excluded.egress,
			created_at = excluded.created_at`, c)
}

func (s *Store) InsertClient(ctx context.Context, c config.Client) error {
	return writeClient(ctx, s.db, insertClient, c)
}
func (s *Store) UpdateClient(ctx context.Context, c config.Client) error {
	return writeClient(ctx, s.db, updateClient, c)
}

func (s *Store) MutateClient(ctx context.Context, uuid string, mutate func(*config.Client) error) (*config.Client, error) {
	var c config.Client
	err := immediate(ctx, s.db, func(conn *sql.Conn) error {
		var err error
		c, err = scanClient(conn.QueryRowContext(ctx, `SELECT `+clientColumns+` FROM clients WHERE uuid=?`, uuid))
		if err != nil {
			return err
		}
		if err = mutate(&c); err != nil {
			return err
		}
		if c.UUID != uuid {
			return errors.New("cannot change client UUID")
		}
		return writeClient(ctx, conn, updateClient, c)
	})
	if err != nil {
		return nil, err
	}
	return &c, nil
}

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func writeClient(ctx context.Context, db executor, query string, client config.Client) error {
	if client.CreatedAt.IsZero() {
		client.CreatedAt = time.Now().UTC()
	}
	if client.Protocols == nil {
		client.Protocols = []string{}
	}

	protosBytes, err := json.Marshal(client.Protocols)
	if err != nil {
		return fmt.Errorf("marshal client protocols: %w", err)
	}
	var awgJSON string
	if client.AWG != nil {
		awgBytes, err := json.Marshal(client.AWG)
		if err != nil {
			return fmt.Errorf("marshal client awg: %w", err)
		}
		awgJSON = string(awgBytes)
	}

	result, err := db.ExecContext(ctx, query, client.UUID, client.Name, client.Password, client.SubHash, string(protosBytes), client.ProtocolsExplicit, awgJSON, client.Disabled, client.Egress, client.CreatedAt.Format(time.RFC3339))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (s *Store) DeleteClient(uuid string) error {
	_, err := s.db.Exec("DELETE FROM clients WHERE uuid = ?", uuid)
	return err
}

func parseTime(val any) time.Time {
	switch v := val.(type) {
	case time.Time:
		return v
	case string:
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t
		}
		if t, err := time.Parse("2006-01-02 15:04:05", v); err == nil {
			return t
		}
	}
	return time.Time{}
}
