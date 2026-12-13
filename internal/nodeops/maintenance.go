package nodeops

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/updater"
)

// SetCert installs a custom certificate after checking the key matches it and it covers the node domain, then has the daemon reload nginx and sing-box.
func SetCert(ctx context.Context, store *db.Store, opts setup.Options, certData, keyData []byte) (string, error) {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", err
	}
	pair, err := tls.X509KeyPair(certData, keyData)
	if err != nil {
		return "", fmt.Errorf("certificate and key do not form a pair: %w", err)
	}
	if err := pair.Leaf.VerifyHostname(settings.Domain); err != nil {
		return "", fmt.Errorf("certificate does not cover %s: %w", settings.Domain, err)
	}

	certsDir := opts.CertsDir()
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		return "", err
	}
	if err := config.WriteFileAtomic(filepath.Join(certsDir, settings.Domain+".crt"), certData, 0o644); err != nil {
		return "", err
	}
	if err := config.WriteFileAtomic(filepath.Join(certsDir, settings.Domain+".key"), keyData, 0o600); err != nil {
		return "", err
	}
	return settings.Domain, setup.Reload(ctx)
}

// SwitchSingbox installs a sing-box release and has the daemon restart onto it now; a reload alone keeps the old binary running.
func SwitchSingbox(ctx context.Context, opts setup.Options, version string) error {
	if err := updater.InstallSingboxVersion(ctx, version, filepath.Join(opts.InstallDir, "bin", "sing-box")); err != nil {
		return err
	}
	return setup.Reload(ctx, "sing-box")
}

// ResetSingbox removes the volume-installed sing-box override and restarts onto the patched image binary.
func ResetSingbox(ctx context.Context, opts setup.Options) (bool, error) {
	removed, err := updater.ResetToImage(opts.InstallDir)
	if err != nil {
		return false, err
	}
	if removed {
		if err := setup.Reload(ctx, "sing-box"); err != nil {
			return true, err
		}
	}
	return removed, nil
}

// ExportBackup snapshots the database to backup_<timestamp>.db in the data directory and returns its path.
func ExportBackup(store *db.Store, opts setup.Options) (string, error) {
	backupFile := filepath.Join(opts.DataDir, "backup_"+time.Now().Format("20060102_150405")+".db")
	if err := store.Backup(backupFile); err != nil {
		return "", fmt.Errorf("write backup: %w", err)
	}
	return backupFile, nil
}

// Backups lists the backup files ExportBackup left in the data directory.
func Backups(opts setup.Options) ([]string, error) {
	return filepath.Glob(filepath.Join(opts.DataDir, "backup_*.db"))
}

// ForceRebuild asks the daemon to re-render and reload all managed services.
func ForceRebuild(ctx context.Context) error {
	return setup.ForceReload(ctx)
}

// ImportBackup replaces the node state with a backup's and rebuilds from it.
func ImportBackup(ctx context.Context, store *db.Store, opts setup.Options, file string) error {
	if err := store.Restore(file); err != nil {
		return fmt.Errorf("restore database: %w", err)
	}
	return setup.Reload(ctx)
}
