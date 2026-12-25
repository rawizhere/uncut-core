package nodeops

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/updater"
)

// SetCert installs a custom certificate covering the node domain and reloads nginx and sing-box.
func (n *Node) SetCert(ctx context.Context, certData, keyData []byte) (string, error) {
	settings, err := n.LoadSettings()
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

	certPath, keyPath := config.CertPaths(n.opts.InstallDir, settings.Domain)
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return "", err
	}
	if err := config.WriteFileAtomic(certPath, certData, 0o644); err != nil {
		return "", err
	}
	if err := config.WriteFileAtomic(keyPath, keyData, 0o600); err != nil {
		return "", err
	}
	return settings.Domain, n.reloader.Reload(ctx)
}

// SwitchSingbox installs a sing-box release and restarts the child; installed is true even if daemon reload fails.
func (n *Node) SwitchSingbox(ctx context.Context, version string) (bool, error) {
	if err := updater.InstallSingboxVersion(ctx, version, filepath.Join(n.opts.InstallDir, "bin", "sing-box")); err != nil {
		return false, err
	}
	if err := n.reloader.Reload(ctx, "sing-box"); err != nil {
		return true, err
	}
	return true, nil
}

// ResetSingbox removes the volume sing-box override and restarts onto the image binary.
func (n *Node) ResetSingbox(ctx context.Context) (bool, error) {
	removed, err := updater.ResetToImage(n.opts.InstallDir)
	if err != nil {
		return false, err
	}
	if removed {
		if err := n.reloader.Reload(ctx, "sing-box"); err != nil {
			return true, err
		}
	}
	return removed, nil
}

// ExportBackup snapshots the database to backup_<timestamp>.db in the data directory.
func (n *Node) ExportBackup() (string, error) {
	backupFile := filepath.Join(n.opts.DataDir, "backup_"+time.Now().Format("20060102_150405")+".db")
	if err := n.store.Backup(backupFile); err != nil {
		return "", fmt.Errorf("write backup: %w", err)
	}
	return backupFile, nil
}

// Backups lists backup files in the data directory.
func (n *Node) Backups() ([]string, error) {
	return filepath.Glob(filepath.Join(n.opts.DataDir, "backup_*.db"))
}

// ForceRebuild asks the daemon to re-render and reload all managed processes.
func (n *Node) ForceRebuild(ctx context.Context) error {
	return n.reloader.ForceReload(ctx)
}

// ImportBackup replaces the database with a backup file and rebuilds configs.
func (n *Node) ImportBackup(ctx context.Context, file string) error {
	if err := n.store.Restore(file); err != nil {
		return fmt.Errorf("restore database: %w", err)
	}
	return n.reloader.Reload(ctx)
}
