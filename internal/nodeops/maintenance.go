package nodeops

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/rawizhere/uncut-core/internal/acme"
	"github.com/rawizhere/uncut-core/internal/updater"
)

// SetCert installs a custom certificate covering the node domain and reloads nginx and sing-box.
func (n *Node) SetCert(ctx context.Context, certData, keyData []byte) (string, error) {
	settings, err := n.LoadSettings()
	if err != nil {
		return "", err
	}
	mgr := acme.New(settings.Domain, settings.Email, n.opts.CertsDir(), n.opts.WebRoot)
	if err := mgr.Install(certData, keyData); err != nil {
		return "", fmt.Errorf("install certificate for %s: %w", settings.Domain, err)
	}
	return settings.Domain, n.reloader.Reload(ctx)
}

// SwitchSingbox installs a sing-box release and restarts the child; a failed switch puts the previous binary back.
func (n *Node) SwitchSingbox(ctx context.Context, version string) error {
	if err := updater.InstallSingboxVersion(ctx, version, filepath.Join(n.opts.InstallDir, "bin", "sing-box")); err != nil {
		return err
	}
	return n.finishSwitch(ctx)
}

// ResetSingbox removes the volume sing-box override and restarts onto the image binary; false means there was no override.
func (n *Node) ResetSingbox(ctx context.Context) (bool, error) {
	removed, err := updater.ResetToImage(n.opts.InstallDir)
	if err != nil || !removed {
		return false, err
	}
	if err := n.finishSwitch(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (n *Node) finishSwitch(ctx context.Context) error {
	err := n.reloader.Reload(ctx, "sing-box")
	if err == nil {
		if err := updater.FinishSwitch(n.opts.InstallDir, true); err != nil {
			return fmt.Errorf("sing-box switched, but the old binary was not cleaned up: %w", err)
		}
		return nil
	}
	err = fmt.Errorf("sing-box not switched: %w", err)
	if undo := updater.FinishSwitch(n.opts.InstallDir, false); undo != nil {
		return errors.Join(err, fmt.Errorf("put the previous binary back: %w", undo))
	}
	// Ctrl+C must not leave the child running a binary that is no longer on disk.
	if undo := n.reloader.Reload(context.WithoutCancel(ctx), "sing-box"); undo != nil {
		return errors.Join(err, fmt.Errorf("restart the previous binary: %w", undo))
	}
	return err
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
