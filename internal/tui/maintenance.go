package tui

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/rawizhere/uncut-core/internal/nodeops"
	"github.com/rawizhere/uncut-core/internal/updater"
)

func (m *Menu) showMaintenanceMenu(ctx context.Context) {
	for {
		var mAction string
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("Maintenance & Operations:").
					Options(
						huh.NewOption("1. Rebuild & Reload Configs", "restart"),
						huh.NewOption("2. Switch Sing-box Extended Version", "singbox_version"),
						huh.NewOption("3. Renew TLS Certificate", "renew_cert"),
						huh.NewOption("4. Export Database Backup", "backup"),
						huh.NewOption("5. Import Database Backup", "import_backup"),
						huh.NewOption("6. Set Hysteria 2 Bandwidth", "hysteria_bandwidth"),
						huh.NewOption("7. Set Hysteria 2 Obfs / h3 Posture", "hysteria_obfs"),
						huh.NewOption("8. Set Hysteria 2 Hop Ports", "hysteria_hop"),
						huh.NewOption("9. Set AmneziaWG Port", "awg_port"),
						huh.NewOption("10. Set External TLS Port", "tls_port"),
						huh.NewOption("11. Toggle Telegram Web Proxy", "webproxy"),
						huh.NewOption("12. Set DNS Upstreams & AWG DNS", "dns"),
						huh.NewOption("0. Back", "back"),
					).
					Value(&mAction),
			),
		)

		if err := form.Run(); err != nil || mAction == "back" || mAction == "" {
			return
		}

		switch mAction {
		case "restart":
			if err := m.node.ForceRebuild(ctx); err != nil {
				fmt.Printf("Error: %v\n", err)
				break
			}
			fmt.Println("\nConfigurations rebuilt and services reloaded.")
		case "singbox_version":
			m.switchSingboxVersion(ctx)
		case "renew_cert":
			m.renewCertificate(ctx)
		case "backup":
			m.exportBackup()
		case "import_backup":
			m.importBackup(ctx)
		case "hysteria_bandwidth":
			m.setHysteriaBandwidth(ctx)
		case "hysteria_obfs":
			m.setHysteriaObfs(ctx)
		case "hysteria_hop":
			m.setHysteriaHopPorts(ctx)
		case "awg_port":
			m.setAmneziaWGPort(ctx)
		case "tls_port":
			m.setTLSPort(ctx)
		case "webproxy":
			m.toggleWebProxy(ctx)
		case "dns":
			m.setDNS(ctx)
		}
	}
}

func (m *Menu) setDNS(ctx context.Context) {
	s := m.current()
	fmt.Printf("\nCurrent CoreDNS upstreams: %s\n", strings.Join(s.CoreDNSUpstreams(), " "))
	fmt.Printf("Current AWG DNS:           %s\n\n", strings.Join(s.AmneziaWGDNS(), ", "))

	var upstreamStr, awgStr string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("CoreDNS upstreams (comma-separated, blank = keep, default = reset):").
				Value(&upstreamStr),
			huh.NewInput().
				Title("AmneziaWG DNS IPs (comma-separated, blank = keep, default = reset):").
				Value(&awgStr),
		),
	)
	if err := form.Run(); err != nil {
		return
	}

	var upd nodeops.DNSUpdate
	parse := func(raw string) (bool, []string) {
		v := strings.TrimSpace(raw)
		if v == "" {
			return false, nil
		}
		if strings.EqualFold(v, "default") {
			return true, nil
		}
		return true, strings.Split(v, ",")
	}
	upd.SetUpstreams, upd.Upstreams = parse(upstreamStr)
	upd.SetAWGDNS, upd.AWGDNS = parse(awgStr)
	if !upd.SetUpstreams && !upd.SetAWGDNS {
		return
	}
	if err := m.node.SetDNS(ctx, upd); err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Println("DNS settings saved and services reloaded.")
}

func (m *Menu) renewCertificate(ctx context.Context) {
	settings := m.loaded()
	if settings == nil {
		fmt.Println("Failed to load settings.")
		return
	}

	fmt.Printf("\nRequesting TLS certificate for %s...\n", settings.Domain)
	if err := m.node.RenewCert(ctx); err != nil {
		fmt.Printf("Certificate issuance error: %v\n\n", err)
		return
	}
	fmt.Println("TLS Certificate renewed successfully and services reloaded.")
}

func (m *Menu) switchSingboxVersion(ctx context.Context) {
	fmt.Println("\nFetching available releases from GitHub...")
	var opts []huh.Option[string]
	if updater.SingBoxBin(m.node.Options().InstallDir) != "sing-box" {
		imageVer := updater.ImageVersion()
		label := "Use image version (patched)"
		if imageVer != "" {
			label = fmt.Sprintf("Use image version (%s, patched)", imageVer)
		}
		opts = append(opts, huh.NewOption(label, "?reset"))
	}
	versions, err := updater.GetAvailableVersions(ctx, nil)
	if err != nil || len(versions) == 0 {
		// api.github.com is unreliable from some datacenters; offer a manual version instead of dying on the fetch.
		fmt.Printf("Failed to fetch versions: %v\n", err)
		opts = append(opts, huh.NewOption("Enter a version manually", "?manual"))
	}

	current := updater.CurrentVersion(m.node.Options().InstallDir)
	for _, v := range versions {
		if v != "" && v == current {
			opts = append(opts, huh.NewOption(v+" (current)", v))
		} else {
			opts = append(opts, huh.NewOption(v, v))
		}
	}

	var targetVer, manualVer string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title(fmt.Sprintf("Select Sing-box Extended Version (current: %s):", current)).
				Options(opts...).
				Value(&targetVer),
		),
		huh.NewGroup(
			huh.NewInput().
				Title("Sing-box Extended version (e.g. 1.13.18-extended-2.6.5):").
				Value(&manualVer),
		).WithHideFunc(func() bool { return targetVer != "?manual" }),
	)
	if err := form.Run(); err != nil || targetVer == "" {
		return
	}
	if targetVer == "?manual" {
		targetVer = strings.TrimSpace(manualVer)
		if targetVer == "" {
			return
		}
	}

	if targetVer == "?reset" {
		removed, err := m.node.ResetSingbox(ctx)
		if err != nil {
			fmt.Printf("Reset error: %v\n\n", err)
			return
		}
		if removed {
			fmt.Printf("Volume override removed; restarted onto image sing-box (%s).\n\n", updater.ImageVersion())
		} else {
			fmt.Println("Already using the image sing-box binary.")
		}
		return
	}

	fmt.Println("Note: upstream shtorm-7 releases do not include the local muxfix patch and shadow the image binary until reset.")
	fmt.Printf("Downloading and installing %s...\n", targetVer)
	installed, err := m.node.SwitchSingbox(ctx, targetVer)
	if !installed && err != nil {
		fmt.Printf("Installation error: %v\n\n", err)
		return
	}
	if installed && err != nil {
		fmt.Printf("Sing-box installed; not switched yet: %v\n\n", err)
		return
	}
	fmt.Printf("Sing-box updated to %s and service restarted.\n\n", targetVer)
}

func (m *Menu) exportBackup() {
	backupFile, err := m.node.ExportBackup()
	if err != nil {
		fmt.Printf("Backup failed: %v\n\n", err)
		return
	}

	fmt.Printf("\nBackup created successfully:\n%s\n\n", backupFile)
}

func (m *Menu) importBackup(ctx context.Context) {
	backupFiles, err := m.node.Backups()
	if err != nil {
		fmt.Printf("Read data directory error: %v\n\n", err)
		return
	}
	if len(backupFiles) == 0 {
		fmt.Printf("\nNo backup files found in %s.\n", m.node.Options().DataDir)
		return
	}

	var opts []huh.Option[string]
	for _, f := range backupFiles {
		opts = append(opts, huh.NewOption(filepath.Base(f), f))
	}

	var selectedFile string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Select backup database to restore:").
				Options(opts...).
				Value(&selectedFile),
		),
	)

	if err := form.Run(); err != nil || selectedFile == "" {
		return
	}

	var confirm bool
	cForm := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(fmt.Sprintf("Overwrite database with %s?", filepath.Base(selectedFile))).
				Value(&confirm),
		),
	)
	if err := cForm.Run(); err != nil || !confirm {
		return
	}

	if err := m.node.ImportBackup(ctx, selectedFile); err != nil {
		fmt.Printf("Failed to restore database: %v\n\n", err)
		return
	}
	fmt.Printf("\nDatabase restored from %s and configurations reloaded.\n\n", filepath.Base(selectedFile))
}
