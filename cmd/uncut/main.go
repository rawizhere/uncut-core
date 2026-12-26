package main

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/nodeops"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/tui"
	"github.com/rawizhere/uncut-core/internal/updater"
	"github.com/spf13/cobra"
)

// noStore marks commands that never touch the database, so they work before the node is installed.
const noStore = "no-store"

type cliApp struct {
	dataDir    string
	installDir string
	store      *db.Store
	opts       setup.Options
	node       *nodeops.Node
	reloader   nodeops.Reloader
}

func (a *cliApp) close() {
	if a.store != nil {
		_ = a.store.Close()
		a.store = nil
	}
	a.node = nil
}

func (a *cliApp) hostHint() string {
	s, err := a.node.LoadSettings()
	if err != nil {
		return "deployments/host.sh"
	}
	return config.HostApplyCommand(s)
}

func main() {
	appCfg := config.LoadAppConfig()
	config.InitLogger(appCfg.LogLevel)

	app := &cliApp{}
	rootCmd := newRootCmd(app)

	err := rootCmd.Execute()
	app.close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd(app *cliApp) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "raw",
		SilenceErrors: true,
		SilenceUsage:  true,
		Short:         "Uncut Core Next-Generation Stealth VPN & Telegram Proxy Manager",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			app.opts = setup.DefaultOptions(app.dataDir, app.installDir)
			if skipsStore(cmd) {
				app.node = nodeops.New(nil, app.opts, app.reloader)
				return nil
			}
			// 0755 lets the nginx workers traverse into their log directory.
			if err := os.MkdirAll(app.dataDir, 0755); err != nil {
				return fmt.Errorf("create data directory: %w", err)
			}
			var err error
			app.store, err = db.New(filepath.Join(app.dataDir, "uncut.db"))
			if err != nil {
				return err
			}
			app.node = nodeops.New(app.store, app.opts, app.reloader)
			return nil
		},
	}

	rootCmd.PersistentFlags().StringVar(&app.dataDir, "data-dir", "/opt/uncut/data", "Path to data directory")
	rootCmd.PersistentFlags().StringVar(&app.installDir, "install-dir", "/opt/sing-box", "Path to binary and config directory")

	rootCmd.RunE = func(cmd *cobra.Command, args []string) error {
		return app.openMenu(cmd)
	}

	rootCmd.AddCommand(versionCmd())
	rootCmd.AddCommand(app.singboxVersionCmd())
	rootCmd.AddCommand(app.daemonCmd())
	rootCmd.AddCommand(app.menuCmd())
	rootCmd.AddCommand(app.addClientCmd())
	rootCmd.AddCommand(app.disableClientCmd())
	rootCmd.AddCommand(app.enableClientCmd())
	rootCmd.AddCommand(breaking(app.delClientCmd()))
	rootCmd.AddCommand(app.listClientsCmd())
	rootCmd.AddCommand(app.qrCmd())
	rootCmd.AddCommand(app.awgConfCmd())
	rootCmd.AddCommand(app.syncIPCmd())
	rootCmd.AddCommand(app.renewCertCmd())
	rootCmd.AddCommand(breaking(app.changeDomainCmd()))
	rootCmd.AddCommand(app.infoCmd())
	rootCmd.AddCommand(app.doctorCmd())
	rootCmd.AddCommand(breaking(app.rotatePathsCmd()))
	rootCmd.AddCommand(breaking(app.rotateSubCmd()))
	rootCmd.AddCommand(app.setProtocolsCmd())
	rootCmd.AddCommand(app.setClientProtocolsCmd())
	rootCmd.AddCommand(app.setClientEgressCmd())
	rootCmd.AddCommand(app.setWebProxyCmd())
	rootCmd.AddCommand(app.setDoHCmd())
	rootCmd.AddCommand(app.setDNSCmd())
	rootCmd.AddCommand(app.setTelegramRouteCmd())
	rootCmd.AddCommand(app.setWebProxySecretsCmd())
	rootCmd.AddCommand(app.setUpstreamCmd())
	rootCmd.AddCommand(app.setEgressCmd())
	rootCmd.AddCommand(breaking(app.setMTProtoTLSCmd()))
	rootCmd.AddCommand(breaking(app.setSNICmd()))
	rootCmd.AddCommand(app.setCertCmd())
	rootCmd.AddCommand(app.hysteria2BandwidthCmd())
	rootCmd.AddCommand(breaking(app.setObfsCmd()))
	rootCmd.AddCommand(breaking(app.setHopPortsCmd()))
	rootCmd.AddCommand(breaking(app.setAwgPortCmd()))
	rootCmd.AddCommand(breaking(app.setTLSPortCmd()))
	rootCmd.AddCommand(app.backupCmd())
	rootCmd.AddCommand(breaking(app.restoreCmd()))

	return rootCmd
}

func parseToggleState(on, off bool, args []string) (bool, error) {
	if on && off {
		return false, fmt.Errorf("pass either --on or --off, not both")
	}
	switch {
	case on:
		if len(args) > 0 {
			return false, fmt.Errorf("give the state either as an argument or with --on/--off, not both")
		}
		return true, nil
	case off:
		if len(args) > 0 {
			return false, fmt.Errorf("give the state either as an argument or with --on/--off, not both")
		}
		return false, nil
	case len(args) == 1:
		switch strings.ToLower(strings.TrimSpace(args[0])) {
		case "on", "enable", "true", "1":
			return true, nil
		case "off", "disable", "false", "0":
			return false, nil
		default:
			return false, fmt.Errorf("expected on or off, got %q", args[0])
		}
	default:
		return false, fmt.Errorf("pass on/off or --on/--off")
	}
}

func parsePortArg(cmd *cobra.Command, args []string, flagVal int, zeroHint string) (int, error) {
	if len(args) > 0 {
		if cmd.Flags().Changed("port") {
			return 0, fmt.Errorf("give the port either as an argument or with --port, not both")
		}
		pos, err := strconv.Atoi(args[0])
		if err != nil {
			return 0, fmt.Errorf("port: %w", err)
		}
		return pos, nil
	}
	if !cmd.Flags().Changed("port") {
		return 0, fmt.Errorf("port is required: pass it as an argument or with --port; %s", zeroHint)
	}
	return flagVal, nil
}

// breaking gates a command that kills issued client links behind --yes, so an agent or a script never runs one by accident.
func breaking(c *cobra.Command) *cobra.Command {
	var yes bool
	c.Flags().BoolVar(&yes, "yes", false, "confirm: this kills issued client links")
	run := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if !yes {
			return fmt.Errorf("%s kills issued client links; rerun with --yes", cmd.Name())
		}
		return run(cmd, args)
	}
	return c
}

// nameFlag registers -n as a hidden alias of the positional client name, kept for older scripts.
func nameFlag(cmd *cobra.Command) {
	cmd.Flags().StringP("name", "n", "", "client name")
	_ = cmd.Flags().MarkHidden("name")
}

// clientName reads the client name from the argument or its -n alias.
func clientName(cmd *cobra.Command, args []string) (string, error) {
	name, _ := cmd.Flags().GetString("name")
	if name == "" && len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return "", fmt.Errorf("client name is required")
	}
	return name, nil
}

// skipsStore reports commands that run without the database: noStore ones and cobra's own help and completion.
func skipsStore(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		switch c.Name() {
		case "help", "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
			return true
		}
		if c.Annotations[noStore] != "" {
			return true
		}
	}
	return false
}

func (a *cliApp) daemonCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run Uncut Core Supervisor Daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			appCfg := config.LoadAppConfig()

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			return nodeops.Daemon(ctx, a.store, appCfg, a.opts)
		},
	}

	return cmd
}

func (a *cliApp) singboxVersionCmd() *cobra.Command {
	var reset bool
	cmd := &cobra.Command{
		Use:         "singbox-version [version]",
		Short:       "Install an upstream Sing-box Extended release or --reset back to the image binary",
		Args:        cobra.MaximumNArgs(1),
		Annotations: map[string]string{noStore: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			// Ctrl+C must reach the rollback instead of killing the switch halfway.
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			out := cmd.OutOrStdout()
			if reset {
				if len(args) > 0 {
					return fmt.Errorf("pass either a version or --reset, not both")
				}
				removed, err := a.node.ResetSingbox(ctx)
				if err != nil {
					return err
				}
				if !removed {
					_, _ = fmt.Fprintf(out, "Already using the image sing-box binary (%s).\n", updater.ImageVersion())
					return nil
				}
				_, _ = fmt.Fprintf(out, "Volume sing-box override removed; restarted onto image sing-box (%s).\n", updater.ImageVersion())
				return nil
			}
			if len(args) != 1 {
				return fmt.Errorf("version is required (or pass --reset to restore the image binary)")
			}
			target := strings.TrimPrefix(args[0], "v")
			_, _ = fmt.Fprintln(out, "Note: upstream shtorm-7 binaries do not include the local muxfix patch and shadow the image binary until `raw singbox-version --reset`.")
			_, _ = fmt.Fprintf(out, "Downloading and installing %s...\n", target)
			if err := a.node.SwitchSingbox(ctx, target); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(out, "Sing-box installed and restarted onto the new binary.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&reset, "reset", false, "remove volume override and return to the patched image binary")
	return cmd
}

func (a *cliApp) menuCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "menu",
		Short: "Open interactive terminal administration menu",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.openMenu(cmd)
		},
	}
}

func (a *cliApp) openMenu(cmd *cobra.Command) error {
	return tui.NewMenu(a.node).Run(cmd.Context())
}

func (a *cliApp) addClientCmd() *cobra.Command {
	var (
		asJSON bool
		protos []string
	)
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Add a new client",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}

			view, err := a.node.AddClient(cmd.Context(), name, protos)
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(view)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Client %s added.\nUUID: %s\nSubscription: %s\n", view.Name, view.UUID, view.Subscription)
			return nil
		},
	}
	nameFlag(cmd)
	cmd.Flags().StringSliceVar(&protos, "protocols", nil, "Protocols to enable, defaults to the standard set")
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) rotateSubCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate-sub <name>",
		Short: "Regenerate a client's subscription token; the old subscription URL dies",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}
			view, err := a.node.RotateSub(cmd.Context(), name)
			if err != nil {
				return err
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Subscription rotated for %s.\nNew URL: %s\nOld URL no longer works.\n", view.Name, view.Subscription)
			return nil
		},
	}
	nameFlag(cmd)
	return cmd
}

func (a *cliApp) qrCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "qr <name|uuid>",
		Short: "Print a client's subscription URL as an ASCII QR code",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}
			subURL, qr, err := a.node.ClientQR(name)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\n\n%s", subURL, qr)
			return nil
		},
	}
	nameFlag(cmd)
	return cmd
}

func (a *cliApp) awgConfCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "awg-conf <name|uuid>",
		Short: "Print a standard AmneziaWG .conf file for routers and native clients",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}
			conf, err := a.node.ClientAWGConf(name)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), conf)
			return nil
		},
	}
	nameFlag(cmd)
	return cmd
}

func (a *cliApp) setClientEgressCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "set-client-egress <name|uuid> <direct|inherit>",
		Short: "Override node WARP egress for one client (direct bypasses WARP; inherit follows node)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			view, err := a.node.SetClientEgress(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(view)
			}
			mode := view.Egress
			if mode == "" {
				mode = "inherit"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Client %s egress set to %s.\n", view.Name, mode)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) disableClientCmd() *cobra.Command {
	return a.clientToggleCmd(
		"disable <name|uuid>",
		"Disable a client without deleting its keys or subscription token",
		true,
	)
}

func (a *cliApp) enableClientCmd() *cobra.Command {
	return a.clientToggleCmd(
		"enable <name|uuid>",
		"Re-enable a disabled client",
		false,
	)
}

func (a *cliApp) clientToggleCmd(use, short string, disabled bool) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}
			view, err := a.node.SetClientDisabled(cmd.Context(), name, disabled)
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(view)
			}
			state := "enabled"
			if view.Disabled {
				state = "disabled"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Client %s %s.\n", view.Name, state)
			return nil
		},
	}
	nameFlag(cmd)
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) delClientCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "del <name|uuid>",
		Short: "Delete a client by name or UUID",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}

			if err := a.node.DeleteClient(cmd.Context(), name); err != nil {
				return err
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Client %s removed.\n", name)
			return nil
		},
	}
	nameFlag(cmd)
	return cmd
}

func (a *cliApp) listClientsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all active clients",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := a.node.ListClients(cmd.Context())
			if err != nil {
				return err
			}

			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(list)
			}

			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Active Clients:")
			for _, c := range list.Clients {
				protos := "inherit server set"
				if c.ProtocolsExplicit {
					protos = strings.Join(c.Protocols, ", ")
				}
				suffix := ""
				if c.Disabled {
					suffix += " [disabled]"
				}
				if c.Egress != "" {
					suffix += " [" + c.Egress + "]"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "• %s%s\n  UUID: %s\n  Protocols: %s\n  Subscription: %s\n", c.Name, suffix, c.UUID, protos, c.Subscription)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) syncIPCmd() *cobra.Command {
	var forceIP string
	cmd := &cobra.Command{
		Use:   "sync-ip",
		Short: "Sync public IPv4 address",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			newIP, err := a.node.SyncIP(cmd.Context(), forceIP)
			if err != nil {
				return err
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Server IP updated: %s\n", newIP)
			return nil
		},
	}
	cmd.Flags().StringVar(&forceIP, "force", "", "Force specific IPv4 address")
	return cmd
}

func (a *cliApp) renewCertCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "renew-cert",
		Short: "Force renewal of SSL/TLS certificate",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.node.RenewCert(cmd.Context()); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "SSL/TLS certificate renewed successfully and Nginx reloaded.")
			return nil
		},
	}
}

func (a *cliApp) changeDomainCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "change-domain <domain>",
		Short: "Change server domain and regenerate certificates",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.node.ChangeDomain(cmd.Context(), args[0]); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Domain successfully changed to %s and all subscriptions updated.\n", strings.TrimSpace(strings.ToLower(args[0])))
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "DOMAIN in deployments/.env only seeds a fresh node; update it too so the file matches.")
			return nil
		},
	}
}

func (a *cliApp) doctorCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run local health checks: daemon, configs, revision, dns, ports, certificate, transports, tg bridge, subscriptions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			checks := a.node.Doctor(cmd.Context())
			failed := 0
			for _, c := range checks {
				if !c.Pass {
					failed++
				}
			}
			if asJSON {
				if err := json.NewEncoder(cmd.OutOrStdout()).Encode(checks); err != nil {
					return err
				}
				if failed > 0 {
					return fmt.Errorf("doctor: %d of %d checks failed", failed, len(checks))
				}
				return nil
			}

			passed := 0
			for _, c := range checks {
				status := "FAIL"
				if c.Pass {
					status = "PASS"
					passed++
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-14s %s  %s\n", c.Name+":", status, c.Detail)
				if c.Fix != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-14s       fix: %s\n", "", c.Fix)
				}
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "result: %d/%d PASS\n", passed, len(checks))
			if failed > 0 {
				return fmt.Errorf("doctor: %d of %d checks failed", failed, len(checks))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) infoCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "info",
		Short: "Print node state: region, transport revision, certificate expiry",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			info, err := a.node.GetInfo()
			if err != nil {
				return err
			}

			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "version:       %s\n", info.Version)
			_, _ = fmt.Fprintf(out, "tag:           %s\n", info.Tag)
			_, _ = fmt.Fprintf(out, "domain:        %s\n", info.Domain)
			if info.TLSPort != 0 && info.TLSPort != config.DefaultTLSPort {
				_, _ = fmt.Fprintf(out, "tls port:      %d\n", info.TLSPort)
			}
			_, _ = fmt.Fprintf(out, "transport rev: %s\n", info.TransportRev)
			_, _ = fmt.Fprintf(out, "protocols:     %s\n", strings.Join(info.Protocols, ", "))
			_, _ = fmt.Fprintf(out, "clients:       %d\n", info.Clients)
			_, _ = fmt.Fprintf(out, "cert expires:  %s\n", info.CertExpires)
			_, _ = fmt.Fprintf(out, "egress:        %s\n", cmp.Or(info.Egress, "direct"))
			if info.Upstream != "" {
				_, _ = fmt.Fprintf(out, "upstream:      %s\n", info.Upstream)
			}
			if info.TelegramRoute {
				mode := "on"
				if info.WebProxyCascaded {
					mode = "on (cascade + webproxy)"
				} else if info.Egress == "warp" {
					mode = "on (bypass WARP)"
				}
				_, _ = fmt.Fprintf(out, "tg route:      %s\n", mode)
			}
			if !info.WebProxyEnabled {
				_, _ = fmt.Fprintln(out, "tg web proxy:  off (raw set-webproxy --on)")
			} else if info.WebProxyURL != "" {
				_, _ = fmt.Fprintf(out, "tg web proxy:  %s\n", info.WebProxyURL)
				_, _ = fmt.Fprintf(out, "bridge page:   %s\n", info.BridgeURL)
			}
			if len(info.WebProxyExtraSecrets) > 0 {
				_, _ = fmt.Fprintf(out, "tg wp secrets: %d extra\n", len(info.WebProxyExtraSecrets))
			}
			if info.MTProtoURL != "" {
				_, _ = fmt.Fprintf(out, "mtproto:       %s\n", info.MTProtoURL)
				_, _ = fmt.Fprintf(out, "mtproto fake:  %s\n", info.MTProtoTLSDomain)
			} else {
				_, _ = fmt.Fprintln(out, "mtproto:       FakeTLS off (raw set-mtproto-tls <third-party>)")
			}
			if info.SingBoxVersion != "" {
				_, _ = fmt.Fprintf(out, "singbox:       %s\n", info.SingBoxVersion)
			}
			if info.SingBoxImageVersion != "" && info.SingBoxImageVersion != info.SingBoxVersion {
				_, _ = fmt.Fprintf(out, "singbox image: %s (volume copy takes precedence; raw menu: switch)\n", info.SingBoxImageVersion)
			}
			if info.DoHEnabled {
				_, _ = fmt.Fprintf(out, "doh:           %s\n", info.DohURL)
			} else {
				_, _ = fmt.Fprintln(out, "doh:           off (raw set-doh --on)")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) setProtocolsCmd() *cobra.Command {
	var (
		protos []string
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "set-protocols",
		Short: "Replace the node's server protocol set",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(protos) == 0 {
				return fmt.Errorf("--protocols is required")
			}

			applied, err := a.node.SetProtocols(cmd.Context(), protos)
			if err != nil {
				return err
			}

			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"protocols": applied})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Protocols set to %s\n", strings.Join(applied, ", "))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&protos, "protocols", nil, "comma-separated protocols to enable")
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) hysteria2BandwidthCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "hysteria2-bandwidth <up> <down>",
		Short: "Set the hysteria2 brutal-CC bandwidth caps in Mbps, 0 clears back to BBR",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			up, err := strconv.Atoi(args[0])
			if err != nil {
				return fmt.Errorf("up: %w", err)
			}
			down, err := strconv.Atoi(args[1])
			if err != nil {
				return fmt.Errorf("down: %w", err)
			}

			if err := a.node.SetHysteria2Bandwidth(cmd.Context(), up, down); err != nil {
				return err
			}
			if up == 0 && down == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Hysteria2 bandwidth cleared, back to BBR")
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Hysteria2 bandwidth set: up %d Mbps, down %d Mbps\n", up, down)
			return nil
		},
	}
}

func (a *cliApp) setHopPortsCmd() *cobra.Command {
	var useDefault bool
	cmd := &cobra.Command{
		Use:   "set-hop-ports [from:to]",
		Short: "Set the Hysteria2 UDP port-hopping range; --default resets to 20000:30000",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hopRange := ""
			if useDefault {
				if len(args) > 0 {
					return fmt.Errorf("give either a port range or --default, not both")
				}
			} else {
				if len(args) != 1 {
					return fmt.Errorf("port range is required in from:to form (or pass --default to reset to %s)", config.Hysteria2HopPortsDefault)
				}
				hopRange = args[0]
			}
			applied, err := a.node.SetHysteria2HopPorts(cmd.Context(), hopRange)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Hysteria2 hop ports set to %s; configs rebuilt\n", applied)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Apply it on the host: %s\n", a.hostHint())
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "hy2:// links already issued carry the old mport= range and must be re-issued.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&useDefault, "default", false, "reset to the default "+config.Hysteria2HopPortsDefault)
	return cmd
}

func (a *cliApp) setAwgPortCmd() *cobra.Command {
	var port int
	cmd := &cobra.Command{
		Use:   "set-awg-port [port]",
		Short: "Set the AmneziaWG UDP listen port; 0 resets to the default 45820",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := parsePortArg(cmd, args, port, "0 resets to the default 45820")
			if err != nil {
				return err
			}
			if err := a.node.SetAmneziaWGPort(cmd.Context(), p); err != nil {
				return err
			}
			if p == 0 {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "AmneziaWG port reset to the default %d; configs rebuilt\n", config.DefaultAmneziaWGPort)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Apply it on the host: %s\n", a.hostHint())
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "AmneziaWG port set to %d; configs rebuilt\n", p)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Open it on the host: %s\n", a.hostHint())
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "wireguard:// links already issued carry the old port and must be re-issued.")
			return nil
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "UDP port, 1..65535 (0 = default 45820)")
	return cmd
}

func (a *cliApp) setTLSPortCmd() *cobra.Command {
	var port int
	cmd := &cobra.Command{
		Use:   "set-tls-port [port]",
		Short: "Set the external TCP TLS port for links and subscriptions; 0 or 443 resets to 443",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := parsePortArg(cmd, args, port, "0 or 443 resets to 443")
			if err != nil {
				return err
			}
			applied, err := a.node.SetTLSPort(cmd.Context(), p)
			if err != nil {
				return err
			}
			if applied == config.DefaultTLSPort {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "External TLS port reset to %d; subscriptions rebuilt\n", applied)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Clean up host redirect if present: %s\n", a.hostHint())
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "External TLS port set to %d; subscriptions rebuilt\n", applied)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Open and redirect it on the host: %s\n", a.hostHint())
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "TCP 443 stays open; refresh client subscriptions and Telegram links to use the new port.")
			return nil
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "TCP port, 1..65535 (0 or 443 = default 443)")
	return cmd
}

func (a *cliApp) setWebProxyCmd() *cobra.Command {
	var on, off bool
	cmd := &cobra.Command{
		Use:   "set-webproxy [on|off]",
		Short: "Enable or disable the Telegram Web Proxy bridge (tproxy-server and mtproto-proxy)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			enabled, err := parseToggleState(on, off, args)
			if err != nil {
				return err
			}
			if err := a.node.SetWebProxyEnabled(cmd.Context(), enabled); err != nil {
				return err
			}
			if enabled {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Telegram Web Proxy enabled: tproxy-server, mtproto-proxy, and /?bridge= are active")
			} else {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Telegram Web Proxy disabled: tproxy-server and mtproto-proxy stopped, /?bridge= removed")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&on, "on", false, "enable Telegram Web Proxy")
	cmd.Flags().BoolVar(&off, "off", false, "disable Telegram Web Proxy")
	return cmd
}

func (a *cliApp) setDoHCmd() *cobra.Command {
	var on, off bool
	cmd := &cobra.Command{
		Use:   "set-doh [on|off]",
		Short: "Enable or disable CoreDNS and the private DoH endpoint",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			enabled, err := parseToggleState(on, off, args)
			if err != nil {
				return err
			}
			if err := a.node.SetDoHEnabled(cmd.Context(), enabled); err != nil {
				return err
			}
			if enabled {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Private DoH enabled: coredns and nginx /dns-query route are active")
			} else {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Private DoH disabled: coredns stopped and nginx /dns-query route removed")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&on, "on", false, "enable CoreDNS and DoH endpoint")
	cmd.Flags().BoolVar(&off, "off", false, "disable CoreDNS and DoH endpoint")
	return cmd
}

func (a *cliApp) setDNSCmd() *cobra.Command {
	var upstreams, awgDNS []string
	var clear bool
	cmd := &cobra.Command{
		Use:   "set-dns",
		Short: "Show or override CoreDNS upstreams and AmneziaWG client DNS",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			setUpstreams := cmd.Flags().Changed("upstream")
			setAWGDNS := cmd.Flags().Changed("awg")
			if clear && (setUpstreams || setAWGDNS) {
				return fmt.Errorf("pass either --clear or --upstream/--awg, not both")
			}
			if clear || setUpstreams || setAWGDNS {
				upd := nodeops.DNSUpdate{
					SetUpstreams: clear || setUpstreams,
					SetAWGDNS:    clear || setAWGDNS,
				}
				if !clear {
					upd.Upstreams = upstreams
					upd.AWGDNS = awgDNS
				}
				if err := a.node.SetDNS(cmd.Context(), upd); err != nil {
					return err
				}
			}
			s, err := a.node.LoadSettings()
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "coredns upstreams: %s\n", strings.Join(s.CoreDNSUpstreams(), " "))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "awg dns:           %s\n", strings.Join(s.AmneziaWGDNS(), ", "))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&upstreams, "upstream", nil, "CoreDNS forward upstream(s), e.g. tls://9.9.9.9,tls://8.8.8.8")
	cmd.Flags().StringSliceVar(&awgDNS, "awg", nil, "AmneziaWG client DNS IP(s), e.g. 9.9.9.9,149.112.112.112")
	cmd.Flags().BoolVar(&clear, "clear", false, "reset both CoreDNS upstreams and AWG DNS to defaults")
	return cmd
}

func (a *cliApp) setTelegramRouteCmd() *cobra.Command {
	var on, off bool
	cmd := &cobra.Command{
		Use:   "set-telegram-route [on|off]",
		Short: "Toggle cascade-aware Telegram routing (entry: force Telegram & webproxy through upstream; exit: bypass WARP)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			enabled, err := parseToggleState(on, off, args)
			if err != nil {
				return err
			}
			if err := a.node.SetTelegramRoute(cmd.Context(), enabled); err != nil {
				return err
			}
			if enabled {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Telegram routing enabled: entry nodes cascade Telegram & webproxy via upstream; WARP exits send Telegram direct")
			} else {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Telegram routing disabled: reverted to default routing and local mtproto-proxy")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&on, "on", false, "enable cascade-aware Telegram routing")
	cmd.Flags().BoolVar(&off, "off", false, "disable cascade-aware Telegram routing")
	return cmd
}

func (a *cliApp) setWebProxySecretsCmd() *cobra.Command {
	var clearSecrets bool
	cmd := &cobra.Command{
		Use:   "set-webproxy-secrets <hex>...",
		Short: "Allow extra 32-hex webproxy secrets from cascade entry nodes on this node's mtproto-proxy; --clear removes them",
		RunE: func(cmd *cobra.Command, args []string) error {
			if clearSecrets == (len(args) > 0) {
				return fmt.Errorf("pass one or more 32-hex secrets or --clear")
			}
			applied, err := a.node.SetWebProxyExtraSecrets(cmd.Context(), args)
			if err != nil {
				return err
			}
			if len(applied) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Extra webproxy secrets cleared; mtproto-proxy accepts only this node's own secret")
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Extra webproxy secrets saved (%d); mtproto-proxy restarted\n", len(applied))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearSecrets, "clear", false, "remove all extra webproxy secrets")
	return cmd
}

func (a *cliApp) setUpstreamCmd() *cobra.Command {
	var clearUpstream bool
	cmd := &cobra.Command{
		Use:   "set-upstream <link>...",
		Short: "Cascade: send all client traffic through other nodes' hy2:// or vless:// links, first preferred; --clear goes back to direct",
		RunE: func(cmd *cobra.Command, args []string) error {
			if clearUpstream == (len(args) > 0) {
				return fmt.Errorf("pass hy2:// or vless:// links in priority order or --clear")
			}
			if err := a.node.SetUpstream(cmd.Context(), args); err != nil {
				return err
			}
			if len(args) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Upstream cleared: client traffic leaves direct")
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Upstream set: client traffic leaves through %d upstream node(s), first available wins\n", len(args))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearUpstream, "clear", false, "drop the upstream and leave direct")
	return cmd
}

func (a *cliApp) setEgressCmd() *cobra.Command {
	var clearEgress bool
	cmd := &cobra.Command{
		Use:   "set-egress warp",
		Args:  cobra.MaximumNArgs(1),
		Short: "Exit client traffic through Cloudflare WARP instead of the node's own address; --clear goes back to direct",
		RunE: func(cmd *cobra.Command, args []string) error {
			if clearEgress != (len(args) == 0) || (!clearEgress && args[0] != "warp") {
				return fmt.Errorf("pass either warp or --clear")
			}
			if err := a.node.SetEgress(cmd.Context(), clearEgress); err != nil {
				return err
			}
			if clearEgress {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Egress cleared: client traffic leaves from the node's own address")
			} else {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Egress set: client traffic exits through Cloudflare WARP, sites blocked in Russia direct; if WARP is down, the rest does not leave at all")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearEgress, "clear", false, "exit from the node's own address again")
	return cmd
}

func (a *cliApp) setObfsCmd() *cobra.Command {
	var clearObfs bool
	cmd := &cobra.Command{
		Use:   "set-obfs [password]",
		Short: "Set the hysteria2 salamander obfs password; --clear drops it and answers h3 probes with a stock 404",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			password := ""
			if clearObfs {
				if len(args) > 0 {
					return fmt.Errorf("give either a password or --clear, not both")
				}
			} else {
				if len(args) != 1 {
					return fmt.Errorf("pass the obfs password as an argument, or --clear to drop obfs")
				}
				password = args[0]
			}
			if err := a.node.SetHysteria2Obfs(cmd.Context(), password); err != nil {
				return err
			}
			if password == "" {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Obfs cleared: UDP 443 now answers unauthenticated h3 probes with the stock 404")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "hy2 links already issued carry the obfs password and must be re-issued: clients refresh their subscription")
				return nil
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Salamander obfs set: UDP 443 answers nothing an h3 client can read")
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "hy2 links already issued carry the old or no obfs password and must be re-issued: clients refresh their subscription")
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearObfs, "clear", false, "drop the obfs password, switch UDP 443 to the h3 masquerade posture")
	return cmd
}

func (a *cliApp) rotatePathsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rotate-paths",
		Short: "Regenerate random transport paths; every issued client link dies",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			rev, err := a.node.RotatePaths(cmd.Context())
			if err != nil {
				return err
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Transport paths rotated, rev %s. Re-issue every issued client link.\n", rev)
			return nil
		},
	}
}

func (a *cliApp) setClientProtocolsCmd() *cobra.Command {
	var (
		protos  []string
		inherit bool
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "set-client-protocols <name>",
		Short: "Per-client protocol allowlist; --inherit goes back to the server set",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}
			if inherit == (len(protos) > 0) {
				return fmt.Errorf("either --protocols or --inherit is required, not both")
			}

			var view *nodeops.ClientView
			if inherit {
				view, err = a.node.InheritClientProtocols(cmd.Context(), name)
			} else {
				view, err = a.node.SetClientProtocols(cmd.Context(), name, protos)
			}
			if err != nil {
				return err
			}

			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(view)
			}
			if inherit {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Client %s inherits the server protocol set\n", name)
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Client %s allowlist: %s\n", name, strings.Join(protos, ", "))
			}
			return nil
		},
	}
	nameFlag(cmd)
	cmd.Flags().StringSliceVar(&protos, "protocols", nil, "comma-separated protocol allowlist")
	cmd.Flags().BoolVar(&inherit, "inherit", false, "reset to the server set")
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) setMTProtoTLSCmd() *cobra.Command {
	var domain string
	var clearTLS bool
	cmd := &cobra.Command{
		Use:   "set-mtproto-tls [domain]",
		Short: "Enable MTProxy FakeTLS via a third-party domain; --clear disables it",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if domain != "" {
					return fmt.Errorf("give the domain either as an argument or with --domain, not both")
				}
				domain = args[0]
			}
			domain = strings.TrimSpace(domain)
			if clearTLS == (domain != "") {
				return fmt.Errorf("pass either a third-party domain or --clear to disable FakeTLS")
			}
			result, err := a.node.SetMTProtoTLSDomain(cmd.Context(), domain)
			if err != nil {
				return err
			}
			if result == "" {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "MTProto FakeTLS disabled: the mtproxy inbound and its SNI branch are gone")
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "MTProto FakeTLS enabled: %s\nFakeTLS link is printed by `raw info`\n", result)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearTLS, "clear", false, "disable MTProto FakeTLS")
	cmd.Flags().StringVar(&domain, "domain", "", "third-party domain for FakeTLS (must differ from node domain and reality SNI)")
	return cmd
}

func (a *cliApp) setSNICmd() *cobra.Command {
	var host string
	cmd := &cobra.Command{
		Use:   "set-sni [host]",
		Short: "Change the reality impersonation SNI; regenerates every client link",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if host != "" {
					return fmt.Errorf("give the host either as an argument or with --host, not both")
				}
				host = args[0]
			}
			if host == "" {
				return fmt.Errorf("reality SNI host is required")
			}

			rev, err := a.node.SetRealitySNI(cmd.Context(), host)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Reality SNI: %s (transport rev %s)\nSubscriptions are regenerated; re-issue every issued client link.\n", strings.ToLower(strings.TrimSpace(host)), rev)
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "third-party SNI host (must differ from the mtproto tls domain)")
	return cmd
}

// versionCmd prints the compiled-in version, so a binary can be checked against its image tag in one line.
func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:         "version",
		Short:       "Print the binary version",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{noStore: "true"},
		Run: func(cmd *cobra.Command, args []string) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), config.Version)
		},
	}
}

func (a *cliApp) setCertCmd() *cobra.Command {
	var (
		certB64 string
		keyB64  string
	)
	cmd := &cobra.Command{
		Use:   "set-cert",
		Short: "Install custom/wildcard TLS certificate on the node",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if certB64 == "" || keyB64 == "" {
				return fmt.Errorf("--cert-base64 and --key-base64 are required")
			}
			certData, err := base64.StdEncoding.DecodeString(certB64)
			if err != nil {
				return fmt.Errorf("decode cert: %w", err)
			}
			keyData, err := base64.StdEncoding.DecodeString(keyB64)
			if err != nil {
				return fmt.Errorf("decode key: %w", err)
			}

			domain, err := a.node.SetCert(cmd.Context(), certData, keyData)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate installed for %s and nginx reloaded.\n", domain)
			return nil
		},
	}
	cmd.Flags().StringVar(&certB64, "cert-base64", "", "base64-encoded certificate PEM")
	cmd.Flags().StringVar(&keyB64, "key-base64", "", "base64-encoded private key PEM")
	return cmd
}

func (a *cliApp) backupCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Snapshot the node database to backup_<timestamp>.db in the data directory",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			file, err := a.node.ExportBackup()
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"file": file})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Backup created: %s\n", file)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func (a *cliApp) restoreCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "restore <file>",
		Short: "Restore the node database from a backup file and rebuild configs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.node.ImportBackup(cmd.Context(), args[0]); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Backup restored from %s and configs rebuilt.\n", args[0])
			return nil
		},
	}
}
