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

var (
	dataDir    string
	installDir string

	// store and opts are opened once by the root pre-run for every command that needs them.
	store *db.Store
	opts  setup.Options
)

// noStore marks commands that never touch the database, so they work before the node is installed.
const noStore = "no-store"

func main() {
	appCfg := config.LoadAppConfig()
	config.InitLogger(appCfg.LogLevel)

	rootCmd := &cobra.Command{
		Use: "raw",
		// main prints the error once; a usage dump after a runtime failure only buries it.
		SilenceErrors: true,
		SilenceUsage:  true,
		Short:         "Uncut Core Next-Generation Stealth VPN & Telegram Proxy Manager",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if skipsStore(cmd) {
				return nil
			}
			_ = os.MkdirAll(dataDir, 0755)
			var err error
			store, err = db.New(filepath.Join(dataDir, "uncut.db"))
			opts = setup.DefaultOptions(dataDir, installDir)
			return err
		},
	}

	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", "/opt/uncut/data", "Path to data directory")
	rootCmd.PersistentFlags().StringVar(&installDir, "install-dir", "/opt/sing-box", "Path to binary and config directory")

	// A bare invocation is the terminal menu: the interactive entry point is the CLI's front door.
	rootCmd.RunE = func(cmd *cobra.Command, args []string) error {
		return openMenu(cmd)
	}

	rootCmd.AddCommand(versionCmd())
	rootCmd.AddCommand(singboxVersionCmd())
	rootCmd.AddCommand(daemonCmd())
	rootCmd.AddCommand(menuCmd())
	rootCmd.AddCommand(addClientCmd())
	rootCmd.AddCommand(disableClientCmd())
	rootCmd.AddCommand(enableClientCmd())
	rootCmd.AddCommand(breaking(delClientCmd()))
	rootCmd.AddCommand(listClientsCmd())
	rootCmd.AddCommand(qrCmd())
	rootCmd.AddCommand(awgConfCmd())
	rootCmd.AddCommand(syncIPCmd())
	rootCmd.AddCommand(renewCertCmd())
	rootCmd.AddCommand(breaking(changeDomainCmd()))
	rootCmd.AddCommand(infoCmd())
	rootCmd.AddCommand(doctorCmd())
	rootCmd.AddCommand(breaking(rotatePathsCmd()))
	rootCmd.AddCommand(breaking(rotateSubCmd()))
	rootCmd.AddCommand(setProtocolsCmd())
	rootCmd.AddCommand(setClientProtocolsCmd())
	rootCmd.AddCommand(setClientEgressCmd())
	rootCmd.AddCommand(setWebProxyCmd())
	rootCmd.AddCommand(setDoHCmd())
	rootCmd.AddCommand(setDNSCmd())
	rootCmd.AddCommand(setTelegramRouteCmd())
	rootCmd.AddCommand(setWebProxySecretsCmd())
	rootCmd.AddCommand(setUpstreamCmd())
	rootCmd.AddCommand(setEgressCmd())
	rootCmd.AddCommand(breaking(setMTProtoTLSCmd()))
	rootCmd.AddCommand(breaking(setSNICmd()))
	rootCmd.AddCommand(setCertCmd())
	rootCmd.AddCommand(hysteria2BandwidthCmd())
	rootCmd.AddCommand(breaking(setObfsCmd()))
	rootCmd.AddCommand(breaking(setHopPortsCmd()))
	rootCmd.AddCommand(breaking(setAwgPortCmd()))
	rootCmd.AddCommand(breaking(setTLSPortCmd()))
	rootCmd.AddCommand(backupCmd())
	rootCmd.AddCommand(breaking(restoreCmd()))

	err := rootCmd.Execute()
	// Closed here, not in a post-run: cobra skips post-runs when RunE fails.
	if store != nil {
		_ = store.Close()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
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

func daemonCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run Uncut Core Supervisor Daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
			appCfg := config.LoadAppConfig()

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			// As container PID 1 the daemon adopts orphaned children; without a reaper they pile up as zombies against the container pids limit.
			if os.Getpid() == 1 {
				sigChld := make(chan os.Signal, 16)
				signal.Notify(sigChld, syscall.SIGCHLD)
				go func() {
					for range sigChld {
						for {
							var status syscall.WaitStatus
							if pid, _ := syscall.Wait4(-1, &status, syscall.WNOHANG, nil); pid <= 0 {
								break
							}
						}
					}
				}()
			}

			return nodeops.Daemon(ctx, store, appCfg, opts)
		},
	}

	return cmd
}

func singboxVersionCmd() *cobra.Command {
	var reset bool
	cmd := &cobra.Command{
		Use:         "singbox-version [version]",
		Short:       "Install an upstream Sing-box Extended release or --reset back to the image binary",
		Args:        cobra.MaximumNArgs(1),
		Annotations: map[string]string{noStore: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if reset {
				if len(args) > 0 {
					return fmt.Errorf("pass either a version or --reset, not both")
				}
				removed, err := nodeops.ResetSingbox(ctx, opts)
				if !removed && err != nil {
					return err
				}
				if removed && err != nil {
					fmt.Printf("Volume sing-box override removed; not switched yet: %v\n", err)
					return nil
				}
				if !removed {
					fmt.Printf("Already using the image sing-box binary (%s).\n", updater.ImageVersion())
					return nil
				}
				fmt.Printf("Volume sing-box override removed; restarted onto image sing-box (%s).\n", updater.ImageVersion())
				return nil
			}
			if len(args) != 1 {
				return fmt.Errorf("version is required (or pass --reset to restore the image binary)")
			}
			target := strings.TrimPrefix(args[0], "v")
			fmt.Println("Note: upstream shtorm-7 binaries do not include the local muxfix patch and shadow the image binary until `raw singbox-version --reset`.")
			fmt.Printf("Downloading and installing %s...\n", target)
			if err := updater.InstallSingboxVersion(ctx, target, filepath.Join(installDir, "bin", "sing-box")); err != nil {
				return err
			}
			if err := setup.Reload(ctx, "sing-box"); err != nil {
				fmt.Printf("Sing-box installed; not switched yet: %v\n", err)
				return nil
			}
			fmt.Println("Sing-box installed and restarted onto the new binary.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&reset, "reset", false, "remove volume override and return to the patched image binary")
	return cmd
}

func menuCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "menu",
		Short: "Open interactive terminal administration menu",
		RunE: func(cmd *cobra.Command, args []string) error {
			return openMenu(cmd)
		},
	}
}

func openMenu(cmd *cobra.Command) error {
	return tui.NewMenu(store, opts).Run(cmd.Context())
}

func addClientCmd() *cobra.Command {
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

			view, err := nodeops.AddClient(cmd.Context(), store, opts, name, protos)
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(view)
			}

			fmt.Printf("Client %s added.\nUUID: %s\nSubscription: %s\n", view.Name, view.UUID, view.Subscription)
			return nil
		},
	}
	nameFlag(cmd)
	cmd.Flags().StringSliceVar(&protos, "protocols", nil, "Protocols to enable, defaults to the standard set")
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func rotateSubCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate-sub <name>",
		Short: "Regenerate a client's subscription token; the old subscription URL dies",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}
			view, err := nodeops.RotateSub(cmd.Context(), store, opts, name)
			if err != nil {
				return err
			}

			fmt.Printf("Subscription rotated for %s.\nNew URL: %s\nOld URL no longer works.\n", view.Name, view.Subscription)
			return nil
		},
	}
	nameFlag(cmd)
	return cmd
}

func qrCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "qr <name|uuid>",
		Short: "Print a client's subscription URL as an ASCII QR code",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}
			subURL, qr, err := nodeops.ClientQR(store, opts, name)
			if err != nil {
				return err
			}
			fmt.Printf("%s\n\n%s", subURL, qr)
			return nil
		},
	}
	nameFlag(cmd)
	return cmd
}

func awgConfCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "awg-conf <name|uuid>",
		Short: "Print a standard AmneziaWG .conf file for routers and native clients",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}
			conf, err := nodeops.ClientAWGConf(store, opts, name)
			if err != nil {
				return err
			}
			fmt.Print(conf)
			return nil
		},
	}
	nameFlag(cmd)
	return cmd
}

func setClientEgressCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "set-client-egress <name|uuid> <direct|inherit>",
		Short: "Override node WARP egress for one client (direct bypasses WARP; inherit follows node)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			view, err := nodeops.SetClientEgress(cmd.Context(), store, opts, args[0], args[1])
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(view)
			}
			mode := view.Egress
			if mode == "" {
				mode = "inherit"
			}
			fmt.Printf("Client %s egress set to %s.\n", view.Name, mode)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func disableClientCmd() *cobra.Command {
	return clientToggleCmd(
		"disable <name|uuid>",
		"Disable a client without deleting its keys or subscription token",
		true,
	)
}

func enableClientCmd() *cobra.Command {
	return clientToggleCmd(
		"enable <name|uuid>",
		"Re-enable a disabled client",
		false,
	)
}

func clientToggleCmd(use, short string, disabled bool) *cobra.Command {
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
			view, err := nodeops.SetClientDisabled(cmd.Context(), store, opts, name, disabled)
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(view)
			}
			state := "enabled"
			if view.Disabled {
				state = "disabled"
			}
			fmt.Printf("Client %s %s.\n", view.Name, state)
			return nil
		},
	}
	nameFlag(cmd)
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func delClientCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "del <name|uuid>",
		Short: "Delete a client by name or UUID",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := clientName(cmd, args)
			if err != nil {
				return err
			}

			if err := nodeops.DeleteClient(cmd.Context(), store, opts, name); err != nil {
				return err
			}

			fmt.Printf("Client %s removed.\n", name)
			return nil
		},
	}
	nameFlag(cmd)
	return cmd
}

func listClientsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all active clients",
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := nodeops.ListClients(cmd.Context(), store, opts)
			if err != nil {
				return err
			}

			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(list)
			}

			fmt.Println("Active Clients:")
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
				fmt.Printf("• %s%s\n  UUID: %s\n  Protocols: %s\n  Subscription: %s\n", c.Name, suffix, c.UUID, protos, c.Subscription)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func syncIPCmd() *cobra.Command {
	var forceIP string
	cmd := &cobra.Command{
		Use:   "sync-ip",
		Short: "Sync public IPv4 address",
		RunE: func(cmd *cobra.Command, args []string) error {
			newIP, err := nodeops.SyncIP(cmd.Context(), store, opts, forceIP)
			if err != nil {
				return err
			}

			fmt.Printf("Server IP updated: %s\n", newIP)
			return nil
		},
	}
	cmd.Flags().StringVar(&forceIP, "force", "", "Force specific IPv4 address")
	return cmd
}

func renewCertCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "renew-cert",
		Short: "Force renewal of SSL/TLS certificate",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := nodeops.RenewCert(cmd.Context(), store, opts); err != nil {
				return err
			}
			fmt.Println("SSL/TLS certificate renewed successfully and Nginx reloaded.")
			return nil
		},
	}
}

func changeDomainCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "change-domain <domain>",
		Short: "Change server domain and regenerate certificates",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := nodeops.ChangeDomain(cmd.Context(), store, opts, args[0]); err != nil {
				return err
			}
			fmt.Printf("Domain successfully changed to %s and all subscriptions updated.\n", strings.TrimSpace(strings.ToLower(args[0])))
			fmt.Println("DOMAIN in deployments/.env only seeds a fresh node; update it too so the file matches.")
			return nil
		},
	}
}

func doctorCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run local health checks: daemon, configs, revision, dns, ports, certificate, transports, tg bridge, subscriptions",
		RunE: func(cmd *cobra.Command, args []string) error {
			checks := nodeops.Doctor(cmd.Context(), store, opts)
			failed := 0
			for _, c := range checks {
				if !c.Pass {
					failed++
				}
			}
			if asJSON {
				if err := json.NewEncoder(os.Stdout).Encode(checks); err != nil {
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
				fmt.Printf("%-14s %s  %s\n", c.Name+":", status, c.Detail)
				if c.Fix != "" {
					fmt.Printf("%-14s       fix: %s\n", "", c.Fix)
				}
			}
			fmt.Printf("result: %d/%d PASS\n", passed, len(checks))
			if failed > 0 {
				return fmt.Errorf("doctor: %d of %d checks failed", failed, len(checks))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func infoCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "info",
		Short: "Print node state: region, transport revision, certificate expiry",
		RunE: func(cmd *cobra.Command, args []string) error {
			info, err := nodeops.GetInfo(store, opts)
			if err != nil {
				return err
			}

			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}

			fmt.Printf("version:       %s\n", info.Version)
			fmt.Printf("tag:           %s\n", info.Tag)
			fmt.Printf("domain:        %s\n", info.Domain)
			if info.TLSPort != 0 && info.TLSPort != config.DefaultTLSPort {
				fmt.Printf("tls port:      %d\n", info.TLSPort)
			}
			fmt.Printf("transport rev: %s\n", info.TransportRev)
			fmt.Printf("protocols:     %s\n", strings.Join(info.Protocols, ", "))
			fmt.Printf("clients:       %d\n", info.Clients)
			fmt.Printf("cert expires:  %s\n", info.CertExpires)
			fmt.Printf("egress:        %s\n", cmp.Or(info.Egress, "direct"))
			if info.Upstream != "" {
				fmt.Printf("upstream:      %s\n", info.Upstream)
			}
			if info.TelegramRoute {
				mode := "on"
				if info.WebProxyCascaded {
					mode = "on (cascade + webproxy)"
				} else if info.Egress == "warp" {
					mode = "on (bypass WARP)"
				}
				fmt.Printf("tg route:      %s\n", mode)
			}
			if !info.WebProxyEnabled {
				fmt.Println("tg web proxy:  off (raw set-webproxy --on)")
			} else if info.WebProxyURL != "" {
				fmt.Printf("tg web proxy:  %s\n", info.WebProxyURL)
				fmt.Printf("bridge page:   %s\n", info.BridgeURL)
			}
			if len(info.WebProxyExtraSecrets) > 0 {
				fmt.Printf("tg wp secrets: %d extra\n", len(info.WebProxyExtraSecrets))
			}
			if info.MTProtoURL != "" {
				fmt.Printf("mtproto:       %s\n", info.MTProtoURL)
				fmt.Printf("mtproto fake:  %s\n", info.MTProtoTLSDomain)
			} else {
				fmt.Println("mtproto:       FakeTLS off (raw set-mtproto-tls --domain <third-party>)")
			}
			if info.SingBoxVersion != "" {
				fmt.Printf("singbox:       %s\n", info.SingBoxVersion)
			}
			if info.SingBoxImageVersion != "" && info.SingBoxImageVersion != info.SingBoxVersion {
				fmt.Printf("singbox image: %s (volume copy takes precedence; raw menu: switch)\n", info.SingBoxImageVersion)
			}
			if info.DoHEnabled {
				fmt.Printf("doh:           %s\n", info.DohURL)
			} else {
				fmt.Println("doh:           off (raw set-doh --on)")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func setProtocolsCmd() *cobra.Command {
	var (
		protos []string
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "set-protocols",
		Short: "Replace the node's server protocol set",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(protos) == 0 {
				return fmt.Errorf("--protocols is required")
			}

			applied, err := nodeops.SetProtocols(cmd.Context(), store, opts, protos)
			if err != nil {
				return err
			}

			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(map[string]any{"protocols": applied})
			}
			fmt.Printf("Protocols set to %s\n", strings.Join(applied, ", "))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&protos, "protocols", nil, "comma-separated protocols to enable")
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func hysteria2BandwidthCmd() *cobra.Command {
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

			if err := nodeops.SetHysteria2Bandwidth(cmd.Context(), store, opts, up, down); err != nil {
				return err
			}
			if up == 0 && down == 0 {
				fmt.Println("Hysteria2 bandwidth cleared, back to BBR")
				return nil
			}
			fmt.Printf("Hysteria2 bandwidth set: up %d Mbps, down %d Mbps\n", up, down)
			return nil
		},
	}
}

func setHopPortsCmd() *cobra.Command {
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
			applied, err := nodeops.SetHysteria2HopPorts(cmd.Context(), store, opts, hopRange)
			if err != nil {
				return err
			}
			settings, loadErr := setup.Load(store, opts)
			awgFlag := ""
			if loadErr == nil && settings.AmneziaWGPort() != config.DefaultAmneziaWGPort {
				awgFlag = fmt.Sprintf(" AWGPORT=%d", settings.AmneziaWGPort())
			}
			fmt.Printf("Hysteria2 hop ports set to %s; configs rebuilt\n", applied)
			fmt.Printf("Apply it on the host: HOP=%s%s deployments/host.sh\n", applied, awgFlag)
			fmt.Println("hy2:// links already issued carry the old mport= range and must be re-issued.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&useDefault, "default", false, "reset to the default "+config.Hysteria2HopPortsDefault)
	return cmd
}

func setAwgPortCmd() *cobra.Command {
	var port int
	cmd := &cobra.Command{
		Use:   "set-awg-port [port]",
		Short: "Set the AmneziaWG UDP listen port; 0 resets to the default 45820",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if cmd.Flags().Changed("port") {
					return fmt.Errorf("give the port either as an argument or with --port, not both")
				}
				pos, err := strconv.Atoi(args[0])
				if err != nil {
					return fmt.Errorf("port: %w", err)
				}
				port = pos
			} else if !cmd.Flags().Changed("port") {
				return fmt.Errorf("port is required: pass it as an argument or with --port; 0 resets to the default 45820")
			}
			if err := nodeops.SetAmneziaWGPort(cmd.Context(), store, opts, port); err != nil {
				return err
			}
			if port == 0 {
				fmt.Printf("AmneziaWG port reset to the default %d; configs rebuilt\n", config.DefaultAmneziaWGPort)
				return nil
			}
			fmt.Printf("AmneziaWG port set to %d; configs rebuilt\n", port)
			fmt.Printf("Open it on the host: AWGPORT=%d deployments/host.sh\n", port)
			fmt.Println("wireguard:// links already issued carry the old port and must be re-issued.")
			return nil
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "UDP port, 1..65535 (0 = default 45820)")
	return cmd
}

func setTLSPortCmd() *cobra.Command {
	var port int
	cmd := &cobra.Command{
		Use:   "set-tls-port [port]",
		Short: "Set the external TCP TLS port for links and subscriptions; 0 or 443 resets to 443",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if cmd.Flags().Changed("port") {
					return fmt.Errorf("give the port either as an argument or with --port, not both")
				}
				pos, err := strconv.Atoi(args[0])
				if err != nil {
					return fmt.Errorf("port: %w", err)
				}
				port = pos
			} else if !cmd.Flags().Changed("port") {
				return fmt.Errorf("port is required: pass it as an argument or with --port; 0 or 443 resets to 443")
			}
			applied, err := nodeops.SetTLSPort(cmd.Context(), store, opts, port)
			if err != nil {
				return err
			}
			settings, loadErr := setup.Load(store, opts)
			hostFlags := ""
			if loadErr == nil {
				if hop := settings.Hysteria2HopPorts; hop != "" && hop != config.Hysteria2HopPortsDefault {
					hostFlags += " HOP=" + hop
				}
				if awg := settings.AmneziaWGPort(); awg != config.DefaultAmneziaWGPort {
					hostFlags += fmt.Sprintf(" AWGPORT=%d", awg)
				}
			}
			if applied == config.DefaultTLSPort {
				fmt.Printf("External TLS port reset to %d; subscriptions rebuilt\n", applied)
				fmt.Printf("Clean up host redirect if present: TLSPORT=443%s deployments/host.sh\n", hostFlags)
				return nil
			}
			fmt.Printf("External TLS port set to %d; subscriptions rebuilt\n", applied)
			fmt.Printf("Open and redirect it on the host: TLSPORT=%d%s deployments/host.sh\n", applied, hostFlags)
			fmt.Println("TCP 443 stays open; refresh client subscriptions and Telegram links to use the new port.")
			return nil
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "TCP port, 1..65535 (0 or 443 = default 443)")
	return cmd
}

func setWebProxyCmd() *cobra.Command {
	var on, off bool
	cmd := &cobra.Command{
		Use:   "set-webproxy [on|off]",
		Short: "Enable or disable the Telegram Web Proxy bridge (tproxy-server and mtproto-proxy)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if on && off {
				return fmt.Errorf("pass either --on or --off, not both")
			}
			var enabled bool
			switch {
			case on:
				if len(args) > 0 {
					return fmt.Errorf("give the state either as an argument or with --on/--off, not both")
				}
				enabled = true
			case off:
				if len(args) > 0 {
					return fmt.Errorf("give the state either as an argument or with --on/--off, not both")
				}
				enabled = false
			case len(args) == 1:
				switch strings.ToLower(strings.TrimSpace(args[0])) {
				case "on", "enable", "true", "1":
					enabled = true
				case "off", "disable", "false", "0":
					enabled = false
				default:
					return fmt.Errorf("expected on or off, got %q", args[0])
				}
			default:
				return fmt.Errorf("pass on/off or --on/--off")
			}
			if err := nodeops.SetWebProxyEnabled(cmd.Context(), store, opts, enabled); err != nil {
				return err
			}
			if enabled {
				fmt.Println("Telegram Web Proxy enabled: tproxy-server, mtproto-proxy, and /?bridge= are active")
			} else {
				fmt.Println("Telegram Web Proxy disabled: tproxy-server and mtproto-proxy stopped, /?bridge= removed")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&on, "on", false, "enable Telegram Web Proxy")
	cmd.Flags().BoolVar(&off, "off", false, "disable Telegram Web Proxy")
	return cmd
}

func setDoHCmd() *cobra.Command {
	var on, off bool
	cmd := &cobra.Command{
		Use:   "set-doh [on|off]",
		Short: "Enable or disable CoreDNS and the private DoH endpoint",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if on && off {
				return fmt.Errorf("pass either --on or --off, not both")
			}
			var enabled bool
			switch {
			case on:
				if len(args) > 0 {
					return fmt.Errorf("give the state either as an argument or with --on/--off, not both")
				}
				enabled = true
			case off:
				if len(args) > 0 {
					return fmt.Errorf("give the state either as an argument or with --on/--off, not both")
				}
				enabled = false
			case len(args) == 1:
				switch strings.ToLower(strings.TrimSpace(args[0])) {
				case "on", "enable", "true", "1":
					enabled = true
				case "off", "disable", "false", "0":
					enabled = false
				default:
					return fmt.Errorf("expected on or off, got %q", args[0])
				}
			default:
				return fmt.Errorf("pass on/off or --on/--off")
			}
			if err := nodeops.SetDoHEnabled(cmd.Context(), store, opts, enabled); err != nil {
				return err
			}
			if enabled {
				fmt.Println("Private DoH enabled: coredns and nginx /dns-query route are active")
			} else {
				fmt.Println("Private DoH disabled: coredns stopped and nginx /dns-query route removed")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&on, "on", false, "enable CoreDNS and DoH endpoint")
	cmd.Flags().BoolVar(&off, "off", false, "disable CoreDNS and DoH endpoint")
	return cmd
}

func setDNSCmd() *cobra.Command {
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
				if err := nodeops.SetDNS(cmd.Context(), store, upd); err != nil {
					return err
				}
			}
			s, err := setup.Load(store, opts)
			if err != nil {
				return err
			}
			fmt.Printf("coredns upstreams: %s\n", strings.Join(s.CoreDNSUpstreams(), " "))
			fmt.Printf("awg dns:           %s\n", strings.Join(s.AmneziaWGDNS(), ", "))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&upstreams, "upstream", nil, "CoreDNS forward upstream(s), e.g. tls://9.9.9.9,tls://8.8.8.8")
	cmd.Flags().StringSliceVar(&awgDNS, "awg", nil, "AmneziaWG client DNS IP(s), e.g. 9.9.9.9,149.112.112.112")
	cmd.Flags().BoolVar(&clear, "clear", false, "reset both CoreDNS upstreams and AWG DNS to defaults")
	return cmd
}

func setTelegramRouteCmd() *cobra.Command {
	var on, off bool
	cmd := &cobra.Command{
		Use:   "set-telegram-route [on|off]",
		Short: "Toggle cascade-aware Telegram routing (entry: force Telegram & webproxy through upstream; exit: bypass WARP)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if on && off {
				return fmt.Errorf("pass either --on or --off, not both")
			}
			var enabled bool
			switch {
			case on:
				if len(args) > 0 {
					return fmt.Errorf("give the state either as an argument or with --on/--off, not both")
				}
				enabled = true
			case off:
				if len(args) > 0 {
					return fmt.Errorf("give the state either as an argument or with --on/--off, not both")
				}
				enabled = false
			case len(args) == 1:
				switch strings.ToLower(strings.TrimSpace(args[0])) {
				case "on", "enable", "true", "1":
					enabled = true
				case "off", "disable", "false", "0":
					enabled = false
				default:
					return fmt.Errorf("expected on or off, got %q", args[0])
				}
			default:
				return fmt.Errorf("pass on/off or --on/--off")
			}
			if err := nodeops.SetTelegramRoute(cmd.Context(), store, opts, enabled); err != nil {
				return err
			}
			if enabled {
				fmt.Println("Telegram routing enabled: entry nodes cascade Telegram & webproxy via upstream; WARP exits send Telegram direct")
			} else {
				fmt.Println("Telegram routing disabled: reverted to default routing and local mtproto-proxy")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&on, "on", false, "enable cascade-aware Telegram routing")
	cmd.Flags().BoolVar(&off, "off", false, "disable cascade-aware Telegram routing")
	return cmd
}

func setWebProxySecretsCmd() *cobra.Command {
	var clearSecrets bool
	cmd := &cobra.Command{
		Use:   "set-webproxy-secrets <hex>...",
		Short: "Allow extra 32-hex webproxy secrets from cascade entry nodes on this node's mtproto-proxy; --clear removes them",
		RunE: func(cmd *cobra.Command, args []string) error {
			if clearSecrets == (len(args) > 0) {
				return fmt.Errorf("pass one or more 32-hex secrets or --clear")
			}
			applied, err := nodeops.SetWebProxyExtraSecrets(cmd.Context(), store, opts, args)
			if err != nil {
				return err
			}
			if len(applied) == 0 {
				fmt.Println("Extra webproxy secrets cleared; mtproto-proxy accepts only this node's own secret")
			} else {
				fmt.Printf("Extra webproxy secrets saved (%d); mtproto-proxy restarted\n", len(applied))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearSecrets, "clear", false, "remove all extra webproxy secrets")
	return cmd
}

func setUpstreamCmd() *cobra.Command {
	var clearUpstream bool
	cmd := &cobra.Command{
		Use:   "set-upstream <link>...",
		Short: "Cascade: send all client traffic through other nodes' hy2:// or vless:// links, first preferred; --clear goes back to direct",
		RunE: func(cmd *cobra.Command, args []string) error {
			if clearUpstream == (len(args) > 0) {
				return fmt.Errorf("pass hy2:// or vless:// links in priority order or --clear")
			}
			if err := nodeops.SetUpstream(cmd.Context(), store, opts, args); err != nil {
				return err
			}
			if len(args) == 0 {
				fmt.Println("Upstream cleared: client traffic leaves direct")
			} else {
				fmt.Printf("Upstream set: client traffic leaves through %d upstream node(s), first available wins\n", len(args))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearUpstream, "clear", false, "drop the upstream and leave direct")
	return cmd
}

func setEgressCmd() *cobra.Command {
	var clearEgress bool
	cmd := &cobra.Command{
		Use:   "set-egress warp",
		Short: "Exit client traffic through Cloudflare WARP instead of the node's own address; --clear goes back to direct",
		RunE: func(cmd *cobra.Command, args []string) error {
			if clearEgress == (len(args) == 1 && args[0] == "warp") {
				return fmt.Errorf("pass warp or --clear")
			}
			if err := nodeops.SetEgress(cmd.Context(), store, clearEgress); err != nil {
				return err
			}
			if clearEgress {
				fmt.Println("Egress cleared: client traffic leaves from the node's own address")
			} else {
				fmt.Println("Egress set: client traffic exits through Cloudflare WARP, sites blocked in Russia direct; if WARP is down, the rest does not leave at all")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearEgress, "clear", false, "exit from the node's own address again")
	return cmd
}

func setObfsCmd() *cobra.Command {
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
			if err := nodeops.SetHysteria2Obfs(cmd.Context(), store, opts, password); err != nil {
				return err
			}
			if password == "" {
				fmt.Println("Obfs cleared: UDP 443 now answers unauthenticated h3 probes with the stock 404")
				fmt.Println("hy2 links already issued carry the obfs password and must be re-issued: clients refresh their subscription")
				return nil
			}
			fmt.Println("Salamander obfs set: UDP 443 answers nothing an h3 client can read")
			fmt.Println("hy2 links already issued carry the old or no obfs password and must be re-issued: clients refresh their subscription")
			return nil
		},
	}
	cmd.Flags().BoolVar(&clearObfs, "clear", false, "drop the obfs password, switch UDP 443 to the h3 masquerade posture")
	return cmd
}

func rotatePathsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate-paths",
		Short: "Regenerate random transport paths; every issued client link dies",
		RunE: func(cmd *cobra.Command, args []string) error {
			rev, err := nodeops.RotatePaths(cmd.Context(), store, opts)
			if err != nil {
				return err
			}

			fmt.Printf("Transport paths rotated, rev %s. Re-issue every issued client link.\n", rev)
			return nil
		},
	}
	return cmd
}

func setClientProtocolsCmd() *cobra.Command {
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
				view, err = nodeops.InheritClientProtocols(cmd.Context(), store, opts, name)
			} else {
				view, err = nodeops.SetClientProtocols(cmd.Context(), store, opts, name, protos)
			}
			if err != nil {
				return err
			}

			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(view)
			}
			if inherit {
				fmt.Printf("Client %s inherits the server protocol set\n", name)
			} else {
				fmt.Printf("Client %s allowlist: %s\n", name, strings.Join(protos, ", "))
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

func setMTProtoTLSCmd() *cobra.Command {
	var domain string
	cmd := &cobra.Command{
		Use:   "set-mtproto-tls",
		Short: "Enable MTProxy FakeTLS via a third-party domain; empty --domain disables",
		RunE: func(cmd *cobra.Command, args []string) error {
			result, err := nodeops.SetMTProtoTLSDomain(cmd.Context(), store, opts, domain)
			if err != nil {
				return err
			}
			if result == "" {
				fmt.Println("MTProto FakeTLS disabled: the mtproxy inbound and its SNI branch are gone")
			} else {
				fmt.Printf("MTProto FakeTLS enabled: %s\nFakeTLS link is printed by `raw info`\n", result)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&domain, "domain", "", "third-party domain for FakeTLS (must differ from node domain and reality SNI)")
	return cmd
}

func setSNICmd() *cobra.Command {
	var host string
	cmd := &cobra.Command{
		Use:   "set-sni",
		Short: "Change the reality impersonation SNI; regenerates every client link",
		RunE: func(cmd *cobra.Command, args []string) error {
			if host == "" && len(args) > 0 {
				host = args[0]
			}
			if host == "" {
				return fmt.Errorf("reality SNI host is required")
			}

			rev, err := nodeops.SetRealitySNI(cmd.Context(), store, opts, host)
			if err != nil {
				return err
			}
			fmt.Printf("Reality SNI: %s (transport rev %s)\nSubscriptions are regenerated; re-issue every issued client link.\n", strings.ToLower(strings.TrimSpace(host)), rev)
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
		Annotations: map[string]string{noStore: "true"},
		Run: func(cmd *cobra.Command, args []string) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), config.Version)
		},
	}
}

func setCertCmd() *cobra.Command {
	var (
		certB64 string
		keyB64  string
	)
	cmd := &cobra.Command{
		Use:   "set-cert",
		Short: "Install custom/wildcard TLS certificate on the node",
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

			domain, err := nodeops.SetCert(cmd.Context(), store, opts, certData, keyData)
			if err != nil {
				return err
			}
			fmt.Printf("Certificate installed for %s and nginx reloaded.\n", domain)
			return nil
		},
	}
	cmd.Flags().StringVar(&certB64, "cert-base64", "", "base64-encoded certificate PEM")
	cmd.Flags().StringVar(&keyB64, "key-base64", "", "base64-encoded private key PEM")
	return cmd
}

func backupCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Snapshot the node database to backup_<timestamp>.db in the data directory",
		RunE: func(cmd *cobra.Command, args []string) error {
			file, err := nodeops.ExportBackup(store, opts)
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(os.Stdout).Encode(map[string]string{"file": file})
			}
			fmt.Printf("Backup created: %s\n", file)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")
	return cmd
}

func restoreCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "restore <file>",
		Short: "Restore the node database from a backup file and rebuild configs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := nodeops.ImportBackup(cmd.Context(), store, opts, args[0]); err != nil {
				return err
			}
			fmt.Printf("Backup restored from %s and configs rebuilt.\n", args[0])
			return nil
		},
	}
}
