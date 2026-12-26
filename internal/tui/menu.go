package tui

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/nodeops"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/system"
)

// Menu is the human front-end; every change goes through nodeops, same as the CLI.
type Menu struct {
	node *nodeops.Node
}

func NewMenu(node *nodeops.Node) *Menu {
	return &Menu{node: node}
}

// settings reads the store fresh each time and prints a load failure; callers stop when ok is false.
func (m *Menu) settings() (s config.Settings, ok bool) {
	s, err := m.node.LoadSettings()
	if err != nil {
		fmt.Printf("\nFailed to load settings: %v\n", err)
		return config.Settings{}, false
	}
	return s, true
}

// confirm asks a yes/no question; cancelling the form counts as no.
func confirm(title string) bool {
	var yes bool
	err := huh.NewForm(huh.NewGroup(huh.NewConfirm().Title(title).Value(&yes))).Run()
	return err == nil && yes
}

// printHostHint prints the host firewall command that matches the stored ports.
func (m *Menu) printHostHint(prefix string) {
	if s, ok := m.settings(); ok {
		fmt.Printf("%s: %s\n", prefix, config.HostApplyCommand(s))
	}
}

func (m *Menu) Run(ctx context.Context) error {
	for {
		var action string
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("Uncut Core Management Console").
					Options(
						huh.NewOption("1. Server Status", "status"),
						huh.NewOption("2. List Clients", "clients"),
						huh.NewOption("3. Add Client", "add"),
						huh.NewOption("4. Delete Client", "del"),
						huh.NewOption("5. Client Details", "client_details"),
						huh.NewOption("6. Inbound Protocols", "protocols"),
						huh.NewOption("7. Change Domain", "change_domain"),
						huh.NewOption("8. Change Reality SNI", "sni"),
						huh.NewOption("9. MTProto FakeTLS", "mtproto_tls"),
						huh.NewOption("10. Rotate Transport Paths", "rotate_paths"),
						huh.NewOption("11. Service Logs", "logs"),
						huh.NewOption("12. Server Speedtest", "speedtest"),
						huh.NewOption("13. Telegram Web Proxy", "tg"),
						huh.NewOption("14. Maintenance", "maintenance"),
						huh.NewOption("15. Cascade & Egress", "egress"),
						huh.NewOption("0. Exit", "exit"),
					).
					Value(&action),
			),
		)

		if err := form.Run(); err != nil {
			return err
		}

		switch action {
		case "status":
			m.showStatus()
		case "clients":
			m.listClients(ctx)
		case "add":
			m.addClient(ctx)
		case "del":
			m.delClient(ctx)
		case "client_details":
			m.showClientDetails(ctx)
		case "protocols":
			m.manageProtocols(ctx)
		case "change_domain":
			m.changeDomain(ctx)
		case "sni":
			m.changeRealitySNI(ctx)
		case "mtproto_tls":
			m.changeMTProtoTLS(ctx)
		case "rotate_paths":
			m.rotatePaths(ctx)
		case "logs":
			m.showLogsMenu(ctx)
		case "speedtest":
			m.runSpeedtest(ctx)
		case "tg":
			m.showTGSecret()
		case "maintenance":
			m.showMaintenanceMenu(ctx)
		case "egress":
			m.manageEgress(ctx)
		case "exit":
			return nil
		}
	}
}

// showStatus is the human view of the same nodeops.GetInfo that `raw info` prints, plus host metrics.
func (m *Menu) showStatus() {
	info, err := m.node.GetInfo()
	if err != nil {
		fmt.Printf("\nFailed to load node state: %v\n", err)
		return
	}
	s, ok := m.settings()
	if !ok {
		return
	}
	host := system.GetHostMetrics(m.node.Options().DataDir)

	fmt.Println("\n==================================")
	fmt.Printf("Server Hostname: %s\n", info.Domain)
	fmt.Printf("Public IPv4:     %s\n", s.IP)
	fmt.Printf("Active Clients:  %d\n", info.Clients)
	fmt.Printf("Active Inbounds: %s\n", strings.Join(info.Protocols, ", "))
	fmt.Println("----------------------------------")
	fmt.Printf("CPU Utilization: %.1f%%\n", host.CPUUsagePercent)
	fmt.Printf("Memory Usage:    %d MB / %d MB (%.1f%%)\n", host.MemoryUsedMB, host.MemoryTotalMB, host.MemoryPercent)
	fmt.Printf("Disk Usage:      %.1f GB / %.1f GB (%.1f%%)\n", host.DiskUsedGB, host.DiskTotalGB, host.DiskPercent)
	fmt.Printf("System Uptime:   %s\n", host.UptimeFormatted)
	fmt.Println("----------------------------------")
	if info.SingBoxVersion != "" {
		fmt.Printf("Sing-box:        %s\n", info.SingBoxVersion)
	}
	if info.DoHEnabled {
		fmt.Printf("DoH Endpoint:    %s\n", info.DohURL)
	} else {
		fmt.Println("DoH Endpoint:    off")
	}
	if info.CertExpires != "" {
		fmt.Printf("SSL Expiry Date: %s\n", info.CertExpires)
	} else {
		fmt.Println("SSL Status:      Pending / Not Found")
	}
	fmt.Println("==================================")
}

// protocolSelection orders protocols the way the editors list them.
func protocolSelection(active []string) []string {
	var out []string
	for _, p := range config.DefaultProtocols {
		if slices.Contains(active, string(p)) {
			out = append(out, string(p))
		}
	}
	return out
}

func sameProtocols(a, b []string) bool {
	return slices.Equal(protocolSelection(a), protocolSelection(b))
}

func (m *Menu) manageProtocols(ctx context.Context) {
	curr, ok := m.settings()
	if !ok {
		return
	}
	before := protocolSelection(config.ResolveProtocols(curr.Protocols))
	selected := slices.Clone(before)

	tlsPort := curr.ExternalTLSPort()
	var options []huh.Option[string]
	for _, p := range config.DefaultProtocols {
		label := string(p)
		switch p {
		case config.ProtoVLESSReality:
			label = fmt.Sprintf("VLESS Reality (:%d TCP via SNI split)", tlsPort)
		case config.ProtoHysteria2:
			label = "Hysteria2 (:443 UDP)"
		case config.ProtoXHTTPStealth:
			label = fmt.Sprintf("VLESS XHTTP Stealth (:%d TCP via Nginx)", tlsPort)
		case config.ProtoVLESSWS:
			label = fmt.Sprintf("VLESS WebSocket (:%d TCP via Nginx)", tlsPort)
		case config.ProtoVLESSHTTPUpgrade:
			label = fmt.Sprintf("VLESS HTTPUpgrade (:%d TCP via Nginx)", tlsPort)
		case config.ProtoVLESSGRPC:
			label = fmt.Sprintf("VLESS gRPC (:%d TCP via Nginx)", tlsPort)
		case config.ProtoAmneziaWG:
			label = fmt.Sprintf("AmneziaWG (UDP %d)", curr.AmneziaWGPort())
		}
		options = append(options, huh.NewOption(label, string(p)))
	}

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewMultiSelect[string]().
				Title("Select active inbound protocols:").
				Options(options...).
				Value(&selected),
		),
	)

	if err := form.Run(); err != nil {
		return
	}

	if len(selected) == 0 {
		fmt.Println("\nAt least one protocol must remain active.")
		return
	}

	// Saving an unchanged list would pin a node that follows the default set.
	if sameProtocols(before, selected) {
		fmt.Println("\nProtocols unchanged.")
		return
	}

	applied, err := m.node.SetProtocols(ctx, selected)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Printf("\nProtocols updated successfully. Active: %s\n\n", strings.Join(applied, ", "))
}

func (m *Menu) changeDomain(ctx context.Context) {
	s, ok := m.settings()
	if !ok {
		return
	}
	currentDomain := s.Domain

	var newDomain string
	input := huh.NewInput().
		Title(fmt.Sprintf("Current Domain: %s\nEnter new server domain:", currentDomain)).
		Value(&newDomain)

	if err := input.Run(); err != nil {
		return
	}

	newDomain = strings.TrimSpace(strings.ToLower(newDomain))
	if newDomain == "" || newDomain == currentDomain {
		return
	}

	if !confirm(fmt.Sprintf("Confirm changing domain to %s?", newDomain)) {
		return
	}

	fmt.Printf("\nRequesting TLS certificate for %s...\n", newDomain)
	if err := m.node.ChangeDomain(ctx, newDomain); err != nil {
		fmt.Printf("Failed to update domain: %v\n\n", err)
		return
	}
	fmt.Printf("\nDomain successfully changed to %s and all subscriptions updated.\n\n", newDomain)
}

func (m *Menu) changeRealitySNI(ctx context.Context) {
	s, ok := m.settings()
	if !ok {
		return
	}
	current := s.RealityServerName

	var newSNI string
	input := huh.NewInput().
		Title(fmt.Sprintf("Current Reality SNI: %s\nEnter new SNI host:", current)).
		Value(&newSNI)

	if err := input.Run(); err != nil || strings.TrimSpace(newSNI) == "" {
		return
	}
	if !confirm(fmt.Sprintf("Change the Reality SNI to %s? Every issued client link dies.", strings.TrimSpace(newSNI))) {
		return
	}

	rev, err := m.node.SetRealitySNI(ctx, newSNI)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Printf("\nReality SNI updated: %s (transport rev %s). Re-issue every client link.\n\n", strings.TrimSpace(newSNI), rev)
}

func (m *Menu) rotatePaths(ctx context.Context) {
	if !confirm("Rotate transport paths? Every issued client link dies.") {
		return
	}

	rev, err := m.node.RotatePaths(ctx)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Printf("\nTransport paths rotated, rev %s. Re-issue every issued client link.\n\n", rev)
}

func (m *Menu) runSpeedtest(ctx context.Context) {
	fmt.Println("\nRunning bandwidth benchmark...")
	res, err := system.RunSpeedtest(ctx)
	if err != nil {
		fmt.Printf("Speedtest failed: %v\n\n", err)
		return
	}

	fmt.Println("==================================")
	fmt.Printf("Server Latency: %.2f ms\n", res.LatencyMS)
	fmt.Printf("Download Speed: %.2f Mbps\n", res.DownloadMbps)
	fmt.Printf("Upload Speed:   %.2f Mbps\n", res.UploadMbps)
	fmt.Printf("Test Endpoint:  %s\n", res.TestEndpoint)
	fmt.Println("==================================")
}

func (m *Menu) showTGSecret() {
	info, err := m.node.GetInfo()
	if err != nil {
		fmt.Printf("\nFailed to load node state: %v\n", err)
		return
	}

	fmt.Println("\n=== Telegram Web Proxy ===")
	fmt.Printf("Host:       %s\n", info.Domain)
	fmt.Printf("Port:       %d\n", info.TLSPort)
	if info.WebProxyURL != "" {
		fmt.Printf("Web proxy:  %s\n", info.WebProxyURL)
		fmt.Printf("Bridge URL: %s\n", info.BridgeURL)
	}
	if info.MTProtoURL != "" {
		fmt.Printf("MTProto:    %s\n", info.MTProtoURL)
		printQR(info.MTProtoURL)
	} else {
		fmt.Println("MTProto:    FakeTLS off (item 9 or `raw set-mtproto-tls <third-party>`)")
	}
	fmt.Println("==========================")
}

func (m *Menu) changeMTProtoTLS(ctx context.Context) {
	s, ok := m.settings()
	if !ok {
		return
	}
	current := s.MTProtoTLSDomain
	input := current
	form := huh.NewInput().
		Title("MTProto FakeTLS third-party domain (clear the field to disable):").
		Value(&input)
	if err := form.Run(); err != nil {
		return
	}
	input = strings.ToLower(strings.TrimSpace(input))
	if input == current {
		fmt.Println("\nMTProto FakeTLS unchanged.")
		return
	}
	question := fmt.Sprintf("Set the MTProto FakeTLS domain to %s? Issued FakeTLS links die.", input)
	if input == "" {
		question = fmt.Sprintf("Disable MTProto FakeTLS (now %s)? Issued FakeTLS links die.", current)
	}
	if !confirm(question) {
		return
	}
	result, err := m.node.SetMTProtoTLSDomain(ctx, input)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	if result == "" {
		fmt.Println("\nMTProto FakeTLS disabled.")
	} else {
		fmt.Printf("\nMTProto FakeTLS enabled: %s (sing-box mtproxy inbound)\n", result)
	}
}

// printQR prints the URL as an ASCII QR code; an unencodable URL just prints nothing.
func printQR(url string) {
	if qr, err := links.RenderASCIIQR(url); err == nil {
		fmt.Println(qr)
	}
}

// subscriptionURL renders the subscription URL with the node's stored transport.
func (m *Menu) subscriptionURL(subHash string) string {
	if settings, ok := m.settings(); ok && settings.Transport != nil {
		return settings.Transport.SubURL(settings.HTTPSHost(), subHash)
	}
	// No settings, no URL: a built-in default would be a link that dies the moment the real transport loads.
	return ""
}

func (m *Menu) setHysteriaBandwidth(ctx context.Context) {
	curr, ok := m.settings()
	if !ok {
		return
	}
	upVal := cmp.Or(curr.Hysteria2UpMbps, "BBR (uncapped)")
	downVal := cmp.Or(curr.Hysteria2DownMbps, "BBR (uncapped)")
	fmt.Printf("\nCurrent bandwidth caps: up %s, down %s\n", upVal, downVal)
	fmt.Println("Enter bandwidth in Mbps (0 clears back to BBR):")

	var upStr, downStr string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().Title("Upload Mbps:").Value(&upStr),
			huh.NewInput().Title("Download Mbps:").Value(&downStr),
		),
	)
	if err := form.Run(); err != nil {
		return
	}
	up, err := strconv.Atoi(strings.TrimSpace(upStr))
	if err != nil || up < 0 {
		fmt.Println("Invalid upload bandwidth")
		return
	}
	down, err := strconv.Atoi(strings.TrimSpace(downStr))
	if err != nil || down < 0 {
		fmt.Println("Invalid download bandwidth")
		return
	}
	if err := m.node.SetHysteria2Bandwidth(ctx, up, down); err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	if up == 0 && down == 0 {
		fmt.Println("\nHysteria 2 bandwidth cleared, back to BBR.")
	} else {
		fmt.Printf("\nHysteria 2 bandwidth set: up %d Mbps, down %d Mbps.\n", up, down)
	}
}

// setHysteriaObfs switches UDP 443 between the salamander layer and the h3 masquerade posture; either switch goes stale on issued hy2 links until clients refresh their subscriptions.
func (m *Menu) setHysteriaObfs(ctx context.Context) {
	curr, ok := m.settings()
	if !ok {
		return
	}
	posture := "h3 masquerade, unauthenticated probes get the stock 404"
	if curr.Hysteria2Obfs != "" {
		posture = "salamander obfs on, UDP 443 answers nothing an h3 client can read"
	}
	fmt.Printf("\nCurrent posture: %s\n", posture)

	var action string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Hysteria 2 posture:").
				Options(
					huh.NewOption("1. h3 masquerade (drop obfs)", "clear"),
					huh.NewOption("2. Salamander obfs with a generated password", "generate"),
					huh.NewOption("3. Salamander obfs with my password", "custom"),
					huh.NewOption("0. Back", "back"),
				).
				Value(&action),
		),
	)
	if err := form.Run(); err != nil || action == "back" || action == "" {
		return
	}

	password := ""
	switch action {
	case "clear":
	case "generate":
		password = setup.RandomHex(16)
		fmt.Printf("Generated obfs password: %s\n", password)
	case "custom":
		var custom string
		if err := huh.NewForm(huh.NewGroup(huh.NewInput().Title("Obfs password (printable ASCII, no spaces):").Value(&custom))).Run(); err != nil {
			return
		}
		password = strings.TrimSpace(custom)
	}

	if !confirm("Change the Hysteria 2 posture? Issued hy2 links die until clients refresh their subscription.") {
		return
	}
	if err := m.node.SetHysteria2Obfs(ctx, password); err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	if password == "" {
		fmt.Println("\nObfs cleared: UDP 443 now answers h3 probes with the stock 404.")
	} else {
		fmt.Println("\nSalamander obfs set: UDP 443 answers nothing an h3 client can read.")
	}
}

func (m *Menu) setHysteriaHopPorts(ctx context.Context) {
	s, ok := m.settings()
	if !ok {
		return
	}
	current := s.Hysteria2HopPorts
	if current == "" {
		current = config.Hysteria2HopPortsDefault
	}
	fmt.Printf("\nCurrent Hysteria 2 hop ports: %s (default %s)\n", current, config.Hysteria2HopPortsDefault)

	var raw string
	form := huh.NewInput().Title("New UDP hop range from:to (type 'default' to reset):").Value(&raw)
	if err := form.Run(); err != nil {
		return
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}

	target := config.Hysteria2HopPortsDefault
	storeValue := ""
	if !strings.EqualFold(trimmed, "default") {
		validated, err := config.ParseAndValidateHopPorts(trimmed, s.AmneziaWGPort())
		if err != nil {
			fmt.Printf("Invalid hop range: %v\n", err)
			return
		}
		target = validated
		storeValue = validated
	}

	if !confirm(fmt.Sprintf("Change the Hysteria 2 UDP hop range to %s? Issued hy2:// links carry the old mport= range and die.", target)) {
		return
	}

	applied, err := m.node.SetHysteria2HopPorts(ctx, storeValue)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Printf("\nHysteria 2 hop ports set to %s; configs rebuilt.\n", applied)
	m.printHostHint("Apply it on the host")
	fmt.Println("hy2:// links already issued carry the old mport= range and must be re-issued.")
}

func (m *Menu) setAmneziaWGPort(ctx context.Context) {
	s, ok := m.settings()
	if !ok {
		return
	}
	current := s.AmneziaWGPort()
	fmt.Printf("\nCurrent AmneziaWG port: %d (default %d)\n", current, config.DefaultAmneziaWGPort)

	var portStr string
	form := huh.NewInput().Title("New UDP port (0 resets to the default):").Value(&portStr)
	if err := form.Run(); err != nil {
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port < 0 || port > 65535 {
		fmt.Println("Invalid port")
		return
	}

	target := port
	if port == 0 {
		target = config.DefaultAmneziaWGPort
	}
	if !confirm(fmt.Sprintf("Change the AmneziaWG UDP port to %d? Every issued wireguard:// link carries the old port and dies.", target)) {
		return
	}

	if err := m.node.SetAmneziaWGPort(ctx, port); err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	if port == 0 {
		fmt.Printf("\nAmneziaWG port reset to the default %d; configs rebuilt.\n", config.DefaultAmneziaWGPort)
		m.printHostHint("Apply it on the host")
		return
	}
	fmt.Printf("\nAmneziaWG port set to %d; configs rebuilt.\n", port)
	m.printHostHint("Open it on the host")
	fmt.Println("wireguard:// links already issued carry the old port and must be re-issued.")
}

func (m *Menu) setTLSPort(ctx context.Context) {
	s, ok := m.settings()
	if !ok {
		return
	}
	current := s.ExternalTLSPort()
	fmt.Printf("\nCurrent external TLS port: %d (default %d)\n", current, config.DefaultTLSPort)

	var portStr string
	form := huh.NewInput().Title("New external TCP port (0 or 443 resets to 443):").Value(&portStr)
	if err := form.Run(); err != nil {
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port < 0 || port > 65535 {
		fmt.Println("Invalid port")
		return
	}

	target := port
	if port == 0 {
		target = config.DefaultTLSPort
	}
	if !confirm(fmt.Sprintf("Change the external TLS port to %d? Refresh client subscriptions and Telegram links to use it.", target)) {
		return
	}

	applied, err := m.node.SetTLSPort(ctx, port)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	if applied == config.DefaultTLSPort {
		fmt.Printf("\nExternal TLS port reset to %d; subscriptions rebuilt.\n", applied)
		m.printHostHint("Apply it on the host")
		return
	}
	fmt.Printf("\nExternal TLS port set to %d; subscriptions rebuilt.\n", applied)
	m.printHostHint("Open and redirect it on the host")
}

func (m *Menu) toggleWebProxy(ctx context.Context) {
	s, ok := m.settings()
	if !ok {
		return
	}
	enabled := s.WebProxyEnabled()
	action := "Disable"
	if !enabled {
		action = "Enable"
	}
	if !confirm(fmt.Sprintf("%s Telegram Web Proxy (tproxy-server + mtproto-proxy)?", action)) {
		return
	}
	if err := m.node.SetWebProxyEnabled(ctx, !enabled); err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	if !enabled {
		fmt.Println("\nTelegram Web Proxy enabled.")
	} else {
		fmt.Println("\nTelegram Web Proxy disabled.")
	}
}
