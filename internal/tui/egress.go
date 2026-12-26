package tui

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/rawizhere/uncut-core/internal/singbox"
)

// manageEgress sets how client traffic leaves: direct, through other nodes (cascade entry) or through Cloudflare WARP.
func (m *Menu) manageEgress(ctx context.Context) {
	s, ok := m.settings()
	if !ok {
		return
	}
	state := "direct"
	switch {
	case s.Upstream != "":
		state = fmt.Sprintf("cascade through %d upstream link(s)", len(singbox.UpstreamLinks(s.Upstream)))
	case s.Egress != "":
		state = "Cloudflare WARP, sites blocked in Russia direct"
	}
	tgState := "off (default)"
	if s.TelegramRoute {
		tgState = "on (cascade / bypass WARP)"
	}
	var action string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Client traffic: "+state+" | Telegram routing: "+tgState).
				Options(
					huh.NewOption("1. Cascade: set upstream links", "upstream"),
					huh.NewOption("2. Cascade: clear upstream", "upstream_clear"),
					huh.NewOption("3. Egress: exit through Cloudflare WARP", "warp"),
					huh.NewOption("4. Egress: clear WARP", "warp_clear"),
					huh.NewOption("5. Telegram routing: enable (cascade / bypass WARP)", "tg_on"),
					huh.NewOption("6. Telegram routing: disable (revert to default)", "tg_off"),
					huh.NewOption("7. Exit node: set extra webproxy secrets", "wp_secrets"),
					huh.NewOption("8. Exit node: clear extra webproxy secrets", "wp_secrets_clear"),
					huh.NewOption("0. Back", "back"),
				).
				Value(&action),
		),
	)
	if err := form.Run(); err != nil || action == "back" || action == "" {
		return
	}
	var err error
	switch action {
	case "upstream":
		links := s.Upstream
		if err := huh.NewForm(huh.NewGroup(huh.NewText().
			Title("hy2:// or vless:// links of the exit nodes, one per line, preferred first (hy2 before TCP)").
			Value(&links))).Run(); err != nil {
			return
		}
		err = m.node.SetUpstream(ctx, strings.Fields(links))
	case "upstream_clear":
		err = m.node.SetUpstream(ctx, nil)
	case "warp":
		if s.Upstream != "" {
			fmt.Println("\nNote: WARP egress is ignored while an upstream is set.")
		}
		err = m.node.SetEgress(ctx, false)
	case "warp_clear":
		err = m.node.SetEgress(ctx, true)
	case "tg_on":
		err = m.node.SetTelegramRoute(ctx, true)
	case "tg_off":
		err = m.node.SetTelegramRoute(ctx, false)
	case "wp_secrets":
		raw := strings.Join(s.WebProxyExtraSecrets, "\n")
		if err := huh.NewForm(huh.NewGroup(huh.NewText().
			Title("Extra 32-hex webproxy secrets from cascade entry nodes, one per line").
			Value(&raw))).Run(); err != nil {
			return
		}
		_, err = m.node.SetWebProxyExtraSecrets(ctx, strings.Fields(raw))
	case "wp_secrets_clear":
		_, err = m.node.SetWebProxyExtraSecrets(ctx, nil)
	}
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Println("\nSaved and reloaded; check with: raw doctor")
}
