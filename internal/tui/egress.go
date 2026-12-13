package tui

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/rawizhere/uncut-core/internal/nodeops"
)

// manageEgress sets how client traffic leaves: direct, through other nodes (cascade entry) or through Cloudflare WARP.
func (m *Menu) manageEgress(ctx context.Context) {
	s := m.current()
	state := "direct"
	switch {
	case s.Upstream != "":
		state = fmt.Sprintf("cascade through %d upstream link(s)", len(strings.Split(s.Upstream, "\n")))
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
		err = nodeops.SetUpstream(ctx, m.store, m.opts, strings.Fields(links))
	case "upstream_clear":
		err = nodeops.SetUpstream(ctx, m.store, m.opts, nil)
	case "warp":
		if s.Upstream != "" {
			fmt.Println("\nNote: WARP egress is ignored while an upstream is set.")
		}
		err = nodeops.SetEgress(ctx, m.store, false)
	case "warp_clear":
		err = nodeops.SetEgress(ctx, m.store, true)
	case "tg_on":
		err = nodeops.SetTelegramRoute(ctx, m.store, m.opts, true)
	case "tg_off":
		err = nodeops.SetTelegramRoute(ctx, m.store, m.opts, false)
	case "wp_secrets":
		raw := strings.Join(s.WebProxyExtraSecrets, "\n")
		if err := huh.NewForm(huh.NewGroup(huh.NewText().
			Title("Extra 32-hex webproxy secrets from cascade entry nodes, one per line").
			Value(&raw))).Run(); err != nil {
			return
		}
		_, err = nodeops.SetWebProxyExtraSecrets(ctx, m.store, m.opts, strings.Fields(raw))
	case "wp_secrets_clear":
		_, err = nodeops.SetWebProxyExtraSecrets(ctx, m.store, m.opts, nil)
	}
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Println("\nSaved and reloaded; check with: raw doctor")
}
