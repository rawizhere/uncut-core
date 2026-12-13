package tui

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/huh"
	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/core"
	"github.com/rawizhere/uncut-core/internal/nodeops"
)

func (m *Menu) listClients(ctx context.Context) {
	list, err := nodeops.ListClients(ctx, m.store, m.opts)
	if err != nil || len(list.Clients) == 0 {
		fmt.Println("\nNo active clients found.")
		return
	}

	fmt.Println("\nActive Clients:")
	for _, c := range list.Clients {
		fmt.Printf("• %s (UUID: %s)\n  Subscription: %s\n", c.Name, c.UUID, c.Subscription)
		printQR(c.Subscription)
	}
}

func (m *Menu) addClient(ctx context.Context) {
	var name string
	input := huh.NewInput().
		Title("Enter client name:").
		Value(&name)

	if err := input.Run(); err != nil || strings.TrimSpace(name) == "" {
		return
	}

	view, err := nodeops.AddClient(ctx, m.store, m.opts, name, nil)
	if err != nil {
		fmt.Printf("\nFailed to add client: %v\n\n", err)
		return
	}

	fmt.Printf("\nClient %s created successfully.\nSubscription URL: %s\n", view.Name, view.Subscription)
	printQR(view.Subscription)
}

func (m *Menu) delClient(ctx context.Context) {
	clients, _ := m.store.GetClients()
	if len(clients) == 0 {
		fmt.Println("\nNo clients to delete.")
		return
	}

	options := make([]huh.Option[string], 0, len(clients))
	for _, c := range clients {
		options = append(options, huh.NewOption(fmt.Sprintf("%s (%s)", c.Name, c.UUID), c.UUID))
	}

	var targetUUID string
	selectForm := huh.NewSelect[string]().
		Title("Select client to delete:").
		Options(options...).
		Value(&targetUUID)

	if err := selectForm.Run(); err != nil || targetUUID == "" {
		return
	}

	if err := nodeops.DeleteClient(ctx, m.store, m.opts, targetUUID); err != nil {
		fmt.Printf("\nError deleting client: %v\n", err)
		return
	}
	fmt.Println("\nClient deleted successfully.")
}

func (m *Menu) showClientDetails(ctx context.Context) {
	clients, _ := m.store.GetClients()
	if len(clients) == 0 {
		fmt.Println("\nNo clients available.")
		return
	}

	options := make([]huh.Option[string], 0, len(clients))
	for _, c := range clients {
		label := c.Name
		if c.Disabled {
			label += " [disabled]"
		}
		options = append(options, huh.NewOption(label, c.UUID))
	}

	var selectedUUID string
	selForm := huh.NewSelect[string]().
		Title("Select Client:").
		Options(options...).
		Value(&selectedUUID)

	if err := selForm.Run(); err != nil || selectedUUID == "" {
		return
	}

	for {
		// Re-read every round: a protocol or state change below rewrites the client.
		client, err := m.store.GetClientByUUID(selectedUUID)
		if err != nil {
			fmt.Printf("Client error: %v\n", err)
			return
		}

		title := fmt.Sprintf("Client: %s", client.Name)
		toggleLabel := "5. Disable Client"
		if client.Disabled {
			title += " [disabled]"
			toggleLabel = "5. Enable Client"
		}
		egressLabel := "6. Egress: Bypass WARP (direct)"
		if client.Egress == "direct" {
			title += " [direct]"
			egressLabel = "6. Egress: Inherit Node Egress"
		}

		var action string
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title(title).
					Options(
						huh.NewOption("1. View Subscription URL & QR", "sub"),
						huh.NewOption("2. View Raw Outbound Links", "links"),
						huh.NewOption("3. Edit Client Protocols", "protocols"),
						huh.NewOption("4. Inherit Server Protocols", "inherit"),
						huh.NewOption(toggleLabel, "toggle_disabled"),
						huh.NewOption(egressLabel, "toggle_egress"),
						huh.NewOption("0. Back", "back"),
					).
					Value(&action),
			),
		)

		if err := form.Run(); err != nil || action == "back" || action == "" {
			return
		}

		switch action {
		case "sub":
			subURL := m.subscriptionURL(client.SubHash)
			fmt.Printf("\nSubscription URL: %s\n", subURL)
			printQR(subURL)
		case "links":
			if client.Disabled {
				fmt.Printf("\nClient %s is disabled (no active outbound links).\n", client.Name)
				break
			}
			s := m.loaded()
			if s == nil {
				fmt.Println("Failed to load settings.")
				break
			}
			links := core.GenerateClientLinks(*client, *s)
			fmt.Printf("\nRaw Links for %s:\n", client.Name)
			for _, l := range links {
				fmt.Println(l)
			}
		case "protocols":
			activeMap := make(map[string]bool)
			for _, p := range client.Protocols {
				activeMap[p] = true
			}
			var currentSelected []string
			for _, p := range config.DefaultProtocols {
				if activeMap[string(p)] || len(client.Protocols) == 0 {
					currentSelected = append(currentSelected, string(p))
				}
			}

			var protoOpts []huh.Option[string]
			for _, p := range config.DefaultProtocols {
				protoOpts = append(protoOpts, huh.NewOption(string(p), string(p)))
			}

			pForm := huh.NewForm(
				huh.NewGroup(
					huh.NewMultiSelect[string]().
						Title("Select allowed protocols for client:").
						Options(protoOpts...).
						Value(&currentSelected),
				),
			)
			if err := pForm.Run(); err == nil && len(currentSelected) > 0 {
				if _, err := nodeops.SetClientProtocols(ctx, m.store, m.opts, client.Name, currentSelected); err != nil {
					fmt.Printf("Error: %v\n", err)
					break
				}
				fmt.Println("\nClient protocols updated.")
			}
		case "inherit":
			if _, err := nodeops.InheritClientProtocols(ctx, m.store, m.opts, client.Name); err != nil {
				fmt.Printf("Error: %v\n", err)
				break
			}
			fmt.Println("\nClient now inherits the server protocol set.")
		case "toggle_disabled":
			view, err := nodeops.SetClientDisabled(ctx, m.store, m.opts, client.UUID, !client.Disabled)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				break
			}
			if view.Disabled {
				fmt.Printf("\nClient %s disabled.\n", view.Name)
			} else {
				fmt.Printf("\nClient %s enabled.\n", view.Name)
			}
		case "toggle_egress":
			next := "direct"
			if client.Egress == "direct" {
				next = "inherit"
			}
			view, err := nodeops.SetClientEgress(ctx, m.store, m.opts, client.UUID, next)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				break
			}
			if view.Egress == "direct" {
				fmt.Printf("\nClient %s egress set to direct (bypasses WARP).\n", view.Name)
			} else {
				fmt.Printf("\nClient %s now inherits node egress.\n", view.Name)
			}
		}
	}
}
