package singbox_test

import (
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/core"
	"github.com/rawizhere/uncut-core/internal/singbox"
	"github.com/rawizhere/uncut-core/internal/transport"
)

// Links one node issues must parse into a working cascade outbound on another: the generator and the parser share a format.
func TestUpstreamParsesIssuedLinks(t *testing.T) {
	s := config.Settings{Domain: "exit.example.com", Transport: transport.Generate(), Fingerprint: "firefox",
		RealityServerName: "www.example.org", RealityPubKey: "pbk", RealityShortID: "abcd",
		Hysteria2HopPorts: "36000:46000", Hysteria2Obfs: "ob"}
	c := config.Client{UUID: "u-1", Name: "c", Password: "pw"}
	for _, tc := range []struct {
		link        string
		typ, secret string
		check       func(map[string]any) bool
	}{
		{core.GenerateHysteria2Link(c, s), "hysteria2", "pw", func(o map[string]any) bool {
			return o["server_ports"].([]string)[0] == "36000:46000" && o["tls"].(map[string]any)["server_name"] == "exit.example.com" && o["obfs"].(map[string]any)["password"] == "ob"
		}},
		{core.GenerateXHTTPStealthLink(c, s), "vless", "u-1", func(o map[string]any) bool {
			return o["transport"].(map[string]any)["path"] == s.Transport.XHTTPPath()
		}},
		{core.GenerateVLESSRealityLink(c, s), "vless", "u-1", func(o map[string]any) bool {
			r := o["tls"].(map[string]any)["reality"].(map[string]any)
			return o["flow"] == "xtls-rprx-vision" && r["public_key"] == "pbk" && r["short_id"] == "abcd"
		}},
		{core.GenerateVLESSWSLink(c, s), "vless", "u-1", func(o map[string]any) bool {
			return o["transport"].(map[string]any)["path"] == s.Transport.WSPath()
		}},
		{core.GenerateVLESSGRPCLink(c, s), "vless", "u-1", func(o map[string]any) bool {
			return o["transport"].(map[string]any)["service_name"] == s.Transport.GRPCService()
		}},
	} {
		o, err := singbox.UpstreamOutbound(tc.link)
		if err != nil {
			t.Fatalf("%s: %v", tc.link, err)
		}
		secret := o["password"]
		if tc.typ == "vless" {
			secret = o["uuid"]
		}
		if o["type"] != tc.typ || o["server"] != "exit.example.com" || o["server_port"] != 443 || secret != tc.secret || !tc.check(o) {
			t.Errorf("%s parsed wrong: %v", tc.link, o)
		}
	}
}
