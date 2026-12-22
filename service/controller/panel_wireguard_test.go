package controller

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/infra/conf"
)

func TestWireGuardEngines(t *testing.T) {
	const base = `"secretKey":"key","peers":[{"publicKey":"key","endpoint":"host:123"}]`
	for _, tt := range []struct {
		name, fields      string
		available, stream bool
		want              string
	}{
		{"legacy", base + `,"noKernelTun":false`, false, false, "builtin"},
		{"builtin", base + `,"engine":"builtin"`, true, false, "builtin"},
		{"kernel", base + `,"engine":"kernel","noKernelTun":true`, true, false, "kernel"},
		{"unsupported", base + `,"engine":"kernel"`, false, false, ""},
		{"unknown", base + `,"engine":"other"`, true, false, ""},
		{"native", `"engine":"native","interface":"wg0"`, true, false, "native"},
		{"down", `"engine":"native","interface":"wg0"`, false, false, ""},
		{"ordinary", `"engine":"native","interface":"eth0"`, true, false, ""},
		{"override", `"engine":"native","interface":"wg0"`, true, true, ""},
		{"mixed", base + `,"engine":"native","interface":"wg0"`, true, false, ""},
		{"invalid", `"engine":"native","interface":"../wg0"`, true, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := json.RawMessage("{" + tt.fields + "}")
			cfg := conf.OutboundDetourConfig{Protocol: "wireguard", Settings: &raw}
			err := configureWireGuard(&cfg, tt.stream, func([]string) bool { return tt.available }, func(name string) bool { return tt.available && name == "wg0" })
			if tt.want == "" {
				if err == nil {
					t.Fatal("accepted invalid configuration")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == "native" {
				built, err := cfg.Build()
				if err != nil {
					t.Fatal(err)
				}
				sender, err := built.SenderSettings.GetInstance()
				if err != nil || sender.(*proxyman.SenderConfig).StreamSettings.SocketSettings.Interface != "wg0" || cfg.Protocol != "freedom" {
					t.Fatal("missing interface binding")
				}
				return
			}
			var wg map[string]any
			if json.Unmarshal(raw, &wg) != nil || wg["engine"] != nil || wg["noKernelTun"] != (tt.want == "builtin") {
				t.Fatal("wrong TUN mode")
			}
		})
	}
}
