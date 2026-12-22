package controller

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func testWGSettings(t *testing.T) managedSettings {
	t.Helper()
	local, err := wgtypes.GeneratePrivateKey()
	check(t, err)
	peer, err := wgtypes.GeneratePrivateKey()
	check(t, err)
	return managedSettings{Engine: "managed", SecretKey: local.String(), Address: []string{"10.55.1.2/24", "fd12::2/64"}, MTU: 1420, Peers: []managedPeer{{PublicKey: peer.PublicKey().String(), Endpoint: "192.0.2.1:51820", AllowedIPs: []string{"0.0.0.0/0", "::/0"}, KeepAlive: 25}}}
}
func TestManagedWireGuard(t *testing.T) {
	s := testWGSettings(t)
	raw, _ := json.Marshal(s)
	p, err := parseManaged(raw)
	check(t, err)
	check(t, p.resolve(context.Background()))
	if len(p.prefixes) != 2 || p.config.Peers[0].Endpoint.Port != 51820 || *p.config.Peers[0].PersistentKeepaliveInterval != 25*time.Second {
		t.Fatal("wrong peer")
	}
	for _, edit := range []func(*managedSettings){
		func(s *managedSettings) { s.SecretKey = "broken" },
		func(s *managedSettings) { s.Address = []string{"127.0.0.1"} },
		func(s *managedSettings) { s.Peers = nil },
		func(s *managedSettings) { s.Peers = append(s.Peers, s.Peers[0]) },
		func(s *managedSettings) { s.Peers[0].PreSharedKey = "bad" },
		func(s *managedSettings) { s.Peers[0].Endpoint = "invalid" },
		func(s *managedSettings) { s.Peers[0].AllowedIPs = []string{"1.2.3.4/0"} },
		func(s *managedSettings) { s.Peers = append(s.Peers, testWGSettings(t).Peers[0]) },
	} {
		s := testWGSettings(t)
		edit(&s)
		raw, _ := json.Marshal(s)
		if _, err := parseManaged(raw); err == nil {
			t.Fatal("accepted invalid settings")
		}
	}
}
