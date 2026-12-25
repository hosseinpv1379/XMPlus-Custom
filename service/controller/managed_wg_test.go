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

func TestRecoveryPolicy(t *testing.T) {
	start := time.Unix(1800000000, 0)
	r := recoveryState{started: start}
	now := start.Add(5 * time.Minute)
	for i := 0; i < 5; i++ {
		if r.due(start.Add(time.Minute), true, false, 0) {
			t.Fatal("early restart")
		}
	}
	for _, tc := range []struct {
		enabled, online bool
		handshake       int64
	}{
		{false, false, 0}, {true, true, 0}, {true, false, -1}, {true, false, now.Unix() - 60},
	} {
		if r.due(now, tc.enabled, tc.online, tc.handshake) || r.failures != 0 {
			t.Fatal("unexpected recovery", tc)
		}
	}
	for i := 1; i <= 3; i++ {
		if r.due(now, true, false, 0) != (i == 3) {
			t.Fatal("failure threshold", i)
		}
	}
	for i := 1; i < 15; i++ {
		if r.due(now.Add(time.Duration(i)*time.Minute), true, false, 0) {
			t.Fatal("cooldown")
		}
	}
	if !r.due(now.Add(15*time.Minute), true, false, start.Unix()) {
		t.Fatal("expected retry")
	}
	s := testWGSettings(t)
	s.AutoRecover = true
	raw, _ := json.Marshal(s)
	plan, err := parseManaged(raw)
	if err != nil || !plan.autoRecover {
		t.Fatal("managed recovery option", err)
	}
}
