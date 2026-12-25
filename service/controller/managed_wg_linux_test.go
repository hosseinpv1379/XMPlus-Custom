package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netns"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Run in a disposable Linux network with NET_ADMIN and SYS_ADMIN.
func TestManagedKernelPair(t *testing.T) {
	if os.Getenv("XM_TEST_WG") != "1" {
		t.Skip("requires isolated Linux network test")
	}
	before, err := net.Interfaces()
	check(t, err)
	a, b := testWGSettings(t), testWGSettings(t)
	ak, _ := wgtypes.ParseKey(a.SecretKey)
	bk, _ := wgtypes.ParseKey(b.SecretKey)
	a.Peers[0].PublicKey = bk.PublicKey().String()
	b.Peers[0].PublicKey = ak.PublicKey().String()
	b.Address = []string{"10.55.1.1", "fd12::1"}
	makeTunnel := func(s managedSettings, endpoint *net.UDPAddr) *managedTunnel {
		raw, _ := json.Marshal(s)
		p, err := parseManaged(raw)
		check(t, err)
		p.config.Peers[0].Endpoint = endpoint
		ns, err := createTunnel(p)
		check(t, err)
		t.Cleanup(func() { ns.Close() })
		return &managedTunnel{ns: ns, refs: 1, routes: p.prefixes}
	}
	server := makeTunnel(b, nil)
	var listener net.Listener
	var udp net.PacketConn
	var port int
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer close(done)
		if err = netns.Set(server.ns); err != nil {
			return
		}
		var client *wgctrl.Client
		client, err = wgctrl.New()
		if err != nil {
			return
		}
		defer client.Close()
		device, e := client.Device(privateLink)
		if e != nil {
			err = e
			return
		}
		port = device.ListenPort
		listener, err = net.Listen("tcp4", "10.55.1.1:8080")
		if err != nil {
			return
		}
		udp, err = net.ListenPacket("udp6", "[fd12::1]:8080")
	}()
	<-done
	check(t, err)
	defer listener.Close()
	defer udp.Close()
	client := makeTunnel(a, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	tcp, err := client.dial(ctx, xnet.Network_TCP, netip.MustParseAddrPort("10.55.1.1:8080"))
	check(t, err)
	defer tcp.Close()
	if client.handshake() <= 0 {
		t.Fatal("missing peer handshake inside tunnel")
	}
	u, err := client.dial(ctx, xnet.Network_UDP, netip.MustParseAddrPort("[fd12::1]:8080"))
	check(t, err)
	defer u.Close()
	_, err = u.Write([]byte("wg"))
	check(t, err)
	buf := make([]byte, 16)
	udp.SetReadDeadline(time.Now().Add(4 * time.Second))
	n, _, err := udp.ReadFrom(buf)
	check(t, err)
	if string(buf[:n]) != "wg" {
		t.Fatal("UDP payload")
	}
	after, err := net.Interfaces()
	check(t, err)
	if len(after) != len(before) {
		t.Fatal("host interfaces changed")
	}
}

func TestManagedPolicyLifetime(t *testing.T) {
	if os.Getenv("XM_TEST_WG") != "1" {
		t.Skip("requires isolated Linux network test")
	}
	out, err := (&conf.OutboundDetourConfig{Tag: "fallback", Protocol: "freedom"}).Build()
	check(t, err)
	server := instance(t, nil, out)
	ctl := &Controller{server: server, dispatcher: server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher), obm: server.GetFeature(outbound.ManagerType()).(outbound.Manager)}
	settings := testWGSettings(t)
	settings.Peers[0].KeepAlive = 0
	policy := func() []byte {
		raw, _ := json.Marshal(settings)
		return []byte(fmt.Sprintf(`{"enabled":true,"outbounds":[{"protocol":"wireguard","tag":"via","settings":%s}],"routing":{"domainStrategy":"AsIs","rules":[{"network":"tcp,udp","outboundTag":"via"}]}}`, raw))
	}
	first, err := ctl.compileRoutes(policy())
	check(t, err)
	ctl.panel.generation = first
	h := first.Handlers["via"].(*managedExit)
	second, err := ctl.compileRoutes(policy())
	check(t, err)
	first.Retire()
	first.Close()
	if second.Handlers["via"].(*managedExit).tunnel != h.tunnel || h.tunnel.ctx.Err() != nil {
		t.Fatal("unrelated change replaced tunnel")
	}
	ctl.panel.generation = second
	settings.Peers[0].AllowedIPs = []string{"invalid"}
	if _, err := ctl.compileRoutes(policy()); err == nil || h.tunnel.ctx.Err() != nil {
		t.Fatal("failed update affected previous tunnel")
	}
	settings.Peers[0].AllowedIPs = []string{"10.0.0.0/8"}
	third, err := ctl.compileRoutes(policy())
	check(t, err)
	second.Retire()
	second.Close()
	if h.tunnel.ctx.Err() == nil || h.tunnel.ns.IsOpen() {
		t.Fatal("old peer still active")
	}
	defer third.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	next := third.Handlers["via"].(*managedExit)
	if conn, err := next.Dial(ctx, xnet.UDPDestination(xnet.ParseAddress("192.0.2.1"), 53)); err == nil {
		conn.Close()
		t.Fatal("unexpected fallback")
	}
	third.Retire()
	if next.tunnel.ns.IsOpen() {
		t.Fatal("deleted exit leaked namespace")
	}
}
