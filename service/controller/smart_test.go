package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/XMPlusDev/XMPlus/api/xmplus"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
)

func TestSmartPorts(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer target.Close()
	go func() {
		for {
			c, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	var ports []int
	var listeners []net.Listener
	for range 3 {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		check(t, e)
		listeners = append(listeners, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"server":{"type":"Vless","listeningport":"%d","listenip":"127.0.0.1","networkSettings":{"transport":"tcp","smartPorts":[{"kind":"vmess-tcp","port":%d},{"kind":"vless-xhttp","port":%d,"path":"/smart"}]}}}`, ports[0], ports[1], ports[2])
	}))
	defer panel.Close()
	n, err := xmplus.New(&api.Config{NodeID: 7, APIHost: panel.URL, Key: "test"}).GetNodeInfo()
	check(t, err)
	cfg := &Config{}
	in, err := InboundBuilder(cfg, n, "in")
	check(t, err)
	direct, err := OutboundBuilder(cfg, n, "direct")
	check(t, err)
	local, err := (&conf.FreedomConfig{FinalRules: []*conf.FreedomFinalRuleConfig{{Action: "allow", IP: &conf.StringList{"127.0.0.1/32"}}}}).Build()
	check(t, err)
	direct.ProxySettings = serial.ToTypedMessage(local)
	for _, l := range listeners {
		l.Close()
	}
	server := instance(t, in, direct)
	users := []api.SubscriptionInfo{{UID: 1, Email: "node@example.org", UUID: "dc64f7e0-96ab-4743-8a26-98c05298a111"}}
	c := &Controller{server: server, config: cfg, nodeInfo: n, ibm: server.GetFeature(inbound.ManagerType()).(inbound.Manager), stm: server.GetFeature(stats.ManagerType()).(stats.Manager), Tag: "in", subscriptionList: &users}
	check(t, c.addNewSubscription(&users, n))
	c.syncSmart(nil, nil)
	if len(c.smart) != 2 {
		t.Fatal("missing extra listeners")
	}
	for i, typ := range []string{"Vless", "Vmess", "Vless"} {
		network := "tcp"
		if i == 2 {
			network = "xhttp"
		}
		var outbound conf.OutboundDetourConfig
		check(t, json.Unmarshal([]byte(fmt.Sprintf(`{"protocol":"%s","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"%s","encryption":"none","security":"auto"}]}]},"streamSettings":{"network":"%s","xhttpSettings":{"path":"/smart","mode":"auto"}}}`, strings.ToLower(typ), ports[i], users[0].UUID, network)), &outbound))
		out, e := outbound.Build()
		check(t, e)
		client := instance(t, nil, out)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		conn, e := core.Dial(ctx, client, xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), xnet.Port(target.Addr().(*net.TCPAddr).Port)))
		check(t, e)
		done := make(chan error, 1)
		go func() {
			_, e := conn.Write([]byte("ping"))
			b := make([]byte, 4)
			if e == nil {
				_, e = io.ReadFull(conn, b)
			}
			if e == nil && string(b) != "ping" {
				e = fmt.Errorf("wrong reply")
			}
			done <- e
		}()
		select {
		case e := <-done:
			check(t, e)
		case <-ctx.Done():
			t.Fatalf("timeout %s %s", typ, network)
		}
		conn.Close()
	}
	up, down, _, _ := c.getTraffic(c.buildUserTag(&users[0]))
	if up != 12 || down != 12 {
		t.Fatalf("shared traffic %d %d", up, down)
	}
	c.syncSmart(users, nil)
	if len(c.smart) != 2 {
		t.Fatal("failed to remove users")
	}
	n.SmartPorts = nil
	c.syncSmart(nil, nil)
	for _, port := range ports[1:] {
		l, e := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		check(t, e)
		l.Close()
	}
	if _, e := c.ibm.GetHandler(context.Background(), "in"); e != nil {
		t.Fatal("primary lost")
	}
}
