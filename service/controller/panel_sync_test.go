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
	"sync/atomic"
	"testing"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf"
)

// Local CONNECT peers return a marker byte without contacting the requested host.
func markerProxy(t *testing.T, marker byte) int {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" {
			t.Error("expected CONNECT")
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprint(conn, "HTTP/1.1 200 OK\r\n\r\n")
		for {
			if _, err := rw.ReadByte(); err != nil {
				return
			}
			if _, err := conn.Write([]byte{marker}); err != nil {
				return
			}
		}
	}))
	t.Cleanup(peer.Close)
	return peer.Listener.Addr().(*net.TCPAddr).Port
}

func TestHotRoutes(t *testing.T) {
	a, b := markerProxy(t, 'a'), markerProxy(t, 'b')
	var version atomic.Int32
	version.Store(1)
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/routing/9" || r.URL.Query().Get("key") != "test" || r.Header.Get("X-XM-Token") != "token" {
			t.Error("authentication or path")
			w.WriteHeader(403)
			return
		}
		v := version.Load()
		port := a
		if v == 2 {
			port = b
		}
		target := "via"
		if v == 3 {
			target = "missing"
		}
		if v == 4 {
			w.WriteHeader(503)
			return
		}
		fmt.Fprintf(w, `{"node":9,"revision":%d,"policy":{"enabled":%t,"outbounds":[{"tag":"via","protocol":"http","settings":{"address":"127.0.0.1","port":%d}},{"tag":"deny","protocol":"blackhole","settings":{}}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","port":"443","outboundTag":"%s"},{"type":"field","network":"tcp,udp","outboundTag":"deny"}]}}}`, v, v != 5, port, target)
	}))
	defer panel.Close()
	fallback := json.RawMessage(fmt.Sprintf(`{"address":"127.0.0.1","port":%d}`, a))
	out, err := (&conf.OutboundDetourConfig{Tag: "fallback", Protocol: "http", Settings: &fallback}).Build()
	check(t, err)
	server := instance(t, nil, out)
	ctl := &Controller{server: server, config: &Config{RoutingToken: "token"}, clientInfo: api.ClientInfo{APIHost: panel.URL, Key: "test", NodeID: 9}, dispatcher: server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher), obm: server.GetFeature(outbound.ManagerType()).(outbound.Manager)}
	ctl.panel.tag = "node9"
	defer ctl.dispatcher.Panel.Replace("node9", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	dial := func(tag string) net.Conn {
		conn, e := core.Dial(session.ContextWithInbound(ctx, &session.Inbound{Tag: tag}), server, xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), 443))
		check(t, e)
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	expect := func(conn net.Conn, expected byte) {
		t.Helper()
		ch := make(chan string, 1)
		go func() {
			_, e := conn.Write([]byte{'x'})
			if e != nil {
				ch <- e.Error()
				return
			}
			var buf [1]byte
			_, e = io.ReadFull(conn, buf[:])
			if e != nil {
				ch <- e.Error()
				return
			}
			ch <- string(buf[:])
		}()
		select {
		case got := <-ch:
			if got != string(expected) {
				t.Fatalf("expected %c, got %s", expected, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("route timed out")
		}
	}
	check(t, ctl.syncRouting(ctx))
	first := dial("node9")
	expect(first, 'a')
	version.Store(2)
	check(t, ctl.syncRouting(ctx))
	expect(dial("node9"), 'b')
	expect(first, 'a')
	expect(dial("node10"), 'a')
	for _, v := range []int32{3, 4} {
		version.Store(v)
		if ctl.syncRouting(ctx) == nil {
			t.Fatal("bad update accepted")
		}
		expect(dial("node9"), 'b')
	}
	version.Store(5)
	check(t, ctl.syncRouting(ctx))
	expect(dial("node9"), 'a')
	for _, bad := range []string{"script", "webhook", "ext:foo.dat:bar"} {
		raw := strings.Replace(`{"enabled":true,"outbounds":[{"tag":"deny","protocol":"blackhole"}],"routing":{"domainStrategy":"AsIs","rules":[{"outboundTag":"deny","KEY":["VALUE"]}]}}`, "KEY", bad, 1)
		if strings.HasPrefix(bad, "ext:") {
			raw = strings.Replace(strings.Replace(raw, bad, "domain", 1), "VALUE", bad, 1)
		}
		if g, e := ctl.compileRoutes([]byte(raw)); e == nil {
			g.Close()
			t.Fatal("unsafe setting accepted")
		}
	}
}

func TestPanelProtocols(t *testing.T) {
	out, err := (&conf.OutboundDetourConfig{Tag: "fallback", Protocol: "freedom"}).Build()
	check(t, err)
	server := instance(t, nil, out)
	ctl := &Controller{server: server, clientInfo: api.ClientInfo{NodeID: 3}, dispatcher: server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher), obm: server.GetFeature(outbound.ManagerType()).(outbound.Manager)}
	for protocol, settings := range map[string]string{
		"socks":       `{"address":"127.0.0.1","port":1080}`,
		"http":        `{"address":"127.0.0.1","port":1080}`,
		"shadowsocks": `{"address":"127.0.0.1","port":8080,"method":"aes-128-gcm","password":"example"}`,
		"vless":       `{"address":"127.0.0.1","port":443,"id":"dc64f7e0-96ab-4743-8a26-98c05298a111","encryption":"none"}`,
		"vmess":       `{"address":"127.0.0.1","port":443,"id":"dc64f7e0-96ab-4743-8a26-98c05298a111"}`,
		"trojan":      `{"address":"127.0.0.1","port":443,"password":"test"}`,
		"wireguard":   `{"secretKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","address":["172.16.0.2"],"peers":[{"publicKey":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":"127.0.0.1:51820","allowedIPs":["0.0.0.0/0"]}],"reserved":[80,53,200],"mtu":1280}`,
	} {
		t.Run(protocol, func(t *testing.T) {
			raw := fmt.Sprintf(`{"enabled":true,"outbounds":[{"protocol":"%s","tag":"via","settings":%s}],"routing":{"domainStrategy":"AsIs","rules":[{"domain":["domain:example.org"],"outboundTag":"via"}]}}`, protocol, settings)
			g, err := ctl.compileRoutes([]byte(raw))
			check(t, err)
			g.Close()
		})
	}
}

func TestPoolRules(t *testing.T) {
	out, err := (&conf.OutboundDetourConfig{Tag: "fallback", Protocol: "freedom"}).Build()
	check(t, err)
	server := instance(t, nil, out)
	ctl := &Controller{server: server, clientInfo: api.ClientInfo{NodeID: 3}, dispatcher: server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher), obm: server.GetFeature(outbound.ManagerType()).(outbound.Manager)}
	raw := `{"enabled":true,"outbounds":[{"tag":"a","protocol":"freedom"},{"tag":"b","protocol":"http","settings":{"address":"127.0.0.1","port":8080}},{"tag":"deny","protocol":"blackhole"}],"routing":{"domainStrategy":"AsIs","rules":[{"network":"tcp,udp","outboundTag":"a","pool":{"mode":"backup","tags":["a","b"]}}]}}`
	g, err := ctl.compileRoutes([]byte(raw))
	check(t, err)
	defer g.Close()
	if len(g.ProbeTags) != 2 || g.Pools["pool:0"].Mode != "backup" {
		t.Fatal("pool not compiled")
	}
	for _, bad := range []string{"a", "deny", "missing"} {
		if _, err := ctl.compileRoutes([]byte(strings.Replace(raw, `"a","b"`, `"a","`+bad+`"`, 1))); err == nil {
			t.Fatal("invalid group accepted")
		}
	}
}
