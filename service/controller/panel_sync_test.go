package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	ctl.panel.dir = t.TempDir()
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
	// Simulate a restart while the routing endpoint returns HTTP 503.
	for _, name := range []string{"outbound.json", "route.json", routeCommit} {
		st, e := os.Stat(filepath.Join(ctl.panel.dir, name))
		check(t, e)
		if st.Mode().Perm() != 0600 {
			t.Fatal("unsafe routing file permissions")
		}
	}
	// Simulate one interrupted rename. Recovery must use the last valid pair.
	check(t, os.WriteFile(filepath.Join(ctl.panel.dir, "route.json"), []byte("{}"), 0600))
	restored := &Controller{server: server, config: ctl.config, clientInfo: ctl.clientInfo, dispatcher: ctl.dispatcher, obm: ctl.obm}
	restored.panel.dir = ctl.panel.dir
	restored.panel.tag = "restarted"
	defer ctl.dispatcher.Panel.Replace("restarted", nil)
	check(t, restored.restoreRoutes())
	if restored.panel.active != 2 || restored.syncRouting(ctx) == nil {
		t.Fatal("expected cached routing and offline endpoint")
	}
	expect(dial("restarted"), 'b')
	data, e := os.ReadFile(filepath.Join(ctl.panel.dir, "route.json"))
	check(t, e)
	if !strings.Contains(string(data), "outboundTag") {
		t.Fatal("route file not recovered")
	}
	restored.clientInfo.NodeID = 10
	if restored.restoreRoutes() == nil {
		t.Fatal("cross-node cache accepted")
	}
	restored.clientInfo = ctl.clientInfo
	version.Store(5)
	check(t, ctl.syncRouting(ctx))
	expect(dial("node9"), 'a')
	check(t, restored.restoreRoutes())
	if restored.panel.active != 5 || restored.panel.generation != nil {
		t.Fatal("disabled policy was reactivated")
	}
	expect(dial("restarted"), 'a')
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

// Two shared-service workers may use identical tags and revision numbers.
// Exercise the panel client and real Xray handlers without binding a socket.
func TestSharedHostOutboundIsolation(t *testing.T) {
	makeNode := func(id int) *Controller {
		out, err := (&conf.OutboundDetourConfig{Tag: "fallback", Protocol: "freedom"}).Build()
		check(t, err)
		server := instance(t, nil, out)
		ctl := &Controller{server: server, config: &Config{RoutingToken: fmt.Sprintf("route-%d", id)}, clientInfo: api.ClientInfo{APIHost: "https://panel.test", NodeID: id, Key: fmt.Sprintf("xm3_%064d", id)}, dispatcher: server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher), obm: server.GetFeature(outbound.ManagerType()).(outbound.Manager)}
		ctl.panel.tag = "inbound"
		t.Cleanup(func() { ctl.dispatcher.Panel.Replace("inbound", nil) })
		return ctl
	}
	a, b := makeNode(17), makeNode(18)
	saved := routeHTTP
	defer func() { routeHTTP = saved }()
	sync := func(c *Controller, replyID, rev int, proto, tag string) error {
		routeHTTP = &http.Client{Transport: geoTransport(func(r *http.Request) (*http.Response, error) {
			id := c.clientInfo.NodeID
			if r.URL.Path != fmt.Sprintf("/api/routing/%d", id) || r.URL.RawQuery != "" || r.Header.Get("X-XM-Token") != fmt.Sprintf("route-%d", id) || r.Header.Get("X-XM-Node-Key") != fmt.Sprintf("xm3_%064d", id) {
				t.Fatal("incorrect routing credentials")
			}
			body := fmt.Sprintf(`{"node":%d,"revision":%d,"policy":{"enabled":true,"outbounds":[{"tag":"exit","protocol":"%s","settings":{}}],"routing":{"domainStrategy":"AsIs","rules":[{"network":"tcp","outboundTag":"%s"}]}}}`, replyID, rev, proto, tag)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		return c.syncRouting(context.Background())
	}
	check(t, sync(a, 17, 1, "blackhole", "exit"))
	check(t, sync(b, 18, 1, "freedom", "exit"))
	first, second := a.panel.generation, b.panel.generation
	if first.Handlers["exit"] == second.Handlers["exit"] || len(first.ProbeTags) != 0 || len(second.ProbeTags) != 1 {
		t.Fatal("shared outbound state")
	}
	if sync(a, 18, 2, "freedom", "exit") == nil || sync(a, 17, 2, "freedom", "missing") == nil || a.panel.generation != first || b.panel.rejected != 0 {
		t.Fatal("unexpected policy replacement")
	}
	check(t, sync(a, 17, 3, "freedom", "exit"))
	if a.panel.active != 3 || b.panel.active != 1 || b.panel.generation != second || a.panel.generation == first {
		t.Fatal("revision crossed node boundary")
	}
}

func TestRouteFileCollision(t *testing.T) {
	c := &Controller{clientInfo: api.ClientInfo{NodeID: 8}, config: &Config{RoutingToken: "test"}}
	c.panel.dir = t.TempDir()
	path := filepath.Join(c.panel.dir, "outbound.json")
	raw := json.RawMessage(`{"enabled":false,"outbounds":[],"routing":{"rules":[],"domainStrategy":"AsIs"}}`)
	check(t, os.WriteFile(path, []byte("manual"), 0600))
	if c.saveRoutes(1, raw) == nil {
		t.Fatal("adopted manual configuration")
	}
	data, e := os.ReadFile(path)
	check(t, e)
	if string(data) != "manual" {
		t.Fatal("manual settings changed")
	}
	check(t, os.Remove(path))
	check(t, c.saveRoutes(1, raw))
	check(t, os.Remove(path))
	check(t, os.Symlink(filepath.Join(c.panel.dir, "route.json"), path))
	if c.saveRoutes(2, raw) == nil {
		t.Fatal("accepted linked file")
	}
	rec, e := c.readRoutes()
	check(t, e)
	if rec.Revision != 1 {
		t.Fatal("failed write advanced revision")
	}
}
