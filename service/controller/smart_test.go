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
	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
)

func TestSmartPortInheritsProxyProtocol(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		parent := &api.NodeInfo{NodeType: "Vless", Port: "443", Transport: "tcp", ProxyProtocol: enabled}
		for _, kind := range []string{"shadowsocks-tcp", "vless-http", "vmess-ws", "trojan-httpupgrade"} {
			child, err := smartNode(parent, api.SmartPort{Kind: kind, Port: 8444, Security: "none", Path: "/"})
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			if child.ProxyProtocol != enabled {
				t.Errorf("%s: ProxyProtocol = %t, want %t", kind, child.ProxyProtocol, enabled)
			}
		}
	}
}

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
	var kinds []string
	for _, proto := range []string{"vless", "vmess", "trojan", "shadowsocks"} {
		for _, tr := range []string{"tcp", "http", "ws", "httpupgrade", "grpc", "xhttp", "kcp"} {
			if proto != "shadowsocks" || tr == "tcp" || tr == "http" {
				kinds = append(kinds, proto+"-"+tr)
			}
		}
	}
	for range kinds {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		check(t, e)
		listeners = append(listeners, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var extra []api.SmartPort
		for i, kind := range kinds[1:] {
			path := "/smart"
			if strings.HasSuffix(kind, "-grpc") {
				path = "smart"
			}
			extra = append(extra, api.SmartPort{Kind: kind, Port: ports[i+1], Path: path})
		}
		payload, _ := json.Marshal(extra)
		fmt.Fprintf(w, `{"server":{"type":"Vless","listeningport":"%d","listenip":"127.0.0.1","networkSettings":{"transport":"tcp","smartPorts":%s}}}`, ports[0], payload)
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
	c.dispatcher = server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher)
	check(t, c.AddInboundLimiter(c.Tag, 0, &users, nil))
	check(t, c.addNewSubscription(&users, n))
	c.syncSmart(nil, nil)
	if len(c.smart) != len(kinds)-1 {
		t.Fatal("missing extra listeners")
	}
	for i, kind := range kinds {
		typ, network, _ := strings.Cut(kind, "-")
		t.Log(kind)
		endpoint := map[string]any{"address": "127.0.0.1", "port": ports[i]}
		settings := map[string]any{}
		if typ == "trojan" || typ == "shadowsocks" {
			endpoint["password"] = users[0].UUID
			if typ == "shadowsocks" {
				endpoint["method"] = "chacha20-ietf-poly1305"
			}
			settings["servers"] = []any{endpoint}
		} else {
			endpoint["users"] = []any{map[string]string{"id": users[0].UUID, "encryption": "none", "security": "auto"}}
			settings["vnext"] = []any{endpoint}
		}
		stream := map[string]any{"network": network}
		switch network {
		case "ws", "httpupgrade", "xhttp":
			stream[network+"Settings"] = map[string]string{"path": "/smart"}
		case "grpc":
			stream["grpcSettings"] = map[string]string{"serviceName": "smart"}
		case "http":
			stream["network"] = "tcp"
			stream["tcpSettings"] = json.RawMessage(`{"header":{"type":"http","request":{"path":["/smart"]}}}`)
		}
		raw, err := json.Marshal(map[string]any{"protocol": typ, "settings": settings, "streamSettings": stream})
		check(t, err)
		var outbound conf.OutboundDetourConfig
		check(t, json.Unmarshal(raw, &outbound))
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
		for round := 1; round <= 2; round++ {
			devices, err := c.GetOnlineDevice(c.Tag)
			check(t, err)
			if len(*devices) != 1 || (*devices)[0] != (api.OnlineIP{UID: 1, IP: "127.0.0.1"}) {
				t.Errorf("%s round %d: unexpected online devices %v", kind, round, *devices)
			}
		}
		up, down, _, _ := c.getTraffic(c.buildUserTag(&users[0]))
		if up != int64(4*(i+1)) || down != up {
			t.Errorf("%s wrong cumulative traffic: %d / %d", kind, up, down)
		}
		conn.Close()
	}
	up, down, _, _ := c.getTraffic(c.buildUserTag(&users[0]))
	if up != int64(4*len(kinds)) || down != up {
		t.Fatalf("shared traffic %d %d", up, down)
	}
	c.syncSmart(users, nil)
	if len(c.smart) != len(kinds)-1 {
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

func TestSmartMatrix(t *testing.T) {
	for _, proto := range []string{"vless", "vmess", "trojan", "shadowsocks"} {
		for _, netw := range []string{"tcp", "http", "ws", "httpupgrade", "grpc", "xhttp", "kcp"} {
			kind := proto + "-" + netw
			t.Run(kind, func(t *testing.T) {
				path := "/smart"
				if netw == "grpc" {
					path = "smart"
				}
				p := api.SmartPort{Kind: kind, Port: 12345, Path: path}
				parent := &api.NodeInfo{NodeType: "Trojan", Port: "443", Transport: "tcp", Flow: "xtls-rprx-vision"}
				n, err := smartNode(parent, p)
				if proto == "shadowsocks" && netw != "tcp" && netw != "http" {
					if err == nil {
						t.Fatal("accepted unsupported SS transport")
					}
					return
				}
				check(t, err)
				if n.Flow != "" || n.NodeType != smartProtocols[proto] {
					t.Fatal("inherited primary fields")
				}
				_, err = InboundBuilder(&Config{}, n, "smart")
				check(t, err)
				parent.TLSType = "reality"
				_, err = smartNode(parent, p)
				if (err != nil) != (netw == "ws" || netw == "httpupgrade" || netw == "kcp") {
					t.Fatal("unexpected REALITY compatibility")
				}
			})
		}
	}
}

func TestPathSecurityAndHost(t *testing.T) {
	parent := &api.NodeInfo{NodeType: "Vless", Port: "443", TLSType: "reality", PrivateKey: "primary", CertMode: "none"}
	p := api.SmartPort{Kind: "vmess-ws:secure", Security: "tls", SNI: "edge.example.org", Port: 8443, Host: "origin.example.org", Path: "/ws"}
	n, e := smartNode(parent, p)
	check(t, e)
	if n.CertMode != "file" || n.TLSType != "tls" || n.PrivateKey != "" || n.Host != p.Host || parent.PrivateKey != "primary" {
		t.Fatal("TLS override")
	}
	if err := (&Controller{config: &Config{}}).startSmart(n, "test"); err == nil {
		t.Fatal("accepted missing certificate config")
	}
	p.Kind, p.Security = "shadowsocks-http:secure", "none"
	n, e = smartNode(parent, p)
	check(t, e)
	if n.TLSType != "none" || !strings.Contains(string(n.Header), `"Host":["origin.example.org"]`) {
		t.Fatal("HTTP override")
	}
	_, e = InboundBuilder(&Config{}, n, "smart")
	check(t, e)
	parent.TLSType = "tls"
	p.Security = "reality"
	if _, e = smartNode(parent, p); e == nil {
		t.Fatal("missing REALITY credentials")
	}
	p.PrivateKey, p.Dest, p.ShortID = "child", "example.org:443", "aa"
	n, e = smartNode(parent, p)
	check(t, e)
	if n.PrivateKey != "child" || n.ServerNames[0] != p.SNI || n.ShortIds[0] != "aa" {
		t.Fatal("REALITY override")
	}
	p.Kind = "vless-ws:secure"
	if _, e = smartNode(parent, p); e == nil {
		t.Fatal("accepted WS REALITY")
	}
}
