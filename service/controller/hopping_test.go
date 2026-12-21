package controller

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
)

func TestHopSettings(t *testing.T) {
	o := api.SingOptions{Protocol: "hysteria2", Interval: 5, Ports: "443,9000-9003"}
	ports, e := listenerPorts(443, o)
	if e != nil || len(ports) != 5 || ports[4] != 9003 {
		t.Fatal(ports, e)
	}
	for _, bad := range []string{"0,1", "443,443", "65535-65536", "1-513", "2-1", "1,", "1-5,3"} {
		o.Ports = bad
		if _, e = listenerPorts(443, o); e == nil {
			t.Fatal(bad)
		}
	}
	for _, invalid := range []api.SingOptions{
		{Protocol: "hysteria", BBR: "standard"}, {BBR: "fast"}, {Interval: 4, Ports: "1-3"}, {Interval: 20, MaxInterval: 10, Ports: "10-20"},
		{QUIC: api.SingQUIC{Packet: 1199}}, {QUIC: api.SingQUIC{Keep: 40}}, {QUIC: api.SingQUIC{Stream: 32, Connection: 16}}, {Proxy: "https://example.org", Masquerade: "Hello"},
	} {
		if _, e = listenerPorts(443, invalid); e == nil {
			t.Fatal(invalid)
		}
	}
}

func TestHopReturnPort(t *testing.T) {
	h, e := listenHops("127.0.0.1", []int{0, 0})
	check(t, e)
	defer h.Close()
	client, e := net.ListenPacket("udp", "127.0.0.1:0")
	check(t, e)
	defer client.Close()
	check(t, client.SetDeadline(time.Now().Add(2*time.Second)))
	check(t, h.SetDeadline(time.Now().Add(2*time.Second)))
	for _, s := range h.(*hopListener).sockets {
		_, e = client.WriteTo([]byte("ping"), s.LocalAddr())
		check(t, e)
		b := make([]byte, 16)
		n, peer, e := h.ReadFrom(b)
		check(t, e)
		_, e = h.WriteTo(b[:n], peer)
		check(t, e)
		_, from, e := client.ReadFrom(b)
		check(t, e)
		if from.String() != s.LocalAddr().String() {
			t.Fatal("wrong return port")
		}
	}
}

func TestMasquerade(t *testing.T) {
	for _, raw := range []string{"file:///tmp/x", "http://127.0.0.1", "http://[::1]", "http://169.254.169.254", "https://user:pass@example.org", "https://example.org/?token=a"} {
		if _, _, e := masqueradeProxy(raw, true); e == nil {
			t.Fatal("accepted invalid target")
		}
	}
	if publicTarget(netip.MustParseAddr("::ffff:10.0.0.1")) {
		t.Fatal("private address accepted")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.org" || r.URL.Path != "/cover/page" || r.Header.Get("Hysteria-Auth") != "" || r.Header.Get("Cookie") != "" {
			t.Error("proxy leaked credentials or incorrect rewrite")
		}
		w.Header().Set("Set-Cookie", "private=1")
		w.Write([]byte("cover"))
	}))
	defer upstream.Close()
	proxy, tr, e := masqueradeProxy("http://example.org/cover", true)
	check(t, e)
	defer tr.CloseIdleConnections()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial("tcp", upstream.Listener.Addr().String())
	}
	req := httptest.NewRequest("GET", "https://node.example/page", nil)
	req.Header.Set("Hysteria-Auth", "demo")
	req.Header.Set("Cookie", "test=1")
	res := httptest.NewRecorder()
	proxy.ServeHTTP(res, req)
	if res.Body.String() != "cover" || res.Header().Get("Set-Cookie") != "" {
		t.Fatal(res.Code)
	}
}
