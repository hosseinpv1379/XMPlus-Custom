package xdispatcher

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

func TestModes(t *testing.T) {
	m := Monitor{latency: map[string]int{"a": 100, "b": 0, "c": 45}}
	p := &Pool{Tags: []string{"a", "b", "c"}}
	for _, tc := range []struct{ mode, want string }{{"fastest", "c"}, {"backup", "a"}, {"balanced", "a"}, {"balanced", "c"}} {
		p.Mode = tc.mode
		if got := m.choose(p); got != tc.want {
			t.Fatal(tc.mode, got)
		}
	}
	p.Mode = "backup"
	m.latency["a"] = 0
	if m.choose(p) != "c" {
		t.Fatal("failover")
	}
	m.latency["c"] = 0
	if m.choose(p) != "" {
		t.Fatal("all offline")
	}
	m.latency["a"] = 1
	if m.choose(p) != "a" {
		t.Fatal("recovery")
	}
}

type testExit struct {
	outbound.Handler
	tls *tls.Config
}

func (h testExit) Tag() string { return "test" }
func (h testExit) Dispatch(ctx context.Context, l *transport.Link) {
	conn := cnc.NewConnection(cnc.ConnectionInputMulti(l.Writer), cnc.ConnectionOutputMulti(l.Reader))
	defer conn.Close()
	if session.OutboundsFromContext(ctx)[0].Target.Port != 443 {
		return
	}
	s := tls.Server(conn, h.tls)
	if s.Handshake() != nil {
		return
	}
	buf := make([]byte, 4096)
	if n, _ := s.Read(buf); n > 0 {
		s.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
	}
}
func TestProbeThroughHandler(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !probe(ctx, testExit{tls: srv.TLS}, "example.com", srv.Client().Transport.(*http.Transport).TLSClientConfig) {
		t.Fatal("expected 204")
	}
}

func TestExitSamples(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "::1", "not an IP", "<html>"} {
		if publicIP(s) != "" {
			t.Fatal("invalid address accepted")
		}
	}
	if publicIP(" 1.1.1.1\n") != "1.1.1.1" || publicIP("2606:4700:4700::1111") == "" {
		t.Fatal("missing exit IP")
	}
	m := Monitor{last: time.Now(), wireguard: map[int]WGSample{2: {IP: "1.1.1.1", Handshake: 42}}}
	_, _, _, snapshot := m.Snapshot()
	delete(snapshot, 2)
	if m.wireguard[2].Handshake != 42 {
		t.Fatal("snapshot changed live data")
	}
}
