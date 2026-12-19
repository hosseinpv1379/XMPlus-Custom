package controller

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/XMPlusDev/XMPlus/api/xmplus"
	dispatcher "github.com/XMPlusDev/XMPlus/app/xdispatcher"
	_ "github.com/XMPlusDev/XMPlus/cmd/distro/all"
	"github.com/xtls/xray-core/app/proxyman"
	xstats "github.com/xtls/xray-core/app/stats"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func instance(t *testing.T, in *core.InboundHandlerConfig, out *core.OutboundHandlerConfig) *core.Instance {
	t.Helper()
	cfg := &core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})}, Outbound: []*core.OutboundHandlerConfig{out}}
	if in != nil {
		pol, err := (&conf.PolicyConfig{Levels: map[uint32]*conf.Policy{0: {StatsUserUplink: true, StatsUserDownlink: true}}}).Build()
		check(t, err)
		cfg.App = append(cfg.App, serial.ToTypedMessage(&xstats.Config{}), serial.ToTypedMessage(pol))
		cfg.Inbound = []*core.InboundHandlerConfig{in}
	}
	s, err := core.New(cfg)
	check(t, err)
	t.Cleanup(func() { s.Close() })
	check(t, s.Start())
	return s
}

func TestPanelRoundTrip(t *testing.T) {
	for _, test := range []struct{ transport, mode, auth string }{
		{"tcp", "", "none"}, {"tcp", "", "x25519"}, {"xhttp", "auto", "mlkem"}, {"splithttp", "auto", "none"}, {"xhttp", "packet-up", "x25519"}, {"xhttp", "stream-up", "mlkem"}, {"xhttp", "stream-one", "x25519"},
	} {
		t.Run(test.transport+"-"+test.mode+"-"+test.auth, func(t *testing.T) {
			cfg := &Config{}
			enc := "none"
			if test.auth != "none" {
				var priv, pub []byte
				if test.auth == "mlkem" {
					k, err := mlkem.GenerateKey768()
					check(t, err)
					priv, pub = k.Bytes(), k.EncapsulationKey().Bytes()
				} else {
					k, err := ecdh.X25519().GenerateKey(rand.Reader)
					check(t, err)
					priv, pub = k.Bytes(), k.PublicKey().Bytes()
				}
				cfg.VLESSDecryption = "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(priv)
				enc = "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(pub)
			}
			target, err := net.Listen("tcp", "127.0.0.1:0")
			check(t, err)
			defer target.Close()
			go func() {
				c, e := target.Accept()
				if e == nil {
					defer c.Close()
					io.Copy(c, c)
				}
			}()
			l, err := net.Listen("tcp", "127.0.0.1:0")
			check(t, err)
			port := l.Addr().(*net.TCPAddr).Port
			l.Close()
			settings := fmt.Sprintf(`{"transport":%q,"mode":%q,"path":"/test","host":"test.example","noSSEHeader":true,"noGRPCHeader":true,"encryption":%q,"extra":{"noSSEHeader":true,"noGRPCHeader":true,"xmux":{"maxConcurrency":"2-4"},"xPaddingBytes":"80-160"}}`, test.transport, test.mode, enc)
			if test.transport == "tcp" {
				settings = fmt.Sprintf(`{"transport":"tcp","encryption":%q}`, enc)
			}
			panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/server/7" || r.URL.Query().Get("key") != "test" {
					http.Error(w, "bad request", 403)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"server":{"type":"Vless","listeningport":"%d","listenip":"127.0.0.1","networkSettings":%s,"socketSettings":[],"securitySettings":[],"relayid":8},"relay":true,"relay_server":{"type":"Vless","serverid":8,"address":"127.0.0.1","listeningport":%d,"networkSettings":%s},"rules":[]}`, port, settings, port, settings)
			}))
			defer panel.Close()
			client := xmplus.New(&api.Config{NodeID: 7, APIHost: panel.URL, Key: "test"})
			n, err := client.GetNodeInfo()
			check(t, err)
			relay, err := client.GetRelayNodeInfo()
			check(t, err)
			if n.Mode != test.mode || relay.Mode != test.mode || test.mode != "" && (!n.NoSSEHeader || !relay.NoGRPCHeader) {
				t.Fatal("panel settings lost")
			}
			in, err := InboundBuilder(cfg, n, "in")
			check(t, err)
			direct, err := OutboundBuilder(cfg, n, "direct")
			check(t, err)
			// Only the test instance may connect to the local echo listener.
			local, err := (&conf.FreedomConfig{FinalRules: []*conf.FreedomFinalRuleConfig{{Action: "allow", IP: &conf.StringList{"127.0.0.1/32"}}}}).Build()
			check(t, err)
			direct.ProxySettings = serial.ToTypedMessage(local)
			server := instance(t, in, direct)
			ctl := &Controller{ibm: server.GetFeature(inbound.ManagerType()).(inbound.Manager), Tag: "in"}
			users := []api.SubscriptionInfo{{UID: 1, Email: "test@example.org", UUID: "dc64f7e0-96ab-4743-8a26-98c05298a111"}}
			check(t, ctl.addInboundSubscriptions(ctl.buildVlessUser(&users, ""), "in"))
			out, err := OutboundRelayBuilder(relay, "relay", &users[0], "")
			check(t, err)
			s := instance(t, nil, out)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			conn, err := core.Dial(ctx, s, xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), xnet.Port(target.Addr().(*net.TCPAddr).Port)))
			check(t, err)
			defer conn.Close()
			done := make(chan error, 1)
			go func() {
				_, e := conn.Write([]byte("xmplus"))
				if e == nil {
					b := make([]byte, 6)
					_, e = io.ReadFull(conn, b)
					if e == nil && string(b) != "xmplus" {
						e = fmt.Errorf("payload mismatch")
					}
				}
				done <- e
			}()
			select {
			case err := <-done:
				check(t, err)
				ctl.stm = server.GetFeature(stats.ManagerType()).(stats.Manager)
				up, down, _, _ := ctl.getTraffic(ctl.buildUserTag(&users[0]))
				if up != 6 || down != 6 {
					t.Fatalf("unexpected traffic counters %d / %d", up, down)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestInvalidUpdate(t *testing.T) {
	n := &api.NodeInfo{NodeType: "Vless", Port: "443", Transport: "xhttp", XHTTP: []byte(`{"mode":"unsupported"}`)}
	if validateUpdate(&Config{}, n) == nil {
		t.Fatal("invalid mode accepted")
	}
	n.XHTTP = []byte(`{"mode":"auto"}`)
	n.Encryption = "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if validateUpdate(&Config{}, n) == nil {
		t.Fatal("missing node key accepted")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(t, err)
	c := &Config{VLESSDecryption: "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(key.Bytes())}
	if validateUpdate(c, n) == nil {
		t.Fatal("mismatched public key accepted")
	}
	n.Encryption = "mlkem768x25519plus.native.1rtt." + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	check(t, validateUpdate(c, n))
}

func TestClientExtra(t *testing.T) {
	raw := []byte(`{"transport":"xhttp","mode":"auto","extra":{"xPaddingBytes":"80-160"},"clientExtra":{"xmux":{"maxConcurrency":"2-4"},"downloadSettings":{"address":"test.example","port":443,"network":"xhttp","xhttpSettings":{"path":"/download"}}}}`)
	x, err := xhttpConfig(raw, true)
	check(t, err)
	built, err := x.Build()
	check(t, err)
	v := built.(*splithttp.Config)
	if v.DownloadSettings == nil || v.Xmux.MaxConcurrency.From != 2 {
		t.Fatal("missing XHTTP client options")
	}
	x, err = xhttpConfig(raw, false)
	check(t, err)
	built, err = x.Build()
	check(t, err)
	v = built.(*splithttp.Config)
	if v.DownloadSettings != nil || v.XPaddingBytes.To != 160 {
		t.Fatal("invalid server extra")
	}
}
