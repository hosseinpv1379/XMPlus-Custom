package manager

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/spf13/viper"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/proxy"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Exercise the actual YAML -> Manager -> API -> dynamically registered user path.
func TestPanelStartup(t *testing.T) {
	t.Run("direct", func(t *testing.T) { panelStartup(t, "direct-key") })
	t.Run("legacy", func(t *testing.T) { panelStartup(t, "dummy") })
	t.Run("scoped", func(t *testing.T) { panelStartup(t, "xm3_"+strings.Repeat("a", 64)) })
}
func panelStartup(t *testing.T, key string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	acked := make(chan string, 1)
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if (key == "direct-key" || key == "dummy") && r.URL.Query().Get("key") != key || key != "direct-key" && key != "dummy" && (r.Header.Get("X-XM-Node-Key") != key || r.URL.Query().Has("key")) {
			http.Error(w, "bad key", 403)
			return
		}
		switch r.URL.Path {
		case "/api/server/7":
			if key == "direct-key" {
				fmt.Fprintf(w, `{"server":{"type":"Vless","listeningport":"%d","listenip":"127.0.0.1","security":"none","networkSettings":{"transport":"tcp","encryption":"none"},"socketSettings":[],"securitySettings":[]},"rules":[]}`, port)
				return
			}
			fmt.Fprintf(w, `{"server":{"type":"Vless","listeningport":"%d","listenip":"127.0.0.1","security":"none","networkSettings":{"transport":"xhttp","mode":"auto","path":"/test","encryption":"mlkem768x25519plus.native.0rtt.%s"},"socketSettings":[],"securitySettings":[]},"rules":[]}`, port, enc(k.PublicKey().Bytes()))
		case "/api/routing/7":
			if r.Header.Get("X-XM-Token") != "isolated-secret" {
				t.Error("wrong node token")
				w.WriteHeader(403)
				return
			}
			if r.Header.Get("X-XM-Active") == "1" || r.Header.Get("X-XM-Rejected") == "1" {
				select {
				case acked <- r.Header.Get("X-XM-Active"):
				default:
				}
				w.WriteHeader(204)
				return
			}
			fmt.Fprint(w, `{"node":7,"revision":1,"policy":{"enabled":true,"outbounds":[{"protocol":"blackhole","tag":"block"},{"protocol":"freedom","tag":"direct"}],"routing":{"domainStrategy":"AsIs","rules":[{"network":"tcp,udp","outboundTag":"direct"}]}}}`)
		case "/api/subscriptions/7":
			fmt.Fprint(w, `{"subscriptions":[{"id":123,"uuid":"dc64f7e0-96ab-4743-8a26-98c05298a111","email":"service_id_123@xmplus.service","speedlimit":0,"iplimit":1,"ipcount":0}],"count":1}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()
	v := viper.New()
	v.SetConfigType("yaml")
	err = v.ReadConfig(strings.NewReader(fmt.Sprintf(`Log:
  Level: warning
Nodes:
  - ApiConfig:
      ApiHost: %s
      ApiKey: %s
      NodeID: 7
    ControllerConfig:
      VLESSDecryption: mlkem768x25519plus.native.600s.%s
      EnableFallback: false
      RoutingToken: isolated-secret
`, panel.URL, key, enc(k.Bytes()))))
	if err != nil {
		t.Fatal(err)
	}
	if key == "direct-key" {
		v = viper.New()
		v.SetConfigType("yaml")
		if err = v.ReadConfig(strings.NewReader(fmt.Sprintf("Nodes: [{ApiConfig: {ApiHost: '%s', ApiKey: '%s', NodeID: 7}}]", panel.URL, key))); err != nil {
			t.Fatal(err)
		}
	}
	var cfg Config
	if err = v.Unmarshal(&cfg); err != nil {
		t.Fatal(err)
	}
	m := New(&cfg)
	m.Start()
	defer m.Close()
	tag := fmt.Sprintf("Vless_%d_7", port)
	h, err := m.Server.GetFeature(inbound.ManagerType()).(inbound.Manager).GetHandler(t.Context(), tag)
	if err != nil {
		t.Fatal(err)
	}
	users := h.(proxy.GetInbound).GetInbound().(proxy.UserManager)
	if users.GetUsersCount(t.Context()) != 1 {
		t.Fatal("subscription not installed")
	}

	if key == "direct-key" {
		return
	}
	select {
	case got := <-acked:
		if got != "1" {
			t.Fatal("routing policy was rejected")
		}
	case <-time.After(22 * time.Second):
		t.Fatal("periodic routing acknowledgement missing")
	}
}
