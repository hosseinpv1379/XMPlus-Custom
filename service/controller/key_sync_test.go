package controller

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/XMPlusDev/XMPlus/api"
	"github.com/xtls/xray-core/features/inbound"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestLiveKeys(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	n := &api.NodeInfo{NodeID: 7, NodeType: "Vless", ListenIP: "127.0.0.1", Port: fmt.Sprint(listener.Addr().(*net.TCPAddr).Port), Transport: "tcp", Encryption: "none"}
	listener.Close()
	cfg := &Config{VLESSDecryption: "none"}
	in, err := InboundBuilder(cfg, n, "in")
	check(t, err)
	out, err := OutboundBuilder(cfg, n, "direct")
	check(t, err)
	srv := instance(t, in, out)
	users := []api.SubscriptionInfo{{UID: 1, Email: "test@example.org", UUID: "dc64f7e0-96ab-4743-8a26-98c05298a111"}}
	c := &Controller{server: srv, ibm: srv.GetFeature(inbound.ManagerType()).(inbound.Manager), Tag: "in", config: cfg, nodeInfo: n, subscriptionList: &users}
	check(t, c.addNewSubscription(&users, n))
	key := "xm3_" + strings.Repeat("a", 64)
	var plan keyPlan
	var result string
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-XM-Node-Key") != key || r.URL.Path != "/api/vless/7" || r.URL.RawQuery != "" {
			t.Error("wrong credential")
		}
		var payload map[string]string
		json.NewDecoder(r.Body).Decode(&payload)
		if payload["action"] != "pull" {
			result = payload["action"]
			if payload["job"] != "task" {
				t.Error("wrong job")
			}
		}
		json.NewEncoder(w).Encode(plan)
	}))
	defer panel.Close()
	saved := routeHTTP
	routeHTTP = panel.Client()
	defer func() { routeHTTP = saved }()
	c.clientInfo = api.ClientInfo{NodeID: 7, Key: key, APIHost: panel.URL}
	path := t.TempDir() + "/config.yml"
	check(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"Nodes":[{"ApiConfig":{"ApiKey":"%s","ApiHost":"%s","NodeID":7},"ControllerConfig":{"RoutingToken":"keep","VLESSDecryption":"none"}}]}`, key, panel.URL)), 0600))
	for _, step := range []string{"enable", "rotate", "retry", "invalid", "disable"} {
		if step != "retry" {
			plan = keyPlan{Node: 7, Action: "apply", Job: "task", Public: "none", Decryption: "none"}
			if cfg.VLESSDecryption != "none" {
				plan.CurrentHash = fmt.Sprintf("%x", sha256.Sum256([]byte(cfg.VLESSDecryption)))
			}
			if step != "disable" {
				k, err := ecdh.X25519().GenerateKey(rand.Reader)
				check(t, err)
				plan.Decryption = "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(k.Bytes())
				plan.Public = "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
				if step == "invalid" {
					plan.Public = "none"
				}
			}
		}
		result = ""
		old := cfg.VLESSDecryption
		if !c.syncKey(path) {
			t.Fatal(step)
		}
		if step == "invalid" {
			if result != "fail" || cfg.VLESSDecryption != old {
				t.Fatal(step)
			}
		} else if result != "done" || cfg.VLESSDecryption != plan.Decryption {
			t.Fatal(step, result)
		}
		raw, err := os.ReadFile(path)
		check(t, err)
		if !strings.Contains(string(raw), cfg.VLESSDecryption) || !strings.Contains(string(raw), "keep") {
			t.Fatal("persistence")
		}
	}
}
