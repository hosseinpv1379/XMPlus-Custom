package cmd

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/XMPlusDev/XMPlus/manager"
	"github.com/spf13/viper"
)

func TestSetupInputs(t *testing.T) {
	for _, bad := range []string{"http://example.org", "https://bad@host", "https://example.org/path", "https://host?key=test"} {
		if _, e := newSetup(bad, "4", strings.Repeat("3", 64)); e == nil {
			t.Fatal(bad)
		}
	}
	if _, e := newSetup("https://example.org", "../4", strings.Repeat("3", 64)); e == nil {
		t.Fatal("id")
	}
}
func TestSetup(t *testing.T) {
	for _, scenario := range []string{"success", "busy", "existing", "rollback", "missing", "mismatch"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			l, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			port := l.Addr().(*net.TCPAddr).Port
			if scenario == "busy" {
				defer l.Close()
			} else {
				l.Close()
			}
			token := strings.Repeat("a", 64)
			session := strings.Repeat("b", 64)
			var events []string
			var public string
			key, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			saved := "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(key.Bytes())
			expected := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				action := strings.TrimPrefix(r.URL.Path, "/api/install/7/")
				events = append(events, action)
				want := session
				if action == "claim" {
					want = token
				}
				if r.Header.Get("X-XM-Install") != want || r.URL.RawQuery != "" {
					t.Error("wrong credential")
				}
				var payload map[string]string
				json.NewDecoder(r.Body).Decode(&payload)
				if action == "claim" {
					if payload["keyVersion"] != "1" {
						t.Error("missing version")
					}
					secret := saved
					if scenario == "missing" {
						secret = ""
					}
					if scenario == "mismatch" {
						secret = "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("X", 32)))
					}
					json.NewEncoder(w).Encode(ticket{Public: expected, Decryption: secret, Node: 7, Session: session, IP: "127.0.0.1", Port: fmt.Sprint(port), Network: "tcp", Encrypt: true})
					return
				}
				if action == "apply" {
					public = payload["public"]
					if len(payload) != 3 || !validToken(payload["routing"]) || !validToken(strings.TrimPrefix(payload["api"], "xm3_")) {
						t.Error("bad registration")
					}
				}
				if action == "fail" && scenario == "busy" && payload["reason"] != fmt.Sprintf("port_busy:tcp:%d", port) {
					t.Error(payload)
				}
				fmt.Fprint(w, `{"node":7}`)
			}))
			defer server.Close()
			s, e := newSetup(server.URL, "7", token)
			if e != nil {
				t.Fatal(e)
			}
			s.dir = filepath.Join(dir, "7")
			s.client = server.Client()
			s.units = dir
			s.binDir = dir
			s.executable = filepath.Join(dir, "source")
			os.WriteFile(s.executable, []byte("mock"), 0700)
			s.ctl = func(args ...string) error {
				if args[0] == "cat" || scenario == "rollback" && args[0] == "enable" {
					return errors.New("mock")
				}
				return nil
			}
			cfg := filepath.Join(s.dir, "config.yml")
			if scenario == "existing" {
				os.Mkdir(s.dir, 0700)
				os.WriteFile(cfg, []byte("original"), 0600)
			}
			err = s.install()
			if scenario != "success" {
				if err == nil || events[len(events)-1] != "fail" {
					t.Fatal(events, err)
				}
				if scenario == "existing" {
					if b, _ := os.ReadFile(cfg); string(b) != "original" {
						t.Fatal("overwritten")
					}
				} else if _, err := os.Stat(s.dir); !os.IsNotExist(err) {
					t.Fatal("left directory")
				}
				for _, file := range []string{"XMPlus-7.service", "XMPlus-7"} {
					if _, err := os.Stat(filepath.Join(dir, file)); !os.IsNotExist(err) {
						t.Fatal(file)
					}
				}
				return
			}
			if err != nil || strings.Join(events, ",") != "claim,apply,done" {
				t.Fatal(err, events)
			}
			v := viper.New()
			v.SetConfigFile(cfg)
			var c manager.Config
			if v.ReadInConfig() != nil || v.Unmarshal(&c) != nil || c.NodesConfig[0].ApiConfig.NodeID != 7 {
				t.Fatal("invalid configuration")
			}
			secret := c.NodesConfig[0].ControllerConfig.VLESSDecryption
			if secret != saved || public != expected {
				t.Fatal("installer changed the managed pair")
			}
			raw, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(secret, "mlkem768x25519plus.native.600s."))
			if e != nil {
				t.Fatal(e)
			}
			priv, e := ecdh.X25519().NewPrivateKey(raw)
			if e != nil || public != "mlkem768x25519plus.native.0rtt."+base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()) {
				t.Fatal("bad pair")
			}
			if info, _ := os.Stat(cfg); info.Mode().Perm() != 0600 {
				t.Fatal("wrong permissions")
			}
		})
	}
}
