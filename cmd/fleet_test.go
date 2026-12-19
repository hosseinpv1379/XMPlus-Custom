package cmd

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostIdentity(t *testing.T) {
	dir := t.TempDir()
	a, e := hostIdentity(dir, "a")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := hostIdentity(dir, "b")
	c, _ := hostIdentity(dir, "a")
	if !validToken(a) || a == b || a != c {
		t.Fatal("host binding")
	}
}
func TestFleet(t *testing.T) {
	dir := t.TempDir()
	key := "xm3_" + strings.Repeat("a", 64)
	job := fleetJob{Node: 1, Target: 2, Job: strings.Repeat("b", 64), Operation: "add", Token: strings.Repeat("c", 64)}
	var childKey, result string
	reject := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		switch r.URL.Path {
		case "/api/vless/1":
			if in["action"] != "fleet" || r.Header.Get("X-XM-Node-Key") != key {
				t.Error("wrong credentials")
			}
			if in["job"] != "" {
				result = in["result"]
			}
			json.NewEncoder(w).Encode(job)
		case "/api/install/2/claim":
			json.NewEncoder(w).Encode(ticket{Node: 2, Session: strings.Repeat("e", 64), IP: "127.0.0.1", Port: "32178", Network: "tcp"})
		case "/api/install/2/apply":
			childKey = in["api"]
			fmt.Fprint(w, `{"node":2}`)
		case "/api/install/2/done":
			fmt.Fprint(w, `{"node":2}`)
		case "/api/install/2/remove":
			if childKey == "" || in["api"] != childKey {
				t.Error("wrong node")
			}
			if reject {
				w.WriteHeader(403)
				return
			}
			fmt.Fprint(w, `{"node":2}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer server.Close()
	s, _ := newSetup(server.URL, "1", job.Token)
	s.client = server.Client()
	s.dir = dir + "/1"
	s.units = dir
	s.binDir = dir
	s.executable = dir + "/source"
	if e := os.WriteFile(s.executable, []byte("mock"), 0700); e != nil {
		t.Fatal(e)
	}
	calls := 0
	s.ctl = func(args ...string) error {
		calls++
		if args[0] == "cat" {
			return errors.New("missing")
		}
		return nil
	}
	run := func(want string) {
		t.Helper()
		result = ""
		s.fleetTick("host", key)
		if result != want {
			t.Fatalf("expected %q, got %q", want, result)
		}
	}
	run("done")
	cfg := filepath.Join(dir, "2", "config.yml")
	before, e := os.ReadFile(cfg)
	if e != nil {
		t.Fatal(e)
	}
	job.Operation = "remove"
	calls = 0
	job.Target = 1
	run("")
	job.Target = 2
	run("failed")
	if calls != 0 {
		t.Fatal("unverified service modified")
	}
	job.Token = fmt.Sprintf("%x", sha256.Sum256([]byte(childKey)))
	reject = true
	run("failed")
	after, e := os.ReadFile(cfg)
	if e != nil || string(before) != string(after) {
		t.Fatal("rollback failed")
	}
	reject = false
	run("done")
	if _, e = os.Stat(cfg); !os.IsNotExist(e) {
		t.Fatal("still installed")
	}
	files, _ := filepath.Glob(dir + "/2.removed-*/config.yml")
	if len(files) != 1 {
		t.Fatal("missing backup")
	}
}
