package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeSupervisor(t *testing.T) {
	home := t.TempDir()
	first, second := fakeNode(t, home, "1"), fakeNode(t, home, "2")
	exe := filepath.Join(home, "fixture")
	if err := os.WriteFile(exe, []byte(`#!/bin/sh
set -eu
test "$XMPLUS_SHARED" = 1
test "$XMPLUS_PANEL_KEY" = panel-test-key
test "$XMPLUS_ORIGIN" = https://panel.test
test -z "$NOTIFY_SOCKET"
test "$2" = "$PWD/config.yml"
echo $$ > .ready
exec sleep 60
`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NOTIFY_SOCKET", "")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- supervise(ctx, home, exe) }()
	ready := func(dir, except string) string {
		t.Helper()
		for range 100 {
			data, _ := os.ReadFile(filepath.Join(dir, ".ready"))
			if len(data) > 0 && string(data) != except {
				return string(data)
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatal("worker failed to start", dir)
		return ""
	}
	a, b := ready(first, ""), ready(second, "")
	if err := supervise(ctx, home, exe); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatal("duplicate supervisor", err)
	}
	if err := controlWorker(second, "restart"); err != nil {
		t.Fatal(err)
	}
	ready(second, b)
	if err := controlWorker(second, "stop"); err != nil {
		t.Fatal(err)
	}
	if regular(second+"/.running") || regular(second+"/.ready") || ready(first, "") != a {
		t.Fatal("worker isolation failed")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if regular(first+"/.running") || regular(first+"/.ready") {
		t.Fatal("stale worker state")
	}
}

func TestVerifyPanel(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/api/server/12" || r.Header.Get("X-XM-Panel-Key") != "valid" {
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, `{"server":{}}`)
	}))
	defer server.Close()
	s, err := panelSetup(server.URL, "12")
	if err != nil {
		t.Fatal(err)
	}
	s.client = server.Client()
	if s.verifyPanel("valid") != nil || s.verifyPanel("invalid") == nil {
		t.Fatal("panel verification")
	}
}
