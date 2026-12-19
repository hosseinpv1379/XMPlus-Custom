package cmd

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type enrollmentTransport func(*http.Request) (*http.Response, error)

func (f enrollmentTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEnroll(t *testing.T) {
	s, e := panelSetup("https://panel.test", "12")
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []int{12, 13} {
		s.client.Transport = enrollmentTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method != "POST" || r.URL.String() != "https://panel.test/api/enroll/12" || r.Header.Get("X-XM-Panel-Key") != "test-key" {
				t.Fatal("invalid request")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"node":%d,"token":"%s"}`, id, strings.Repeat("c", 64))))}, nil
		})
		_, err := s.enrollment("test-key")
		if (err == nil) != (id == 12) {
			t.Fatal(id, err)
		}
	}
}

func TestAssets(t *testing.T) {
	home := t.TempDir()
	downloads := 0
	download := func(dir string) error {
		downloads++
		for _, name := range []string{"geoip.dat", "geosite.dat", ".geo-version"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600); err != nil {
				return err
			}
		}
		return nil
	}
	if e := installDefaults(home, download); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"config.yml.example", "dns.json", "inbound.json", "outbound.json", "route.json", "rulelist"} {
		if !regular(filepath.Join(home, name)) {
			t.Fatal(name)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "rulelist"), []byte("custom"), 0600); err != nil {
		t.Fatal(err)
	}
	if e := installDefaults(home, download); e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(filepath.Join(home, "rulelist"))
	if downloads != 1 || string(data) != "custom" {
		t.Fatal("overwrote installed files")
	}
	dir := filepath.Join(home, "12")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := seedGeo(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"geoip.dat", "geosite.dat", ".geo-version"} {
		a, e := os.Stat(filepath.Join(home, name))
		if e != nil {
			t.Fatal(e)
		}
		b, e := os.Stat(filepath.Join(dir, name))
		if e != nil || !os.SameFile(a, b) {
			t.Fatal(name)
		}
	}

	// Simulate the atomic per-node update used by geoStage.apply.
	sibling := filepath.Join(home, "13")
	if err := os.Mkdir(sibling, 0700); err != nil {
		t.Fatal(err)
	}
	if err := seedGeo(sibling); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"geoip.dat", "geosite.dat", ".geo-version"} {
		next := filepath.Join(dir, "next")
		if err := os.WriteFile(next, []byte("updated"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		for _, other := range []string{home, sibling} {
			data, err := os.ReadFile(filepath.Join(other, name))
			if err != nil || string(data) != "fixture" {
				t.Fatal("geodata crossed node boundary", name)
			}
		}
	}
}
