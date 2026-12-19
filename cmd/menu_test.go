package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMenuInventory(t *testing.T) {
	home := t.TempDir()
	key := strings.Repeat("c", 64)
	for _, name := range []string{"11", "2", "3", "4", "5", "6.removed-abc", "certs"} {
		dir := filepath.Join(home, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		cfg := fmt.Sprintf(`{"Nodes":[{"ApiConfig":{"NodeID":%s,"ApiHost":"https://panel.test","ApiKey":"xm3_%s"}}]}`, name, key)
		if name == "4" {
			cfg = "bad"
		}
		if err := os.WriteFile(filepath.Join(dir, "config.yml"), []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		if name == "3" {
			continue
		}
		for _, marker := range []string{".shared", ".running", ".ready"} {
			if name == "5" && marker == ".running" {
				continue
			}
			if name == "11" && marker == ".ready" {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, marker), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Symlink(filepath.Join(home, "2"), filepath.Join(home, "8")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	nodes, err := showNodes(home, &out)
	if err != nil || len(nodes) != 5 || nodes[0].id != 2 || nodes[0].state != "Ready" || nodes[1].shared || nodes[2].shared || nodes[3].state != "Inactive" || nodes[4].state != "Starting" || strings.Contains(out.String(), key) {
		t.Fatal(err, out.String())
	}
	for _, id := range []string{"3", "4", "8", "../2", "99"} {
		if menuAction("2", nodes, func(string) string { return id }) == nil {
			t.Fatal("unexpected removal", id)
		}
	}
}

func TestMenuTicket(t *testing.T) {
	key := strings.Repeat("d", 64)
	host := "https://panel.test:443"
	text := `(set -eu; printf "%s\n" ` + key + ` | python3 -I "$f" ` + host + ` 12 auto)`
	id, mode, token, err := readTicket(text, host)
	if err != nil || id != "12" || mode != "auto" || token != key {
		t.Fatal(err)
	}
	for _, bad := range []string{text + "; echo x", strings.Replace(text, "auto", "remove", 1), strings.Replace(text, host, "https://other.test", 1), strings.Replace(text, "12 auto", "0 auto", 1), strings.Replace(text, key, "invalid", 1)} {
		if _, _, _, err := readTicket(bad, host); err == nil {
			t.Fatal("invalid command accepted")
		}
	}
}

func TestMenuLink(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "XMPlus")
	if linkMenu(bin) != nil || linkMenu(bin) != nil {
		t.Fatal("link must be idempotent")
	}
	other := t.TempDir()
	file := filepath.Join(other, "xmplus")
	if err := os.WriteFile(file, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if linkMenu(filepath.Join(other, "XMPlus")) == nil {
		t.Fatal("existing command replaced")
	}
	data, err := os.ReadFile(file)
	if err != nil || string(data) != "existing" {
		t.Fatal("lost file")
	}
}
