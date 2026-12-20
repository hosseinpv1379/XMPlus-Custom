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
		if menuAction("3", nodes, func(prompt string) string {
			if prompt == "Node ID: " {
				return id
			}
			return "2"
		}) == nil {
			t.Fatal("unexpected removal", id)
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

func TestBatchAdd(t *testing.T) {
	var attempted []string
	add := func(id string) error {
		attempted = append(attempted, id)
		if id == "13" {
			return fmt.Errorf("busy")
		}
		return nil
	}
	if addNodes([]string{"12,13,12", "0 01 ../9 2147483648 18"}, add) == nil || strings.Join(attempted, ",") != "12,13,18" {
		t.Fatal(attempted)
	}
	if addNodes([]string{" , "}, add) == nil {
		t.Fatal("empty list accepted")
	}
	if addNodes([]string{"19, 20"}, add) != nil {
		t.Fatal("valid list rejected")
	}
}
