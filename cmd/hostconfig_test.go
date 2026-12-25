package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/XMPlusDev/XMPlus/manager"
)

func fakeNode(t *testing.T, home, id string) string {
	t.Helper()
	if !regular(filepath.Join(home, ".panel.json")) {
		if err := os.WriteFile(filepath.Join(home, ".panel.json"), []byte(`{"origin":"https://panel.test","key":"panel-test-key"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(home, id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := "xm3_" + strings.Repeat("a", 64)
	raw := fmt.Sprintf(`{"Log":{"Level":"warning"},"Nodes":[{"ApiConfig":{"ApiHost":"https://panel.test","ApiKey":%q,"NodeID":%s,"Timeout":30,"RuleListPath":"/etc/XMPlus/%s/rulelist"},"ControllerConfig":{"RoutingToken":"private-route","VLESSDecryption":"none","CertConfig":{"Email":"","CertFile":"test.crt","KeyFile":"test.key"},"IPLimit":{"Enable":false}}}]}`, key, id, id)
	for name, content := range map[string]string{"config.yml": raw, ".shared": ""} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestHostYAML(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config.yml")
	read := func() string {
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	sync := func() {
		if err := syncHost(home); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	if !strings.Contains(read(), "Nodes: []") || strings.Contains(read(), "xyz.com") {
		t.Fatal("sample activated")
	}
	dir := fakeNode(t, home, "27")
	sync()
	raw := read()
	if json.Valid([]byte(raw)) || strings.Contains(raw, "private-route") || strings.Contains(raw, "xyz.com") {
		t.Fatal("bad master file")
	}
	if st, e := os.Stat(path); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("unsafe permissions")
	}
	if err := os.WriteFile(path, []byte(strings.Replace(raw, "Timeout: 30", "Timeout: 47", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	second := fakeNode(t, home, "30")
	sync()
	snapshot := read()
	sync()
	if read() != snapshot {
		t.Fatal("unexpected rewrite")
	}
	for _, test := range []struct {
		path        string
		id, timeout int
	}{{dir, 27, 47}, {second, 30, 30}} {
		v, e := workerConfig(test.path)
		if e != nil {
			t.Fatal(e)
		}
		var c manager.Config
		if e = v.Unmarshal(&c); e != nil || len(c.NodesConfig) != 1 || c.ConnectionConfig == nil || c.ConnectionConfig.Handshake != 8 {
			t.Fatal("invalid global settings", e)
		}
		n := c.NodesConfig[0]
		if n.ApiConfig.NodeID != test.id || n.ApiConfig.Timeout != test.timeout || n.ControllerConfig.RoutingToken != "" || n.ControllerConfig.CertConfig.CertFile != "test.crt" || n.ControllerConfig.DNSStrategy != "AsIs" {
			t.Fatal("node selection or defaults", test.id, n.ApiConfig.Timeout)
		}
	}
	if err := os.Remove(filepath.Join(second, ".shared")); err != nil {
		t.Fatal(err)
	}
	sync()
	if snapshot != read() {
		t.Fatal("lost stopped node")
	}
	if err := os.Rename(second, second+".removed"); err != nil {
		t.Fatal(err)
	}
	sync()
	if strings.Contains(read(), "NodeID: 30") || !strings.Contains(read(), "Timeout: 47") {
		t.Fatal("failed to remove only the detached node")
	}
}

func TestKeepUnmanagedConfig(t *testing.T) {
	for _, raw := range []string{"Log: {}\nNodes: []", configHeader + "\nNodes: ["} {
		home := t.TempDir()
		path := filepath.Join(home, "config.yml")
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if syncHost(home) == nil {
			t.Fatal("accepted foreign or malformed file")
		}
		if got, e := os.ReadFile(path); e != nil || string(got) != raw {
			t.Fatal("file replaced")
		}
	}
}

func TestHostConcurrentImport(t *testing.T) {
	home := t.TempDir()
	a := fakeNode(t, home, "3")
	b := fakeNode(t, home, "9")
	done := make(chan error, 2)
	for _, dir := range []string{a, b} {
		go func() { _, e := workerConfig(dir); done <- e }()
	}
	for range 2 {
		if e := <-done; e != nil {
			t.Fatal(e)
		}
	}
	path := filepath.Join(home, "config.yml")
	raw, e := os.ReadFile(path)
	if e != nil || strings.Count(string(raw), "NodeID:") != 2 {
		t.Fatal("lost node")
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "https://panel.test", "https://other.invalid", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := workerConfig(a); e == nil {
		t.Fatal("unexpected panel accepted")
	}
}

func TestHostNoSymlink(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config.yml")
	if e := os.Symlink(filepath.Join(home, "elsewhere"), path); e != nil {
		t.Fatal(e)
	}
	if syncHost(home) == nil {
		t.Fatal("linked YAML accepted")
	}
}

func TestSharedAPIKey(t *testing.T) {
	home := t.TempDir()
	first := fakeNode(t, home, "31")
	second := fakeNode(t, home, "32")
	path := filepath.Join(home, "config.yml")
	sync := func() string {
		t.Helper()
		if err := syncHost(home); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	raw := sync()
	if strings.Contains(raw, "xm3_") || strings.Count(raw, "panel-test-key") != 2 {
		t.Fatal("different keys in shared YAML")
	}
	// Simulate a Custom 17 file and preserve an unrelated edit during migration.
	legacy := strings.ReplaceAll(raw, "panel-test-key", "xm3_"+strings.Repeat("a", 64))
	legacy = strings.Replace(legacy, "Timeout: 30", "Timeout: 47", 1)
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	if migrated := sync(); strings.Contains(migrated, "xm3_") || !strings.Contains(migrated, "Timeout: 47") {
		t.Fatal("migration failed")
	}
	if err := os.WriteFile(filepath.Join(home, ".panel.json"), []byte(`{"origin":"https://panel.test","key":"012345"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sync(), "panel-test-key") {
		t.Fatal("stale panel key")
	}
	for _, dir := range []string{first, second} {
		v, e := workerConfig(dir)
		if e != nil {
			t.Fatal(e)
		}
		var c manager.Config
		if e = v.Unmarshal(&c); e != nil {
			t.Fatal(e)
		}
		if c.NodesConfig[0].ApiConfig.Key != "012345" {
			t.Fatal("worker did not use the exact panel key")
		}
	}
	if err := os.Chmod(filepath.Join(home, ".panel.json"), 0644); err != nil {
		t.Fatal(err)
	}
	if syncHost(home) == nil {
		t.Fatal("public panel settings accepted")
	}
}

func TestThreeFieldConfig(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config.yml")
	raw := []byte("Nodes:\n  - ApiConfig:\n      ApiHost: https://panel.test\n      ApiKey: test-key\n      NodeID: 312\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".panel.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if useSupervisor(home) {
		t.Fatal("plain YAML requires manager")
	}
	prev := cfgFile
	defer func() { cfgFile = prev }()
	cfgFile = path
	v, err := getConfig()
	if err != nil {
		t.Fatal(err)
	}
	var cfg manager.Config
	if err = v.Unmarshal(&cfg); err != nil || len(cfg.NodesConfig) != 1 || cfg.NodesConfig[0].ApiConfig.NodeID != 312 || cfg.NodesConfig[0].ApiConfig.Key != "test-key" {
		t.Fatal("failed to read direct YAML", err)
	}
}
