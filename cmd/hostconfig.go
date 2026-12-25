package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/XMPlusDev/XMPlus/api"

	"github.com/XMPlusDev/XMPlus/files"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

const configHeader = "# XMPlus managed host. Edit settings here, then restart the affected nodes."

var badHostConfig = errors.New("check /etc/XMPlus/config.yml and managed node IDs; existing settings were preserved")

type panelSettings struct{ Origin, Key string }

func readPanel(home string) (panelSettings, error) {
	var panel panelSettings
	path := filepath.Join(home, ".panel.json")
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return panel, badHostConfig
	}
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, &panel) != nil || panel.Key == "" || strings.IndexFunc(panel.Key, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return panelSettings{}, badHostConfig
	}
	if _, e := panelSetup(panel.Origin, "1"); e != nil {
		return panelSettings{}, badHostConfig
	}
	return panel, nil
}

func init() {
	rootCmd.AddCommand(&cobra.Command{Use: "config-sync", Short: "Initialize the shared YAML and import registered nodes", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error {
		if os.Geteuid() != 0 {
			return errors.New("run as root")
		}
		return syncHost(nodeHome)
	}})
}

func field(obj *yaml.Node, name string) *yaml.Node {
	if obj == nil || obj.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(obj.Content); i += 2 {
		if obj.Content[i].Value == name {
			return obj.Content[i+1]
		}
	}
	return nil
}

func parseHost(raw []byte) (*yaml.Node, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var extra yaml.Node
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || dec.Decode(&extra) != io.EOF {
		return nil, badHostConfig
	}
	root := doc.Content[0]
	var check map[string]any
	if root.Decode(&check) != nil || field(root, "Log") == nil || field(root, "Log").Kind != yaml.MappingNode {
		return nil, badHostConfig
	}
	list := field(root, "Nodes")
	if list == nil || list.Kind != yaml.SequenceNode {
		return nil, badHostConfig
	}
	return root, nil
}

func hostTemplate() ([]byte, error) {
	raw, err := files.Defaults.ReadFile("config.yml")
	if err != nil {
		return nil, err
	}
	sample, _, _ := strings.Cut(string(raw), "\n#  -")
	// The editable YAML contains the official settings. Runtime-only credentials
	// stay in the individual worker's private registration file.
	lines := []string{configHeader}
	for _, line := range strings.Split(sample, "\n") {
		key := strings.TrimSpace(line)
		if strings.HasPrefix(key, "VLESSDecryption:") || strings.HasPrefix(key, "RoutingToken:") {
			continue
		}
		lines = append(lines, strings.Replace(line, "RedisPassword: YOUR PASSWORD", "RedisPassword: \"\"", 1))
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func overlay(dst, src *yaml.Node) {
	for i := 0; i < len(src.Content); i += 2 {
		k, v := src.Content[i], src.Content[i+1]
		existing := field(dst, k.Value)
		if existing == nil {
			dst.Content = append(dst.Content, k, v)
			continue
		}
		if existing.Kind == yaml.MappingNode && v.Kind == yaml.MappingNode {
			overlay(existing, v)
			continue
		}
		v.LineComment = existing.LineComment
		*existing = *v
	}
}

func registration(dir string) (map[string]any, error) {
	path := filepath.Join(dir, "config.yml")
	if !regular(path) {
		return nil, badHostConfig
	}
	raw, e := os.ReadFile(path)
	var doc struct{ Nodes []map[string]any }
	if e != nil || json.Unmarshal(raw, &doc) != nil || len(doc.Nodes) != 1 {
		return nil, badHostConfig
	}
	n := doc.Nodes[0]
	a, _ := n["ApiConfig"].(map[string]any)
	c, _ := n["ControllerConfig"].(map[string]any)
	key, _ := a["ApiKey"].(string)
	if ref, ok := a["RegistrationID"].(string); ok {
		if key != "" || !api.Reference(ref) {
			return nil, badHostConfig
		}
		key = ref
	}
	host, _ := a["ApiHost"].(string)
	id := filepath.Base(dir)
	if _, err := newSetup(host, id, strings.TrimPrefix(strings.TrimPrefix(key, "ref_"), "xm3_")); err != nil || !api.Managed(key) || fmt.Sprint(a["NodeID"]) != id || c == nil {
		return nil, badHostConfig
	}
	a["RegistrationID"] = "ref_" + api.Binding(key)
	delete(a, "ApiKey")
	return n, nil
}

func importEntry(template []byte, node map[string]any) (*yaml.Node, error) {
	root, e := parseHost(template)
	if e != nil {
		return nil, e
	}
	samples := field(root, "Nodes").Content
	if len(samples) != 1 {
		return nil, badHostConfig
	}
	entry := samples[0]
	c := node["ControllerConfig"].(map[string]any)
	delete(node["ApiConfig"].(map[string]any), "RegistrationID")
	delete(c, "RoutingToken")
	delete(c, "VLESSDecryption")
	var incoming yaml.Node
	if incoming.Encode(node) != nil {
		return nil, badHostConfig
	}
	overlay(entry, &incoming)
	return entry, nil
}

func writeHost(path string, root *yaml.Node) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if enc.Encode(root) != nil || enc.Close() != nil {
		return badHostConfig
	}
	if _, err := parseHost(buf.Bytes()); err != nil {
		return err
	}
	return writePrivate(path, buf.Bytes())
}

func writePrivate(path string, data []byte) error {
	tmp, e := os.CreateTemp(filepath.Dir(path), ".config-*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(data)
	if e == nil {
		e = tmp.Sync()
	}
	if err := tmp.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	return os.Rename(tmp.Name(), path)
}

// Reconcile additions and confirmed removals under a separate lock. A stopped
// worker still owns its directory, even while its .shared marker is absent.
func syncHost(home string) error {
	lock, e := os.OpenFile(filepath.Join(home, ".config.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		return e
	}
	template, e := hostTemplate()
	if e != nil {
		return e
	}
	path := filepath.Join(home, "config.yml")
	st, e := os.Lstat(path)
	fresh := os.IsNotExist(e)
	var raw []byte
	if fresh {
		raw = template
	} else {
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return badHostConfig
		}
		raw, e = os.ReadFile(path)
		if e != nil || !bytes.HasPrefix(raw, []byte(configHeader)) {
			return badHostConfig
		}
	}
	root, e := parseHost(raw)
	if e != nil {
		return e
	}
	list := field(root, "Nodes")
	if fresh {
		list.Content = nil
	}
	entries := map[string]bool{}
	changed := fresh
	kept := []*yaml.Node{}
	for _, entry := range list.Content {
		id := field(field(entry, "ApiConfig"), "NodeID")
		if id == nil || entries[id.Value] {
			return badHostConfig
		}
		if _, e := nodeNumber(id.Value); e != nil {
			return badHostConfig
		}
		dir := filepath.Join(home, id.Value)
		info, e := os.Lstat(dir)
		// The YAML decoder can move an item comment onto its first mapping key.
		marker := "# Managed node " + id.Value
		owned := entry.HeadComment == marker || (len(entry.Content) > 0 && entry.Content[0].HeadComment == marker)
		if os.IsNotExist(e) && owned {
			changed = true
			continue
		}
		if e != nil && !os.IsNotExist(e) || e == nil && !info.IsDir() {
			return badHostConfig
		}
		entries[id.Value] = true
		kept = append(kept, entry)
	}
	list.Content = kept
	nodes, e := readNodes(home, false)
	if e != nil {
		return e
	}
	for _, n := range nodes {
		if !n.shared {
			continue
		}
		id := strconv.Itoa(n.id)
		if entries[id] {
			continue
		}
		value, e := registration(filepath.Join(home, id))
		if e != nil {
			return e
		}
		entry, e := importEntry(template, value)
		if e != nil {
			return e
		}
		entry.HeadComment = "# Managed node " + id
		list.Content = append(list.Content, entry)
		changed = true
	}
	// Migrate old per-node API fields and propagate a verified panel key change.
	// Only copy the key to entries bound to the configured HTTPS origin.
	if len(list.Content) > 0 {
		panel, err := readPanel(home)
		if err != nil {
			return err
		}
		for _, entry := range list.Content {
			a := field(entry, "ApiConfig")
			host, key := field(a, "ApiHost"), field(a, "ApiKey")
			if host == nil || host.Value != panel.Origin || key == nil || key.Kind != yaml.ScalarNode {
				return badHostConfig
			}
			if key.Value != panel.Key || key.Style != yaml.DoubleQuotedStyle || key.Tag != "!!str" {
				*key = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: panel.Key}
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	// Avoid replacing an administrator's concurrent edit.
	if fresh {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return badHostConfig
		}
	} else if latest, err := os.ReadFile(path); err != nil || !bytes.Equal(latest, raw) {
		return badHostConfig
	}
	list.Style = 0
	return writeHost(path, root)
}

// Each worker reads the shared settings once at startup and runs only its own
// node. Changes to other entries must not restart this worker.
func workerConfig(dir string) (*viper.Viper, error) {
	home := filepath.Dir(dir)
	if err := syncHost(home); err != nil {
		return nil, err
	}
	private, e := registration(dir)
	if e != nil {
		return nil, e
	}
	raw, e := os.ReadFile(filepath.Join(home, "config.yml"))
	if e != nil {
		return nil, e
	}
	root, e := parseHost(raw)
	if e != nil {
		return nil, e
	}
	list := field(root, "Nodes")
	for _, entry := range list.Content {
		a := field(entry, "ApiConfig")
		id := field(a, "NodeID")
		if id == nil || id.Value != filepath.Base(dir) {
			continue
		}
		panel, err := readPanel(home)
		host, key := field(a, "ApiHost"), field(a, "ApiKey")
		registrationAPI := private["ApiConfig"].(map[string]any)
		if err != nil || host == nil || host.Value != panel.Origin || host.Value != registrationAPI["ApiHost"] || key == nil || key.Value != panel.Key {
			return nil, badHostConfig
		}
		// Keep internal lifecycle authorization out of the editable YAML.
		var credentials yaml.Node
		if credentials.Encode(map[string]any{"ManagementToken": registrationAPI["RegistrationID"]}) != nil {
			return nil, badHostConfig
		}
		overlay(a, &credentials)
		c := field(entry, "ControllerConfig")
		if c == nil || c.Kind != yaml.MappingNode {
			return nil, badHostConfig
		}
		local := private["ControllerConfig"].(map[string]any)
		var internal yaml.Node
		if internal.Encode(map[string]any{"RoutingToken": "", "VLESSDecryption": local["VLESSDecryption"]}) != nil {
			return nil, badHostConfig
		}
		overlay(c, &internal)
		list.Content = []*yaml.Node{entry}
		data, e := yaml.Marshal(root)
		if e != nil {
			return nil, badHostConfig
		}
		v := viper.New()
		v.SetConfigType("yaml")
		if v.ReadConfig(bytes.NewReader(data)) != nil {
			return nil, badHostConfig
		}
		return v, nil
	}
	return nil, badHostConfig
}
