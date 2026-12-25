package controller

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/XMPlusDev/XMPlus/api"
)

type keyPlan struct {
	Node                                         int
	Job, Action, Public, Decryption, CurrentHash string
}

func keyValue(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func (c *Controller) keyRequest(action, job, secret string) (keyPlan, error) {
	var plan keyPlan
	invalid := errors.New("key sync unavailable")
	info := c.clientInfo
	if !strings.HasPrefix(info.APIHost, "https://") || !api.Managed(info.Key) {
		return plan, invalid
	}
	body, _ := json.Marshal(map[string]string{"action": action, "job": job, "decryption": secret})
	req, err := http.NewRequest("POST", fmt.Sprintf("%s/api/vless/%d", strings.TrimRight(info.APIHost, "/"), info.NodeID), bytes.NewReader(body))
	if err != nil {
		return plan, invalid
	}
	api.ManagementHeaders(req, info.Key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	res, err := routeHTTP.Do(req)
	if err != nil {
		return plan, invalid
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&plan) != nil || plan.Node != info.NodeID {
		return keyPlan{}, invalid
	}
	return plan, nil
}

// Only the installer-owned single-node JSON configuration is eligible.
func (c *Controller) keyPath() string {
	if c.nodeInfo.NodeType != "Vless" || !api.Managed(c.clientInfo.Key) {
		return ""
	}
	dir := fmt.Sprintf("/etc/XMPlus/%d", c.clientInfo.NodeID)
	wd, _ := os.Getwd()
	if wd != dir {
		return ""
	}
	return filepath.Join(dir, "config.yml")
}

func prepareKeyFile(path string, info api.ClientInfo, old, next string) (string, error) {
	invalid := errors.New("unexpected node configuration")
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() {
		return "", invalid
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", invalid
	}
	var cfg struct {
		Nodes []struct {
			ApiConfig struct {
				ApiHost, ApiKey, RegistrationID string
				NodeID                          int
			}
			ControllerConfig struct{ VLESSDecryption string }
		}
	}
	if json.Unmarshal(raw, &cfg) != nil || len(cfg.Nodes) != 1 {
		return "", invalid
	}
	n := cfg.Nodes[0]
	if api.Reference(info.Key) {
		if n.ApiConfig.RegistrationID != "" {
			n.ApiConfig.ApiKey = n.ApiConfig.RegistrationID
		} else if strings.HasPrefix(n.ApiConfig.ApiKey, "xm3_") {
			n.ApiConfig.ApiKey = "ref_" + api.Binding(n.ApiConfig.ApiKey)
		}
	}
	if n.ApiConfig.NodeID != info.NodeID || n.ApiConfig.ApiHost != info.APIHost || n.ApiConfig.ApiKey != info.Key || keyValue(n.ControllerConfig.VLESSDecryption) != old {
		return "", invalid
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return "", invalid
	}
	nodes, _ := doc["Nodes"].([]any)
	if len(nodes) != 1 {
		return "", invalid
	}
	node, _ := nodes[0].(map[string]any)
	ctrl, _ := node["ControllerConfig"].(map[string]any)
	if ctrl == nil {
		return "", invalid
	}
	ctrl["VLESSDecryption"] = next
	f, err := os.CreateTemp(filepath.Dir(path), ".vless-*")
	if err != nil {
		return "", err
	}
	err = json.NewEncoder(f).Encode(doc)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(f.Name())
		return "", invalid
	}
	return f.Name(), nil
}

func (c *Controller) replaceKey(path string, p keyPlan) error {
	old := keyValue(c.config.VLESSDecryption)
	bad := errors.New("VLESS key change rejected")
	if p.Decryption == "" || p.Public == "" || validatePair(p.Decryption, p.Public) != nil {
		return bad
	}
	if p.Decryption == old && p.Public == keyValue(c.nodeInfo.Encryption) {
		return nil
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(old)))
	if old == "none" {
		hash = ""
	}
	if hash != p.CurrentHash {
		return bad
	}
	cfg := *c.config
	cfg.VLESSDecryption = p.Decryption
	node := *c.nodeInfo
	node.Encryption = p.Public
	next, err := InboundBuilder(&cfg, &node, c.Tag)
	if err != nil {
		return bad
	}
	previous, err := InboundBuilder(c.config, c.nodeInfo, c.Tag)
	if err != nil {
		return bad
	}
	tmp, err := prepareKeyFile(path, c.clientInfo, old, p.Decryption)
	if err != nil {
		return bad
	}
	defer os.Remove(tmp)
	if c.removeInbound(c.Tag) != nil {
		return bad
	}
	if c.addInbound(next) != nil || c.addNewSubscription(c.subscriptionList, &node) != nil || os.Rename(tmp, path) != nil {
		_ = c.removeInbound(c.Tag)
		if c.addInbound(previous) != nil || c.addNewSubscription(c.subscriptionList, c.nodeInfo) != nil {
			log.Print("VLESS listener rollback failed")
		}
		return bad
	}
	c.config.VLESSDecryption = p.Decryption
	c.nodeInfo.Encryption = p.Public
	c.stopSmart()
	c.syncSmart(nil, nil)
	return nil
}

// Recover a restart after local commit but before the panel received the ACK.
func (c *Controller) recoverKey() {
	if c.keyPath() == "" {
		return
	}
	secret := keyValue(c.config.VLESSDecryption)
	if validatePair(secret, c.nodeInfo.Encryption) == nil {
		return
	}
	p, err := c.keyRequest("pull", "", "")
	if err == nil && p.Job != "" && p.Action == "apply" && p.Decryption == secret && validatePair(secret, p.Public) == nil {
		c.nodeInfo.Encryption = p.Public
	}
}

// Serialized with nodeInfoMonitor. A lost acknowledgement is retried without
// touching the listener again. No secrets are written to diagnostic logs.
func (c *Controller) syncKey(path string) bool {
	if path == "" {
		return false
	}
	lock, err := os.OpenFile(filepath.Join(filepath.Dir(path), ".apply.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return false
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	plan, err := c.keyRequest("pull", "", "")
	if err != nil || plan.Job == "" {
		return false
	}
	action, secret := "done", ""
	switch plan.Action {
	case "import":
		secret = keyValue(c.config.VLESSDecryption)
		if secret == "none" || validatePair(secret, plan.Public) != nil {
			action, secret = "fail", ""
		}
	case "apply":
		if c.replaceKey(path, plan) != nil {
			action = "fail"
		}
	default:
		return false
	}
	if _, err = c.keyRequest(action, plan.Job, secret); err != nil {
		log.Print("VLESS sync confirmation pending")
	}
	return true
}
