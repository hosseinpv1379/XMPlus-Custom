package cmd

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/XMPlusDev/XMPlus/api"

	"github.com/XMPlusDev/XMPlus/internal/release"
	"github.com/XMPlusDev/XMPlus/manager"
)

// A panel origin sees only its own opaque identifier. Never group hosts by IP.
func hostIdentity(dir, origin string) (string, error) {
	path := filepath.Join(dir, ".host-key")
	var secret [32]byte
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		if _, e = rand.Read(secret[:]); e != nil {
			return "", e
		}
		if e = exclusive(path, 0600, bytes.NewReader(secret[:])); e != nil && !os.IsExist(e) {
			return "", e
		}
	}
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() != 32 {
		return "", errors.New("invalid host key")
	}
	raw, e := os.ReadFile(path)
	if e != nil || len(raw) != 32 {
		return "", errors.New("host key unavailable")
	}
	mac := hmac.New(sha256.New, raw)
	mac.Write([]byte(origin))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

type fleetJob struct {
	Node, Target          int
	Operation, Token, Job string
}

func startFleet(config *manager.Config) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || len(config.NodesConfig) != 1 {
		return
	}
	n := config.NodesConfig[0]
	if n == nil || n.ApiConfig == nil {
		return
	}
	a := *n.ApiConfig
	if os.Getenv("XMPLUS_SHARED") == "1" {
		a.Key = a.ManagementToken
	}
	id := strconv.Itoa(a.NodeID)
	wd, _ := os.Getwd()
	if !api.Managed(a.Key) || !validToken(a.Key[4:]) || wd != "/etc/XMPlus/"+id || cfgFile != wd+"/config.yml" {
		return
	}
	origin := strings.TrimSuffix(a.APIHost, "/")
	s, e := newSetup(origin, id, a.Key[4:])
	if e != nil || (s.executable != "/usr/local/bin/XMPlus-"+id && !(os.Getenv("XMPLUS_SHARED") == "1" && s.executable == "/usr/local/bin/XMPlus")) {
		return
	}
	go func() {
		for {
			time.Sleep(15 * time.Second)
			host, e := hostIdentity(filepath.Dir(wd), origin)
			if e != nil {
				continue
			}
			s.fleetTick(host, a.Key)
		}
	}()
}

func (s *setup) fleetRequest(host, key, job, result string) (fleetJob, error) {
	var p fleetJob
	data, _ := json.Marshal(map[string]string{"action": "fleet", "version": release.Tag, "host": host, "job": job, "result": result})
	req, e := http.NewRequest("POST", fmt.Sprintf("%s/api/vless/%d", s.base, s.id), bytes.NewReader(data))
	if e != nil {
		return p, e
	}
	api.ManagementHeaders(req, key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	res, e := s.client.Do(req)
	if e != nil {
		return p, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&p) != nil || p.Node != s.id {
		return fleetJob{}, errors.New("invalid host response")
	}
	return p, nil
}

func (s *setup) fleetTick(host, key string) {
	// Serialize installers across sibling services, including their port probes.
	lock, e := os.OpenFile(filepath.Join(filepath.Dir(s.dir), ".fleet.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return
	}
	p, e := s.fleetRequest(host, key, "", "")
	if e != nil || p.Target == s.id || !validToken(p.Job) {
		return
	}
	child, e := newSetup(s.base, strconv.Itoa(p.Target), p.Token)
	if e != nil {
		return
	}
	// The server can select only a numeric node. Always reuse this executable,
	// panel origin and fixed service template.
	child.dir = filepath.Join(filepath.Dir(s.dir), strconv.Itoa(p.Target))
	child.units, child.binDir, child.client, child.ctl, child.executable = s.units, s.binDir, s.client, s.ctl, s.executable
	switch p.Operation {
	case "add":
		e = child.install()
	case "remove":
		e = child.detach()
	default:
		return
	}
	status := "done"
	if e != nil {
		status = "failed"
	}
	_, _ = s.fleetRequest(host, key, p.Job, status)
}

// Only remove an installer-owned sibling whose local credential matches the
// panel's current binding. Retain private backups and restore on rejection.
func (s *setup) detach() error {
	bad := errors.New("cannot verify managed sibling")
	name := fmt.Sprintf("XMPlus-%d", s.id)
	unit := filepath.Join(s.units, name+".service")
	binary := filepath.Join(s.binDir, name)
	cfg := filepath.Join(s.dir, "config.yml")
	d, e := os.Lstat(s.dir)
	if e != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return bad
	}
	shared := s.shared || os.Getenv("XMPLUS_SHARED") == "1"
	paths := []string{unit, binary, cfg}
	if shared {
		paths = []string{cfg, filepath.Join(s.dir, ".shared")}
	}
	for _, path := range paths {
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
			return bad
		}
	}
	if !shared {
		content, e := os.ReadFile(unit)
		if e != nil || !strings.Contains(string(content), "\nWorkingDirectory="+s.dir+"\nExecStart="+binary+" --config "+cfg+"\n") {
			return bad
		}
	}
	var doc struct {
		Nodes []struct {
			ApiConfig struct {
				NodeID                          int
				ApiHost, ApiKey, RegistrationID string
			}
		}
	}
	data, e := os.ReadFile(cfg)
	if e != nil || json.Unmarshal(data, &doc) != nil || len(doc.Nodes) != 1 {
		return bad
	}
	a := doc.Nodes[0].ApiConfig
	if shared {
		node, err := registration(s.dir)
		if err != nil {
			return bad
		}
		a.ApiKey = node["ApiConfig"].(map[string]any)["RegistrationID"].(string)
	}
	if a.NodeID != s.id || a.ApiHost != s.base || !api.Managed(a.ApiKey) || !validToken(a.ApiKey[4:]) || api.Binding(a.ApiKey) != s.token {
		return bad
	}
	var random [12]byte
	if _, e = rand.Read(random[:]); e != nil {
		return e
	}
	suffix := ".removed-" + hex.EncodeToString(random[:])
	if shared {
		if e = worker("stop", s.id); e != nil {
			return e
		}
		if e = os.Rename(s.dir, s.dir+suffix); e != nil {
			worker("start", s.id)
			return e
		}
		if _, e = s.post("remove", map[string]string{"api": a.ApiKey}); e != nil {
			os.Rename(s.dir+suffix, s.dir)
			worker("start", s.id)
		} else if err := syncHost(filepath.Dir(s.dir)); err != nil {
			fmt.Fprintln(os.Stderr, "Node removed. Run xmplus config-sync to refresh the host YAML.")
		}
		return e
	}
	service := name + ".service"
	if e = s.ctl("disable", "--now", service); e != nil {
		s.ctl("enable", "--now", service)
		return e
	}
	moved := []string{}
	rollback := func() {
		for _, path := range moved {
			os.Rename(path+suffix, path)
		}
		s.ctl("daemon-reload")
		s.ctl("enable", "--now", service)
	}
	for _, path := range []string{unit, binary, s.dir} {
		if e = os.Rename(path, path+suffix); e != nil {
			rollback()
			return e
		}
		moved = append(moved, path)
	}
	if e = s.ctl("daemon-reload"); e != nil {
		rollback()
		return e
	}
	if _, e = s.post("remove", map[string]string{"api": a.ApiKey}); e != nil {
		rollback()
		return e
	}
	return nil
}
