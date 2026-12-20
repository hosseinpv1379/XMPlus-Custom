package cmd

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/term"
)

func backupHost() error {
	dir, err := os.MkdirTemp("/root", "xmplus-backup-")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "configuration.tar.gz")
	if err := localCommand("tar", "-czf", path, "--exclude=.running", "--exclude=.ready", "--exclude=*.lock", "--exclude=geoip.dat", "--exclude=geosite.dat", "-C", nodeHome, "."); err != nil {
		return err
	}
	fmt.Println("Private configuration backup:", path)
	return nil
}

func (s *setup) verifyPanel(key string) error {
	req, err := http.NewRequest("GET", fmt.Sprintf("%s/api/server/%d", s.base, s.id), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-XM-Panel-Key", key)
	res, err := s.client.Do(req)
	if err != nil {
		return errors.New("panel verification request failed")
	}
	defer res.Body.Close()
	var reply struct{ Server map[string]any }
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&reply) != nil || reply.Server == nil {
		return errors.New("check node ID, API key and Server API access")
	}
	return nil
}

func configurePanel(ask func(string) string) error {
	const path = nodeHome + "/.panel.json"
	var origin string
	var previous []byte
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		p, err := readPanel(nodeHome)
		if err != nil {
			return err
		}
		origin = p.Origin
		previous, err = os.ReadFile(path)
		if err != nil {
			return err
		}
	} else if !regular(nodeHome + "/.unconfigured") {
		return errors.New("run the GitHub installer first")
	}
	base := strings.TrimRight(ask("HTTPS panel URL ["+origin+"]: "), "/")
	if base == "" {
		base = origin
	}
	if origin != "" && base != origin {
		nodes, err := readNodes(nodeHome, false)
		if err != nil || len(nodes) > 0 {
			return errors.New("remove existing nodes before changing panels")
		}
	}
	s, err := panelSetup(base, ask("Existing node ID for API verification only: "))
	if err != nil {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer tty.Close()
	fmt.Print("Panel API key: ")
	raw, err := term.ReadPassword(int(tty.Fd()))
	fmt.Println()
	if err != nil {
		return err
	}
	key := strings.TrimSpace(string(raw))
	if key == "" || strings.IndexFunc(key, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return errors.New("invalid API key")
	}
	if err = s.verifyPanel(key); err != nil {
		return err
	}
	if previous != nil {
		if ask("Replace panel settings and restart all nodes? [y/N] ") != "y" {
			return nil
		}
		if err = backupHost(); err != nil {
			return err
		}
	}
	data, err := json.Marshal(map[string]string{"origin": base, "key": key})
	if err != nil {
		return err
	}
	if err = writePrivate(path, data); err != nil {
		return err
	}
	if err = syncHost(nodeHome); err == nil {
		err = systemctl("enable", "XMPlus.service")
	}
	if err == nil {
		err = systemctl("restart", "XMPlus.service")
	}
	if err != nil {
		if previous == nil {
			return errors.Join(err, os.Remove(path), systemctl("disable", "--now", "XMPlus.service"))
		}
		if restore := writePrivate(path, previous); restore != nil {
			return errors.Join(err, restore)
		}
		return errors.Join(err, syncHost(nodeHome), systemctl("restart", "XMPlus.service"))
	}
	os.Remove(nodeHome + "/.unconfigured")
	fmt.Println("Panel verified. Select Add nodes to connect node IDs.")
	return nil
}

// Run only the installer whose digest matches the selected GitHub release.
// The installer owns the upgrade lock, backups and rollback.
func upgradeHost() error {
	client := http.Client{Timeout: 30 * time.Second}
	const repo = "hosseinpv1379/XMPlus-Custom"
	res, err := client.Get("https://api.github.com/repos/" + repo + "/releases/latest")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var info struct {
		Tag    string `json:"tag_name"`
		Assets []struct{ Name, Digest string }
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&info) != nil || !regexp.MustCompile(`^v1\.4\.0-custom\.[1-9][0-9]{0,7}$`).MatchString(info.Tag) {
		return errors.New("incompatible release")
	}
	for _, a := range info.Assets {
		if a.Name != "install.sh" {
			continue
		}
		res, err := client.Get("https://github.com/" + repo + "/releases/download/" + info.Tag + "/install.sh")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if err != nil || res.StatusCode != 200 || fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != a.Digest {
			return errors.New("installer verification failed")
		}
		dir, err := os.MkdirTemp("/root", "xmplus-upgrade-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		path := filepath.Join(dir, "install.sh")
		if err = os.WriteFile(path, data, 0600); err != nil {
			return err
		}
		return localCommand("bash", path, "--upgrade")
	}
	return errors.New("missing installer")
}
