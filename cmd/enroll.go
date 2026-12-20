package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"

	"github.com/XMPlusDev/XMPlus/files"
	"github.com/XMPlusDev/XMPlus/service/controller"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{Use: "add NODE_ID [NODE_ID...]", Short: "Connect unassigned panel nodes to this host", Args: cobra.MinimumNArgs(1), SilenceUsage: true, RunE: func(_ *cobra.Command, args []string) error { return addNodes(args, enrollNode) }})
	rootCmd.AddCommand(&cobra.Command{Use: "assets", Short: "Install missing configuration examples and geodata", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(_ *cobra.Command, _ []string) error { return prepareAssets() }})
}

func installDefaults(home string, download func(string) error) error {
	entries, err := files.Defaults.ReadDir(".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		dst := filepath.Join(home, name)
		if name == "config.yml" {
			dst += ".example"
		}
		data, err := files.Defaults.ReadFile(name)
		if err != nil {
			return err
		}
		if err = exclusive(dst, 0600, bytes.NewReader(data)); err != nil && !(os.IsExist(err) && regular(dst)) {
			return err
		}
	}
	ip, site := filepath.Join(home, "geoip.dat"), filepath.Join(home, "geosite.dat")
	if regular(ip) && regular(site) {
		return nil
	}
	for _, path := range []string{ip, site} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("incomplete geodata pair; back up both files and retry")
		}
	}
	fmt.Println("Downloading and verifying GeoIP and GeoSite...")
	return download(home)
}

func prepareAssets() error {
	if os.Geteuid() != 0 || !regular(nodeHome+"/.panel.json") {
		return errors.New("run the GitHub installer as root first")
	}
	lock, e := os.OpenFile(nodeHome+"/.assets.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		return e
	}
	return installDefaults(nodeHome, controller.InstallGeoDefaults)
}

// Use one copy on disk. A panel update replaces the node's links atomically.
func seedGeo(dir string) error {
	home := filepath.Dir(dir)
	if !regular(filepath.Join(home, "geoip.dat")) || !regular(filepath.Join(home, "geosite.dat")) {
		return nil
	}
	var created []string
	for _, name := range []string{"geoip.dat", "geosite.dat", ".geo-version"} {
		src, dst := filepath.Join(home, name), filepath.Join(dir, name)
		if !regular(src) {
			continue
		}
		if err := os.Link(src, dst); err != nil {
			for _, path := range created {
				os.Remove(path)
			}
			return err
		}
		created = append(created, dst)
	}
	return nil
}

func (s *setup) enrollment(key string) (string, error) {
	req, err := http.NewRequest("POST", fmt.Sprintf("%s/api/enroll/%d", s.base, s.id), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-XM-Panel-Key", key)
	req.Header.Set("Cache-Control", "no-store")
	res, err := s.client.Do(req)
	if err != nil {
		return "", errors.New("panel enrollment request failed")
	}
	defer res.Body.Close()
	var reply struct {
		Node  int
		Token string
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&reply) != nil || reply.Node != s.id || !validToken(reply.Token) {
		return "", fmt.Errorf("enrollment rejected (HTTP %d). Check the panel update, API key and unassigned node ID", res.StatusCode)
	}
	return reply.Token, nil
}

func enrollNode(id string) error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	var panel struct{ Origin, Key string }
	raw, e := os.ReadFile(nodeHome + "/.panel.json")
	if e != nil || json.Unmarshal(raw, &panel) != nil || panel.Key == "" {
		return errors.New("select Configure panel in xmplus first")
	}
	s, e := panelSetup(panel.Origin, id)
	if e != nil {
		return e
	}
	if _, err := os.Lstat(s.dir); !os.IsNotExist(err) {
		return errors.New("node directory already exists; check xmplus nodes")
	}
	if e = prepareAssets(); e != nil {
		return e
	}
	if e = syncHost(nodeHome); e != nil {
		return e
	}
	return manageLocal(panel.Origin, id, "auto", panel.Key)
}
