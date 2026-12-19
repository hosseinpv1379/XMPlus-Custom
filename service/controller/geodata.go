package controller

import (
	"context"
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

	"github.com/xtls/xray-core/common/geodata"
)

// Only a job ID crosses the panel boundary. Release origin, asset names,
// checksums and installation paths are determined independently on the node.
const geoRepo = "Loyalsoldier/v2ray-rules-dat"

var geoTag = regexp.MustCompile(`^[0-9]{12,14}$`)
var geoJob = regexp.MustCompile(`^[0-9a-f]{24}$`)
var geoFiles = []string{"geoip.dat", "geosite.dat"}
var geoClient = &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if len(via) > 3 || r.URL.Scheme != "https" || r.URL.Host != "release-assets.githubusercontent.com" || r.URL.User != nil {
		return rejected
	}
	return nil
}}

type geoStatus struct {
	State   string `json:"state"`
	Version string `json:"version"`
	Job     string `json:"job"`
	ready   chan geoStage
	dir     string
}
type geoStage struct{ path, version, status string }

func (g *geoStatus) init(id int) {
	dir := fmt.Sprintf("/etc/XMPlus/%d", id)
	wd, _ := os.Getwd()
	if wd != dir || os.Getenv("XRAY_LOCATION_ASSET") != dir {
		return
	}
	g.dir = dir
	g.State = "missing"
	for _, name := range geoFiles {
		if st, e := os.Stat(filepath.Join(dir, name)); e != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return
		}
	}
	g.State = "local"
	if v, e := os.ReadFile(filepath.Join(dir, ".geo-version")); e == nil && geoTag.Match(v) {
		g.Version = string(v)
		g.State = "installed"
	}
}

func geoGet(ctx context.Context, client *http.Client, url string) (io.ReadCloser, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return nil, e
	}
	res, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, rejected
	}
	return res.Body, nil
}

func geoHash(path string, src io.Reader, digest string) error {
	const limit = 96 << 20
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(src, limit+1))
	if e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	if n == 0 || n > limit || fmt.Sprintf("sha256:%x", h.Sum(nil)) != digest {
		return rejected
	}
	return nil
}

func geoDownload(ctx context.Context, client *http.Client, dir string) (result geoStage) {
	result.status = "download_failed"
	body, e := geoGet(ctx, client, "https://api.github.com/repos/"+geoRepo+"/releases/latest")
	if e != nil {
		return
	}
	defer body.Close()
	var info releaseInfo
	if json.NewDecoder(io.LimitReader(body, 1<<20)).Decode(&info) != nil || !geoTag.MatchString(info.Tag) || info.Draft || info.Prerelease {
		return
	}
	stage, e := os.MkdirTemp(dir, ".geo-")
	if e != nil {
		result.status = "storage_failed"
		return
	}
	defer func() {
		if result.path == "" {
			os.RemoveAll(stage)
		}
	}()
	for _, name := range geoFiles {
		digest := ""
		for _, a := range info.Assets {
			if a.Name == name {
				digest = a.Digest
			}
		}
		if len(digest) != 71 || !strings.HasPrefix(digest, "sha256:") {
			result.status = "invalid_data"
			return
		}
		file, e := geoGet(ctx, client, "https://github.com/"+geoRepo+"/releases/download/"+info.Tag+"/"+name)
		if e != nil {
			return
		}
		e = geoHash(filepath.Join(stage, name), file, digest)
		file.Close()
		if e != nil {
			if errors.Is(e, rejected) {
				result.status = "invalid_data"
			}
			return
		}
	}
	if os.WriteFile(filepath.Join(stage, ".geo-version"), []byte(info.Tag), 0600) != nil {
		result.status = "storage_failed"
		return
	}
	return geoStage{stage, info.Tag, "installed"}
}

func reloadGeo() error {
	if e := geodata.IPReg.Reload(); e != nil {
		return e
	}
	return geodata.DomainReg.Reload()
}

// Prepare both backups before replacing either asset. Rebuild the live Xray
// matchers using the new pair, restoring files and matchers on any failure.
func (s geoStage) apply(dir string, reload func() error) string {
	if s.path == "" {
		return s.status
	}
	clean := true
	defer func() {
		if clean {
			os.RemoveAll(s.path)
		}
	}()
	prefix := "ext:" + filepath.Base(s.path) + "/"
	if _, e := geodata.ParseIPRules([]string{prefix + "geoip.dat:private"}); e != nil {
		return "invalid_data"
	}
	if _, e := geodata.ParseDomainRules([]string{prefix + "geosite.dat:category-ai-!cn"}, geodata.Domain_Domain); e != nil {
		return "invalid_data"
	}
	names := []string{"geoip.dat", "geosite.dat", ".geo-version"}
	old := map[string]bool{}
	for _, name := range names {
		path := filepath.Join(dir, name)
		st, e := os.Lstat(path)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !st.Mode().IsRegular() || os.Link(path, filepath.Join(s.path, name+".old")) != nil {
			return "storage_failed"
		}
		old[name] = true
	}
	var changed []string
	restore := func(reason string) string {
		for _, name := range changed {
			path := filepath.Join(dir, name)
			var e error
			if old[name] {
				e = os.Rename(filepath.Join(s.path, name+".old"), path)
			} else {
				e = os.Remove(path)
			}
			if e != nil {
				clean = false
			}
		}
		if reload() != nil || !clean {
			clean = false
			return "rollback_failed"
		}
		return reason
	}
	for _, name := range names {
		if os.Rename(filepath.Join(s.path, name), filepath.Join(dir, name)) != nil {
			return restore("storage_failed")
		}
		changed = append(changed, name)
	}
	if reload() != nil {
		return restore("reload_failed")
	}
	return "installed"
}

func (g *geoStatus) request(ctx context.Context, job string) {
	if g.dir == "" || g.ready != nil || job == g.Job || !geoJob.MatchString(job) {
		return
	}
	g.Job = job
	g.State = "downloading"
	ch := make(chan geoStage)
	g.ready = ch
	go func(dir string) {
		deadline, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		stage := geoDownload(deadline, geoClient, dir)
		select {
		case ch <- stage:
		case <-ctx.Done():
			if stage.path != "" {
				os.RemoveAll(stage.path)
			}
		}
	}(g.dir)
}

func (g *geoStatus) finish() bool {
	select {
	case stage := <-g.ready:
		g.ready = nil
		g.State = stage.apply(g.dir, reloadGeo)
		if g.State == "installed" {
			g.Version = stage.version
			return true
		}
	default:
	}
	return false
}

// InstallGeoDefaults runs in the standalone installer before a worker starts.
func InstallGeoDefaults(dir string) error {
	for _, key := range []string{"XRAY_LOCATION_ASSET", "xray.location.asset"} {
		if err := os.Setenv(key, dir); err != nil {
			return err
		}
	}
	stage := geoDownload(context.Background(), geoClient, dir)
	if status := stage.apply(dir, func() error { return nil }); status != "installed" {
		return fmt.Errorf("geodata: %s", status)
	}
	return nil
}
