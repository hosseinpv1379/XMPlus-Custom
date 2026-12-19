package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/XMPlusDev/XMPlus/internal/release"
)

const repo = "hosseinpv1379/XMPlus-Custom"
const asset = "XMPlus-linux-amd64"

var releaseTagPattern = regexp.MustCompile(`^v1\.4\.0-custom\.([1-9][0-9]{0,7})$`)
var rejected = errors.New("release rejected")

type releaseInfo struct {
	Tag               string `json:"tag_name"`
	Draft, Prerelease bool
	Assets            []struct{ Name, Digest string }
}

func (r releaseInfo) checksum() (string, error) {
	m := releaseTagPattern.FindStringSubmatch(r.Tag)
	if m == nil || r.Draft || r.Prerelease {
		return "", rejected
	}
	next, _ := strconv.Atoi(m[1])
	current, _ := strconv.Atoi(releaseTagPattern.FindStringSubmatch(release.Tag)[1])
	if next < current {
		return "", rejected
	}
	for _, a := range r.Assets {
		if a.Name == asset && strings.HasPrefix(a.Digest, "sha256:") && len(a.Digest) == 71 {
			return a.Digest[7:], nil
		}
	}
	return "", rejected
}

func fetchRelease(url string) (io.ReadCloser, error) {
	client := http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.Host != "release-assets.githubusercontent.com" {
			return rejected
		}
		return nil
	}}
	res, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, rejected
	}
	return res.Body, nil
}

func stageBinary(path string, src io.Reader, digest string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	const max = 256 << 20
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(src, max+1))
	if err != nil || n == 0 || n > max || fmt.Sprintf("%x", h.Sum(nil)) != digest {
		return rejected
	}
	if err = f.Chmod(0755); err != nil {
		return err
	}
	return f.Sync()
}

// Run outside the service cgroup so a failed Type=notify restart can roll back.
// All paths are derived locally. The panel cannot supply a command, URL or hash.
const activate = `set -eu
exec 9>"$1/.apply.lock"
trap 'rm -f -- "$3/next"; rmdir "$3" 2>/dev/null || true' EXIT
flock -w 20 9
ln "$2" "$3/previous"
mv -f "$3/next" "$2"
if ! systemctl restart "$4" || ! systemctl is-active --quiet "$4"; then
 mv -f "$3/previous" "$2"
 systemctl reset-failed "$4" || true
 systemctl restart "$4"
else
 rm -f -- "$3/previous"
fi`

func upgrade(id int, wd, bin string) string {
	body, err := fetchRelease("https://api.github.com/repos/" + repo + "/releases/latest")
	if err != nil {
		return "failed"
	}
	defer body.Close()
	var r releaseInfo
	if json.NewDecoder(io.LimitReader(body, 1<<20)).Decode(&r) != nil {
		return "failed"
	}
	hash, err := r.checksum()
	if err != nil {
		return "failed"
	}
	if r.Tag == release.Tag {
		return "current"
	}
	src, err := fetchRelease("https://github.com/" + repo + "/releases/download/" + r.Tag + "/" + asset)
	if err != nil {
		return "failed"
	}
	defer src.Close()
	dir, err := os.MkdirTemp(filepath.Dir(bin), ".xmplus-")
	if err != nil {
		return "failed"
	}
	if stageBinary(dir+"/next", src, hash) != nil {
		os.RemoveAll(dir)
		return "failed"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	unit := fmt.Sprintf("XMPlus-%d", id)
	if bin == "/usr/local/bin/XMPlus" {
		unit = "XMPlus"
		wd = "/etc/XMPlus"
	}
	if exec.CommandContext(ctx, "systemd-run", "--unit="+unit+"-upgrade", "--collect", "/bin/sh", "-c", activate, "upgrade", wd, bin, dir, unit+".service").Run() != nil {
		os.RemoveAll(dir)
		return "failed"
	}
	return "restarting"
}

func (c *Controller) upgradeReport(state, job string) keyPlan {
	i := c.clientInfo
	payload, _ := json.Marshal(map[string]string{"action": "backend", "version": release.Tag, "state": state, "job": job, "started": strconv.FormatInt(c.startAt.UnixNano(), 10)})
	req, err := http.NewRequest("POST", fmt.Sprintf("%s/api/vless/%d", strings.TrimRight(i.APIHost, "/"), i.NodeID), bytes.NewReader(payload))
	if err != nil {
		return keyPlan{}
	}
	req.Header.Set("X-XM-Node-Key", i.Key)
	req.Header.Set("Content-Type", "application/json")
	res, err := routeHTTP.Do(req)
	if err != nil {
		return keyPlan{}
	}
	defer res.Body.Close()
	var p keyPlan
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&p) != nil || p.Node != i.NodeID || (p.Action != "upgrade" && p.Action != "restart") {
		return keyPlan{}
	}
	return p
}

func (c *Controller) pollUpgrade() {
	i := c.clientInfo
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || !strings.HasPrefix(i.APIHost, "https://") || !strings.HasPrefix(i.Key, "xm3_") || len(i.Key) != 68 {
		return
	}
	wd, _ := os.Getwd()
	bin, _ := os.Executable()
	if wd != fmt.Sprintf("/etc/XMPlus/%d", i.NodeID) || (bin != fmt.Sprintf("/usr/local/bin/XMPlus-%d", i.NodeID) && !(bin == "/usr/local/bin/XMPlus" && os.Getenv("XMPLUS_SHARED") == "1")) {
		return
	}
	plan := c.upgradeReport("poll", "")
	job := plan.Job
	if job == "" {
		return
	}
	if plan.Action == "restart" {
		if os.Getenv("XMPLUS_SHARED") == "1" {
			os.Exit(0)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if exec.CommandContext(ctx, "systemctl", "--no-block", "restart", fmt.Sprintf("XMPlus-%d.service", i.NodeID)).Run() != nil {
			c.upgradeReport("failed", job)
		}
		return
	}
	if result := upgrade(i.NodeID, wd, bin); result != "restarting" {
		c.upgradeReport(result, job)
	}
}
