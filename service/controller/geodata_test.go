package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

type geoTransport func(*http.Request) (*http.Response, error)

func (f geoTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGeoPair(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	t.Setenv("xray.location.asset", dir)
	ip, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "PRIVATE", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}}}})
	check(t, err)
	site, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "CATEGORY-AI-!CN", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "example.com"}}}}})
	check(t, err)
	if path := os.Getenv("XM_TEST_GEO"); path != "" {
		ip, err = os.ReadFile(filepath.Join(path, "geoip.dat"))
		check(t, err)
		site, err = os.ReadFile(filepath.Join(path, "geosite.dat"))
		check(t, err)
	}
	const version = "202612182203"
	manifest := fmt.Sprintf(`{"tag_name":"%s","assets":[{"name":"geoip.dat","digest":"sha256:%x"},{"name":"geosite.dat","digest":"sha256:%x"}]}`, version, sha256.Sum256(ip), sha256.Sum256(site))
	client := &http.Client{Transport: geoTransport(func(r *http.Request) (*http.Response, error) {
		var data []byte
		switch r.URL.String() {
		case "https://api.github.com/repos/" + geoRepo + "/releases/latest":
			data = []byte(manifest)
		case "https://github.com/" + geoRepo + "/releases/download/" + version + "/geoip.dat":
			data = ip
		case "https://github.com/" + geoRepo + "/releases/download/" + version + "/geosite.dat":
			data = site
		default:
			t.Fatal("unexpected URL")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}
	download := func() geoStage { return geoDownload(context.Background(), client, dir) }
	for _, name := range geoFiles {
		check(t, os.WriteFile(filepath.Join(dir, name), []byte("original"), 0600))
	}
	calls := 0
	status := download().apply(dir, func() error {
		calls++
		if calls == 1 {
			return rejected
		}
		return nil
	})
	if status != "reload_failed" || calls != 2 {
		t.Fatal(status, calls)
	}
	for _, name := range geoFiles {
		data, e := os.ReadFile(filepath.Join(dir, name))
		check(t, e)
		if string(data) != "original" {
			t.Fatal("failed rollback")
		}
	}
	if status = download().apply(dir, reloadGeo); status != "installed" {
		t.Fatal(status)
	}
	ips, e := geodata.ParseIPRules([]string{"geoip:private"})
	check(t, e)
	_, e = geodata.IPReg.BuildIPMatcher(ips)
	check(t, e)
	sites, e := geodata.ParseDomainRules([]string{"geosite:category-ai-!cn"}, geodata.Domain_Domain)
	check(t, e)
	_, e = geodata.DomainReg.BuildDomainMatcher(sites)
	check(t, e)
	check(t, reloadGeo())
	site = []byte("tampered")
	if download().status != "invalid_data" {
		t.Fatal("digest mismatch accepted")
	}
}
