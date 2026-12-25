package controller

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/XMPlusDev/XMPlus/internal/release"
	"github.com/xtls/xray-core/core"
	"golang.org/x/sys/unix"
)

type sample struct {
	at                  time.Time
	total, idle, rx, tx int64
}

func number(s string) int64 { v, _ := strconv.ParseInt(s, 10, 64); return v }
func readLines(path string) []string {
	b, _ := os.ReadFile(path)
	return strings.Split(string(b), "\n")
}

func (c *Controller) recordCertPath() {
	c.panel.mu.Lock()
	defer c.panel.mu.Unlock()
	c.panel.certPath = ""
	if c.nodeInfo.TLSType != "tls" || c.nodeInfo.CertMode == "none" {
		return
	}
	if c.nodeInfo.CertMode == "file" {
		if c.config.CertConfig != nil {
			c.panel.certPath = c.config.CertConfig.CertFile
		}
	} else if domain := c.nodeInfo.CertDomain; domain != "" && filepath.Base(domain) == domain {
		c.panel.certPath = filepath.Join(os.Getenv("XRAY_LOCATION_CONFIG"), "cert", "certificates", strings.ReplaceAll(domain, "*", "_")+".crt")
	}
}
func (c *Controller) health() string {
	p := &c.panel
	now := sample{at: time.Now()}
	last := p.sample
	data := map[string]any{"version": release.Tag, "xray": core.Version(), "connections": c.dispatcher.Connections.Load(), "service": int(time.Since(c.startAt).Seconds())}
	if p.dir != "" && p.active > 0 {
		data["storedRouting"] = p.active
	}
	p.mu.Lock()
	certPath := p.certPath
	p.mu.Unlock()
	if certPath != "" {
		data["cert"] = int64(0)
		if b, err := os.ReadFile(certPath); err == nil {
			if block, _ := pem.Decode(b); block != nil {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
					data["cert"] = cert.NotAfter.Unix()
				}
			}
		}
	}
	cpu := strings.Fields(readLines("/proc/stat")[0])
	if len(cpu) >= 9 {
		for _, v := range cpu[1:9] {
			now.total += number(v)
		}
		now.idle = number(cpu[4]) + number(cpu[5])
		if diff := now.total - last.total; !last.at.IsZero() && diff > 0 {
			data["cpu"] = max(int64(0), min(int64(100), 100-(now.idle-last.idle)*100/diff))
		}
	}
	var mem, available int64
	for _, line := range readLines("/proc/meminfo") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			mem = number(f[1])
		case "MemAvailable:":
			available = number(f[1])
		}
	}
	if mem > 0 {
		data["ram"] = (mem - available) * 100 / mem
		data["memoryMB"] = mem / 1024
	}
	var disk unix.Statfs_t
	if unix.Statfs("/", &disk) == nil && disk.Blocks > 0 {
		data["disk"] = 100 - disk.Bavail*100/disk.Blocks
		data["freeMB"] = uint64(disk.Bavail) * uint64(disk.Bsize) >> 20
	}
	if uptime := strings.Fields(readLines("/proc/uptime")[0]); len(uptime) > 0 {
		data["uptime"] = number(strings.Split(uptime[0], ".")[0])
	}
	for _, line := range readLines("/proc/net/dev") {
		f := strings.Fields(line)
		if len(f) < 17 || f[0] == "lo:" {
			continue
		}
		now.rx += number(f[1])
		now.tx += number(f[9])
	}
	if dt := now.at.Sub(last.at).Seconds(); !last.at.IsZero() && dt > 0 {
		data["rx"] = max(int64(0), int64(float64(now.rx-last.rx)/dt))
		data["tx"] = max(int64(0), int64(float64(now.tx-last.tx)/dt))
	}
	p.sample = now
	if p.generation != nil {
		latency, age, test, samples := p.generation.Monitor.Snapshot()
		data["latency"], data["age"], data["test"] = latency, age, test
		// Index by outbound position in this exact revision to bound the header size.
		if len(samples) > 0 {
			wg := make(map[int][]any, len(samples))
			for tag, check := range p.generation.WireGuard {
				if s, ok := samples[check.Index]; ok {
					wg[check.Index] = []any{latency[tag], s.Handshake, s.IP, s.Recovery}
				}
			}
			data["wg"] = wg
		}
	}
	if p.geo.dir != "" {
		data["geo"] = p.geo
	}
	raw, _ := json.Marshal(data)
	if len(raw) > 5500 && p.generation != nil {
		// For large policies WG latencies already travel in the compact samples.
		if latency, ok := data["latency"].(map[string]int); ok {
			for tag := range p.generation.WireGuard {
				delete(latency, tag)
			}
			raw, _ = json.Marshal(data)
		}
	}
	return base64.StdEncoding.EncodeToString(raw)
}
