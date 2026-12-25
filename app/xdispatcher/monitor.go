package xdispatcher

import (
	"context"
	"crypto/tls"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// A pool belongs to a single rule. Its cursor is protected by Monitor.mu.
type Pool struct {
	Mode   string   `json:"mode"`
	Tags   []string `json:"tags"`
	cursor int
}

// Handshake is the newest peer Unix timestamp, zero for never and -1 for unavailable.
type WGSample struct {
	Handshake int64
	IP        string
	Recovery  int64 // signed Unix timestamp, negative for a failed attempt
}
type WGCheck struct {
	Index   int
	Inspect func(context.Context, bool) (int64, int64)
}

type Monitor struct {
	wireguard map[int]WGSample
	mu        sync.Mutex
	latency   map[string]int
	last      time.Time
	trigger   chan string
	completed string
	cancel    context.CancelFunc
	done      chan struct{}
}

func (m *Monitor) choose(p *Pool) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var best string
	for i := range p.Tags {
		n := (i + p.cursor) % len(p.Tags)
		tag := p.Tags[n]
		ms := m.latency[tag]
		if ms <= 0 {
			continue
		}
		switch p.Mode {
		case "balanced":
			p.cursor = (n + 1) % len(p.Tags)
			return tag
		case "backup":
			return tag
		case "fastest":
			if best == "" || ms < m.latency[best] {
				best = tag
			}
		}
	}
	// Never fall back to the server's own IP when a pool is down.
	return best
}

func (m *Monitor) Snapshot() (map[string]int, int, string, map[int]WGSample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last.IsZero() {
		return nil, -1, "", nil
	}
	return maps.Clone(m.latency), int(time.Since(m.last).Seconds()), m.completed, maps.Clone(m.wireguard)
}

func (m *Monitor) Test(id string) {
	select {
	case m.trigger <- id:
	default:
	}
}

// Each check uses the exact private handler, including its authentication,
// transport and TLS settings. No probe target or URL comes from the panel.
func probe(ctx context.Context, h outbound.Handler, host string, tlsConfig *tls.Config) bool {
	code, _ := exitRequest(ctx, h, host, "/generate_204", tlsConfig)
	return code == 204
}

func exitRequest(ctx context.Context, h outbound.Handler, host, path string, tlsConfig *tls.Config) (int, string) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	dest := xnet.TCPDestination(xnet.DomainAddress(host), 443)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: dest, OriginalTarget: dest, Tag: h.Tag()}})
	ctx = session.ContextWithContent(ctx, &session.Content{})
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "health"})
	up, w := pipe.New(pipe.WithSizeLimit(64 * 1024))
	down, v := pipe.New(pipe.WithSizeLimit(64 * 1024))
	link := &transport.Link{Reader: up, Writer: v}
	done := make(chan struct{})
	go func() { defer close(done); h.Dispatch(ctx, link) }()
	defer func() { cancel(); up.Interrupt(); down.Interrupt(); <-done }()
	tr := &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return cnc.NewConnection(cnc.ConnectionInputMulti(w), cnc.ConnectionOutputMulti(down)), nil
	}}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+path, nil)
	if err != nil {
		return 0, ""
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return 0, ""
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return res.StatusCode, ""
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || len(body) > 4096 {
		return 0, ""
	}
	return 200, string(body)
}

func publicIP(value string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	ip = ip.Unmap()
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	return ip.String()
}

// Use only fixed HTTPS endpoints through the selected handler, without redirects.
func exitIP(ctx context.Context, h outbound.Handler) string {
	if code, body := exitRequest(ctx, h, "www.cloudflare.com", "/cdn-cgi/trace", nil); code == 200 {
		for _, line := range strings.Split(body, "\n") {
			if v, ok := strings.CutPrefix(line, "ip="); ok {
				if ip := publicIP(v); ip != "" {
					return ip
				}
			}
		}
	}
	if code, body := exitRequest(ctx, h, "api64.ipify.org", "/", nil); code == 200 {
		return publicIP(body)
	}
	return ""
}

func measure(ctx context.Context, h outbound.Handler) int {
	for _, host := range []string{"www.gstatic.com", "cp.cloudflare.com"} {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		if probe(ctx, h, host, nil) {
			return max(1, int(time.Since(start).Milliseconds()))
		}
	}
	return 0
}

func (g *Generation) StartMonitor(tags []string) {
	if len(tags) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &g.Monitor
	m.trigger = make(chan string, 1)
	m.done = make(chan struct{})
	m.cancel = cancel
	m.latency = make(map[string]int)
	m.wireguard = make(map[int]WGSample)
	go func() {
		defer close(m.done)
		request := ""
		for {
			var wg sync.WaitGroup
			limit := make(chan struct{}, 12)
			for _, tag := range tags {
				if ctx.Err() != nil {
					break
				}
				limit <- struct{}{}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() { <-limit }()
					handler := g.Handlers[tag]
					ms := measure(ctx, handler)
					check, wgExit := g.WireGuard[tag]
					sample := WGSample{Handshake: -1}
					if wgExit && ctx.Err() == nil {
						start := time.Now()
						sample.IP = exitIP(ctx, handler)
						if sample.IP != "" && ms == 0 {
							ms = max(1, int(time.Since(start).Milliseconds()))
						}
						if check.Inspect != nil && ctx.Err() == nil {
							sample.Handshake, sample.Recovery = check.Inspect(ctx, ms > 0)
						}
					}
					m.mu.Lock()
					m.latency[tag] = ms
					if wgExit {
						m.wireguard[check.Index] = sample
					}
					m.mu.Unlock()
				}()
			}
			wg.Wait()
			m.mu.Lock()
			m.last = time.Now()
			m.completed = request
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			case request = <-m.trigger:
			}
		}
	}()
}
