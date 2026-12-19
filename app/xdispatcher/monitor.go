package xdispatcher

import (
	"context"
	"crypto/tls"
	"maps"
	"net"
	"net/http"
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

type Monitor struct {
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

func (m *Monitor) Snapshot() (map[string]int, int, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last.IsZero() {
		return nil, -1, ""
	}
	return maps.Clone(m.latency), int(time.Since(m.last).Seconds()), m.completed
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
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/generate_204", nil)
	if err != nil {
		return false
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == 204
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
					ms := measure(ctx, g.Handlers[tag])
					m.mu.Lock()
					m.latency[tag] = ms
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
