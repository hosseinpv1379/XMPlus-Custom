package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/XMPlusDev/XMPlus/api"

	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
)

// Only the poller accesses the revision fields. Binding changes share the
// mutex with publication; no network IO happens under this lock.
type routingSync struct {
	dir        string
	retryAt    time.Time
	geo        geoStatus
	monitoring bool
	certPath   string
	sample     sample
	generation *xdispatcher.Generation
	testID     string
	mu         sync.Mutex
	tag        string
	cancel     context.CancelFunc
	done       chan struct{}
	active     int64
	rejected   int64
	reason     string
}

var routeHTTP = &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (c *Controller) startRouting() {
	p := &c.panel
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.done = make(chan struct{})
	p.tag = c.Tag
	if api.Managed(c.clientInfo.Key) {
		p.geo.init(c.clientInfo.NodeID)
	}
	p.dir = c.routeDirectory()
	if err := c.restoreRoutes(); err != nil {
		log.Printf("node %d cannot restore stored routing: %s", c.clientInfo.NodeID, err)
	}
	// Load the panel policy before registering the first subscription.
	if err := c.syncRouting(ctx); err != nil {
		log.Printf("node %d panel routing: %s", c.clientInfo.NodeID, err)
		if p.rejected > 0 {
			_ = c.syncRouting(ctx)
		}
	}
	go func() {
		defer close(p.done)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		last := ""
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			err := c.syncRouting(ctx)
			if err != nil && ctx.Err() == nil {
				if err.Error() != last {
					log.Printf("node %d panel routing: %s", c.clientInfo.NodeID, err)
					last = err.Error()
				}
			} else {
				last = ""
			}
		}
	}()
}

func (c *Controller) moveRouting(tag string) {
	p := &c.panel
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tag != "" {
		c.dispatcher.Panel.Move(p.tag, tag)
		p.tag = tag
	}
}
func (c *Controller) stopRouting() {
	p := &c.panel
	if p.cancel == nil {
		return
	}
	p.cancel()
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	c.dispatcher.Panel.Replace(p.tag, nil)
	p.tag = ""
}

func (c *Controller) syncRouting(ctx context.Context) error {
	p := &c.panel
	if p.reason == "routing-storage" && time.Now().After(p.retryAt) {
		p.rejected = 0
		p.reason = ""
	}
	if p.geo.finish() && p.reason == "invalid-rule-or-geodata" {
		p.rejected = 0
		p.reason = ""
	}
	base, err := url.Parse(strings.TrimRight(c.clientInfo.APIHost, "/"))
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" ||
		(base.Scheme != "https" && !(base.Scheme == "http" && (base.Hostname() == "127.0.0.1" || base.Hostname() == "::1"))) {
		return fmt.Errorf("HTTPS required")
	}
	base.Path += fmt.Sprintf("/api/routing/%d", c.clientInfo.NodeID)
	scoped := api.Managed(c.clientInfo.Key)
	if !scoped && base.Scheme != "https" {
		base.RawQuery = url.Values{"key": {c.clientInfo.Key}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base.String(), nil)
	if err != nil {
		return fmt.Errorf("invalid panel URL")
	}
	if scoped {
		api.ManagementHeaders(req, c.clientInfo.Key)
	}
	if !scoped && base.Scheme == "https" {
		req.Header.Set("X-XM-Panel-Key", c.clientInfo.Key)
	}
	if c.config.RoutingToken != "" && !api.Shared(c.clientInfo.Key) {
		req.Header.Set("X-XM-Token", c.config.RoutingToken)
	}
	if c.dispatcher != nil {
		req.Header.Set("X-XM-Health", c.health())
	}
	req.Header.Set("X-XM-Active", strconv.FormatInt(p.active, 10))
	req.Header.Set("X-XM-Rejected", strconv.FormatInt(p.rejected, 10))
	req.Header.Set("X-XM-Reason", p.reason)
	req.Header.Set("Cache-Control", "no-store")
	res, err := routeHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("panel unavailable")
	}
	defer res.Body.Close()
	if scoped && (res.StatusCode == 204 || res.StatusCode == 200) {
		p.geo.request(ctx, res.Header.Get("X-XM-Geo"))
	}
	if res.StatusCode == 204 {
		if p.generation != nil && res.Header.Get("X-XM-Monitor") == "1" && len(p.generation.Pools) == 0 && !p.monitoring {
			p.generation.StartMonitor(p.generation.ProbeTags)
			p.monitoring = true
		}
		if id := res.Header.Get("X-XM-Test"); id != "" && id != p.testID && p.generation != nil {
			p.testID = id
			p.generation.Monitor.Test(id)
		}
		return nil
	}
	if res.StatusCode != 200 {
		return fmt.Errorf("panel HTTP %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 1024*1024+1))
	var reply struct {
		Node     int
		Revision int64
		Policy   json.RawMessage
	}
	if err != nil || len(b) > 1024*1024 || json.Unmarshal(b, &reply) != nil || reply.Node != c.clientInfo.NodeID || reply.Revision < 1 {
		return fmt.Errorf("invalid routing response")
	}
	if reply.Revision == p.active {
		return nil
	}
	g, err := c.compileRoutes(reply.Policy)
	if err != nil {
		p.rejected = reply.Revision
		p.reason = err.Error()
		return err
	}
	if err := c.saveRoutes(reply.Revision, reply.Policy); err != nil {
		if g != nil {
			g.Close()
		}
		p.rejected = reply.Revision
		p.reason = "routing-storage"
		p.retryAt = time.Now().Add(time.Minute)
		return fmt.Errorf("cannot persist routing: %w", err)
	}
	c.publishRoutes(g, reply.Revision, res.Header.Get("X-XM-Monitor") == "1")
	return nil
}

func (c *Controller) publishRoutes(g *xdispatcher.Generation, revision int64, monitor bool) {
	p := &c.panel
	p.monitoring = g != nil && (monitor || len(g.Pools) > 0)
	if p.monitoring {
		g.StartMonitor(g.ProbeTags)
	}
	p.generation = g
	p.mu.Lock()
	c.dispatcher.Panel.Replace(p.tag, g)
	p.mu.Unlock()
	p.active = revision
	if revision > p.rejected {
		p.rejected = 0
		p.reason = ""
	}
	log.Printf("node %d applied routing revision %d", c.clientInfo.NodeID, revision)
}
