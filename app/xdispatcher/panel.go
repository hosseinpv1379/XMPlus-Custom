package xdispatcher

import (
	"sync"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

// A generation owns private handlers. They are never registered in the
// global outbound manager, so different nodes can safely reuse a tag.
type Generation struct {
	Router    *router.Router
	Handlers  map[string]outbound.Handler
	Pools     map[string]*Pool
	Monitor   Monitor
	ProbeTags []string
	WireGuard map[string]WGCheck
	active    sync.WaitGroup
	// Release isolated tunnels immediately when their policy is withdrawn.
	Retire func()
}

func (g *Generation) Close() {
	if g.Monitor.cancel != nil {
		g.Monitor.cancel()
		<-g.Monitor.done
	}
	g.active.Wait()
	for _, h := range g.Handlers {
		_ = h.Close()
	}
	if g.Router != nil {
		_ = g.Router.Close()
	}
}

type PanelRoutes struct {
	mu      sync.Mutex
	entries map[string]*Generation
}

func (p *PanelRoutes) Replace(tag string, next *Generation) {
	p.mu.Lock()
	if p.entries == nil {
		p.entries = make(map[string]*Generation)
	}
	prev := p.entries[tag]
	if next == nil {
		delete(p.entries, tag)
	} else {
		p.entries[tag] = next
	}
	p.mu.Unlock()
	if prev != nil {
		if prev.Retire != nil {
			prev.Retire()
		}
		go prev.Close()
	}
}

func (p *PanelRoutes) Move(old, next string) {
	if old == next {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if g := p.entries[old]; g != nil {
		delete(p.entries, old)
		p.entries[next] = g
	}
}

func (p *PanelRoutes) pick(tag string, ctx routing.Context) (outbound.Handler, func()) {
	p.mu.Lock()
	g := p.entries[tag]
	if g != nil {
		g.active.Add(1)
	}
	p.mu.Unlock()
	if g == nil {
		return nil, nil
	}
	if r, err := g.Router.PickRoute(ctx); err == nil {
		tag := r.GetOutboundTag()
		if pool := g.Pools[tag]; pool != nil {
			return g.Handlers[g.Monitor.choose(pool)], g.active.Done
		}
		if h := g.Handlers[tag]; h != nil {
			return h, g.active.Done
		}
	}
	g.active.Done()
	return nil, nil
}
