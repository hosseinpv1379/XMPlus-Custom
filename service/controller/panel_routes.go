package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf"
)

type managedEntry struct {
	tag   string
	raw   json.RawMessage
	index int
}

type panelPolicy struct {
	Enabled   *bool `json:"enabled"`
	Outbounds []struct {
		Tag      string          `json:"tag"`
		Protocol string          `json:"protocol"`
		Settings json.RawMessage `json:"settings"`
		Stream   json.RawMessage `json:"streamSettings"`
	} `json:"outbounds"`
	Routing struct {
		Strategy string            `json:"domainStrategy"`
		Rules    []json.RawMessage `json:"rules"`
	} `json:"routing"`
}

var tagPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,48}$`)

func allowedFields(raw json.RawMessage, fields string) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return false
	}
	for k := range obj {
		if !strings.Contains(" "+fields+" ", " "+k+" ") || strings.Contains(k, " ") {
			return false
		}
	}
	return true
}

var outboundFields = map[string]string{
	"freedom":     "domainStrategy",
	"blackhole":   "response",
	"socks":       "address port user pass servers",
	"http":        "address port user pass servers headers",
	"vless":       "address port id flow encryption vnext",
	"trojan":      "address port password servers",
	"shadowsocks": "address port method password servers",
	"vmess":       "address port id security vnext",
	"wireguard":   "secretKey address peers mtu reserved noKernelTun domainStrategy engine interface autoRecover",
}

// Limit the panel to network configuration. Never load local files, invoke
// routing scripts, publish webhooks or let a node reference another tag.
func safeObject(v any) bool {
	switch item := v.(type) {
	case map[string]any:
		for k, val := range item {
			switch strings.ToLower(k) {
			case "certificates", "certificatefile", "keyfile", "echconfiglist", "echserverkeys", "sockopt", "dialerproxy", "proxysettings", "reverse", "script", "webhook", "finalmask", "xdrivesettings", "downloadsettings", "echsockopt":
				return false
			}
			if !safeObject(val) {
				return false
			}
		}
	case []any:
		for _, val := range item {
			if !safeObject(val) {
				return false
			}
		}
	case string:
		lower := strings.ToLower(item)
		if strings.HasPrefix(lower, "ext:") || strings.HasPrefix(lower, "ext-ip:") || strings.HasPrefix(lower, "ext-domain:") {
			return false
		}
	case nil:
		return false
	}
	return true
}

// The upstream parsers also support the older servers/vnext arrays.
// Require an explicit endpoint rather than silently accepting a zero port.
func validEndpoints(protocol string, raw json.RawMessage) bool {
	if protocol == "freedom" || protocol == "blackhole" {
		return true
	}
	if protocol == "wireguard" {
		var wg struct {
			SecretKey string
			Peers     []struct{ PublicKey, Endpoint string }
		}
		if json.Unmarshal(raw, &wg) != nil || wg.SecretKey == "" || len(wg.Peers) == 0 {
			return false
		}
		for _, p := range wg.Peers {
			if p.PublicKey == "" || p.Endpoint == "" {
				return false
			}
		}
		return true
	}
	type endpoint struct {
		Address string
		Port    uint16
	}
	var v struct {
		endpoint
		Servers, Vnext []endpoint
	}
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	eps := append(v.Servers, v.Vnext...)
	if len(eps) == 0 || v.Address != "" {
		eps = append(eps, v.endpoint)
	}
	for _, ep := range eps {
		if strings.TrimSpace(ep.Address) == "" || ep.Port == 0 {
			return false
		}
	}
	return true
}

func (c *Controller) compileRoutes(raw json.RawMessage) (result *xdispatcher.Generation, err error) {
	var doc panelPolicy
	var tree any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if json.Unmarshal(raw, &tree) != nil || dec.Decode(&doc) != nil || doc.Enabled == nil || len(doc.Outbounds) > 64 || len(doc.Routing.Rules) > 256 {
		return nil, fmt.Errorf("invalid-document")
	}
	if !*doc.Enabled {
		return nil, nil
	}
	if !safeObject(tree) {
		return nil, fmt.Errorf("invalid-document")
	}
	strategy := doc.Routing.Strategy
	switch strategy {
	case "AsIs", "IPIfNonMatch", "IPOnDemand":
	default:
		return nil, fmt.Errorf("invalid-strategy")
	}
	g := &xdispatcher.Generation{Pools: make(map[string]*xdispatcher.Pool), Handlers: make(map[string]outbound.Handler)}
	defer func() {
		if recover() != nil {
			result = nil
			err = fmt.Errorf("invalid-xray-config")
		}
		if result == nil {
			g.Close()
		}
	}()
	eligible := map[string]bool{}
	var managed []managedEntry
	for i, o := range doc.Outbounds {
		if o.Protocol != "blackhole" {
			eligible[o.Tag] = true
		}
		bad := fmt.Errorf("outbound-%d", i+1)
		fields, ok := outboundFields[o.Protocol]
		if !ok || !tagPattern.MatchString(o.Tag) || g.Handlers[o.Tag] != nil {
			return nil, bad
		}
		if len(o.Settings) == 0 {
			o.Settings = json.RawMessage("{}")
		}
		if !allowedFields(o.Settings, fields) {
			return nil, bad
		}
		cfg := conf.OutboundDetourConfig{Tag: fmt.Sprintf("panel-%d-%s", c.clientInfo.NodeID, o.Tag), Protocol: o.Protocol, Settings: &o.Settings}
		if o.Protocol == "wireguard" {
			var mode struct {
				Engine, Interface string
				AutoRecover       *bool
			}
			if json.Unmarshal(o.Settings, &mode) != nil {
				return nil, bad
			}
			if g.WireGuard == nil {
				g.WireGuard = make(map[string]xdispatcher.WGCheck)
			}
			check := xdispatcher.WGCheck{Index: i}
			if mode.Engine == "native" {
				check.Inspect = nativeInspector(mode.Interface)
			}
			g.WireGuard[o.Tag] = check
			if mode.AutoRecover != nil && mode.Engine != "managed" {
				return nil, bad
			}
			if mode.Engine == "managed" {
				if len(o.Stream) > 0 || !allowedFields(o.Settings, "engine secretKey address mtu peers autoRecover") {
					return nil, bad
				}
				managed = append(managed, managedEntry{o.Tag, o.Settings, i + 1})
				cfg.Protocol = "freedom"
				o.Settings = json.RawMessage("{}")
			} else if e := configureWireGuard(&cfg, len(o.Stream) > 0, kernelReady, nativeReady); e != nil {
				return nil, fmt.Errorf("%s-%d", e, i+1)
			}
		} else if !validEndpoints(o.Protocol, o.Settings) {
			return nil, bad
		}
		if len(o.Stream) > 0 {
			if !allowedFields(o.Stream, "network security tlsSettings realitySettings tcpSettings wsSettings xhttpSettings grpcSettings httpupgradeSettings") || json.Unmarshal(o.Stream, &cfg.StreamSetting) != nil {
				return nil, bad
			}
		}
		built, e := cfg.Build()
		if e != nil {
			return nil, bad
		}
		obj, e := core.CreateObject(c.server, built)
		if e != nil {
			return nil, bad
		}
		h, ok := obj.(outbound.Handler)
		if !ok {
			return nil, bad
		}
		g.Handlers[o.Tag] = h
		if h.Start() != nil {
			return nil, bad
		}
	}
	rc := &conf.RouterConfig{DomainStrategy: &strategy}
	for i, rule := range doc.Routing.Rules {
		var meta struct {
			OutboundTag string
			Pool        *xdispatcher.Pool
			Type        string
		}
		if !allowedFields(rule, "type outboundTag pool domain ip port network sourceIP sourcePort protocol") || json.Unmarshal(rule, &meta) != nil || g.Handlers[meta.OutboundTag] == nil || (meta.Type != "" && meta.Type != "field") {
			return nil, fmt.Errorf("rule-%d", i+1)
		}
		if pool := meta.Pool; pool != nil {
			bad := fmt.Errorf("rule-%d", i+1)
			if len(pool.Tags) < 2 || len(pool.Tags) > 64 || pool.Tags[0] != meta.OutboundTag || (pool.Mode != "fastest" && pool.Mode != "backup" && pool.Mode != "balanced") {
				return nil, bad
			}
			seen := map[string]bool{}
			for _, t := range pool.Tags {
				if !eligible[t] || seen[t] {
					return nil, bad
				}
				seen[t] = true
			}
			// A colon cannot occur in a user tag.
			key := fmt.Sprintf("pool:%d", i)
			g.Pools[key] = pool
			var fields map[string]json.RawMessage
			if json.Unmarshal(rule, &fields) != nil || !allowedFields(fields["pool"], "mode tags") {
				return nil, bad
			}
			delete(fields, "pool")
			fields["outboundTag"], _ = json.Marshal(key)
			rule, _ = json.Marshal(fields)
		}
		rc.RuleList = append(rc.RuleList, rule)
	}
	built, e := rc.Build()
	if e != nil {
		return nil, fmt.Errorf("invalid-rule-or-geodata")
	}
	r := new(router.Router)
	if e = r.Init(context.Background(), built, c.server.GetFeature(dns.ClientType()).(dns.Client), c.obm, c.dispatcher); e != nil {
		return nil, fmt.Errorf("invalid-rule")
	}
	g.Router = r
	if r.Start() != nil {
		return nil, fmt.Errorf("router-start")
	}
	for _, o := range doc.Outbounds {
		if eligible[o.Tag] {
			g.ProbeTags = append(g.ProbeTags, o.Tag)
		}
	}
	if e := c.prepareManaged(g, managed); e != nil {
		return nil, e
	}
	return g, nil
}
