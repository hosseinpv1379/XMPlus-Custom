package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type managedPeer struct {
	PublicKey    string   `json:"publicKey"`
	PreSharedKey string   `json:"preSharedKey,omitempty"`
	Endpoint     string   `json:"endpoint"`
	AllowedIPs   []string `json:"allowedIPs"`
	KeepAlive    uint16   `json:"keepAlive,omitempty"`
}
type managedSettings struct {
	AutoRecover bool          `json:"autoRecover,omitempty"`
	Engine      string        `json:"engine"`
	SecretKey   string        `json:"secretKey"`
	Address     []string      `json:"address"`
	MTU         int           `json:"mtu"`
	Peers       []managedPeer `json:"peers"`
}
type managedPlan struct {
	autoRecover bool
	config      wgtypes.Config
	addresses   []netip.Addr
	prefixes    []netip.Prefix
	mtu         int
	endpoints   []string
}

var invalidWG = errors.New("wg-settings")

func parseManaged(raw json.RawMessage) (*managedPlan, error) {
	var s managedSettings
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&s) != nil || s.Engine != "managed" || len(s.Address) < 1 || len(s.Address) > 8 || len(s.Peers) < 1 || len(s.Peers) > 64 {
		return nil, invalidWG
	}
	key, err := wgtypes.ParseKey(s.SecretKey)
	if err != nil || key == (wgtypes.Key{}) {
		return nil, invalidWG
	}
	if s.MTU == 0 {
		s.MTU = 1420
	}
	if s.MTU < 1280 || s.MTU > 9000 {
		return nil, invalidWG
	}
	plan := &managedPlan{autoRecover: s.AutoRecover, mtu: s.MTU, config: wgtypes.Config{PrivateKey: &key, ReplacePeers: true}}
	local := map[netip.Addr]bool{}
	families := map[int]bool{}
	for _, a := range s.Address {
		ip, e := netip.ParseAddr(a)
		if e != nil {
			prefix, e := netip.ParsePrefix(a)
			if e != nil {
				return nil, invalidWG
			}
			ip = prefix.Addr()
		}
		if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" || local[ip] {
			return nil, invalidWG
		}
		local[ip] = true
		families[ip.BitLen()] = true
		plan.addresses = append(plan.addresses, ip)
	}
	keys := map[wgtypes.Key]bool{key.PublicKey(): true, {}: true}
	routes := map[netip.Prefix]bool{}
	for _, p := range s.Peers {
		pub, e := wgtypes.ParseKey(p.PublicKey)
		if e != nil || keys[pub] || len(p.AllowedIPs) == 0 {
			return nil, invalidWG
		}
		keys[pub] = true
		host, port, e := net.SplitHostPort(p.Endpoint)
		n, pe := strconv.ParseUint(port, 10, 16)
		if e != nil || host == "" || pe != nil || n == 0 {
			return nil, invalidWG
		}
		plan.endpoints = append(plan.endpoints, p.Endpoint)
		interval := time.Duration(p.KeepAlive) * time.Second
		peer := wgtypes.PeerConfig{PublicKey: pub, ReplaceAllowedIPs: true, PersistentKeepaliveInterval: &interval}
		if p.PreSharedKey != "" {
			psk, e := wgtypes.ParseKey(p.PreSharedKey)
			if e != nil || psk == (wgtypes.Key{}) {
				return nil, invalidWG
			}
			peer.PresharedKey = &psk
		}
		for _, cidr := range p.AllowedIPs {
			prefix, e := netip.ParsePrefix(cidr)
			if e != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix || routes[prefix] || len(routes) >= 512 {
				return nil, invalidWG
			}
			routes[prefix] = true
			peer.AllowedIPs = append(peer.AllowedIPs, net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())})
			if families[prefix.Addr().BitLen()] {
				plan.prefixes = append(plan.prefixes, prefix)
			}
		}
		plan.config.Peers = append(plan.config.Peers, peer)
	}
	if len(plan.prefixes) == 0 {
		return nil, invalidWG
	}
	return plan, nil
}

// Resolve outer endpoints before entering the private network namespace.
func (p *managedPlan) resolve(ctx context.Context) error {
	for i, ep := range p.endpoints {
		host, port, _ := net.SplitHostPort(ep)
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil || len(ips) == 0 {
			return errors.New("wg-endpoint")
		}
		n, _ := strconv.Atoi(port)
		ip := ips[0].Unmap()
		if !ip.IsGlobalUnicast() || ip.Zone() != "" {
			return errors.New("wg-endpoint")
		}
		p.config.Peers[i].Endpoint = &net.UDPAddr{IP: ip.AsSlice(), Port: n}
	}
	return nil
}

// A missing sample is not a failed handshake. Count only complete, failed checks.
type recoveryState struct {
	started, attempted time.Time
	failures           int
	result             int64
}

func (r *recoveryState) due(now time.Time, enabled, reachable bool, handshake int64) bool {
	if !enabled || reachable || handshake < 0 || (handshake > 0 && now.Sub(time.Unix(handshake, 0)) < 5*time.Minute) {
		r.failures = 0
		return false
	}
	r.failures++
	if r.failures < 3 || now.Sub(r.started) < 5*time.Minute || now.Sub(r.attempted) < 15*time.Minute {
		return false
	}
	r.attempted = now
	r.failures = 0
	return true
}
