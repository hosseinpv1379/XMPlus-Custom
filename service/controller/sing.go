package controller

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing/common/json/badoption"
)

type singListeners struct {
	sync.Mutex
	closed bool
	active map[api.SmartPort]*adapter.Scope
}

func isSing(t string) bool { return t == "hysteria" || t == "hysteria2" }
func singKind(p api.SmartPort) string {
	k := strings.TrimSuffix(p.Kind, ":secure")
	if k == "hysteria-udp" || k == "hysteria2-udp" {
		return strings.TrimSuffix(k, "-udp")
	}
	return ""
}

func (c *Controller) stopSing() {
	c.sing.Lock()
	defer c.sing.Unlock()
	for p, s := range c.sing.active {
		_ = s.Close()
		delete(c.sing.active, p)
	}
}

// Each sing-box inbound owns an immutable authentication table. Replace it
// on credential changes so revoked QUIC sessions cannot open new streams.
func (c *Controller) syncSing(changed bool) error {
	c.sing.Lock()
	defer c.sing.Unlock()
	if c.sing.closed {
		return nil
	}
	if c.sing.active == nil {
		c.sing.active = make(map[api.SmartPort]*adapter.Scope)
	}
	n := c.nodeInfo
	var wanted []api.SmartPort
	used := map[int]bool{}
	port, _ := strconv.Atoi(n.Port)
	if isSing(n.NodeType) {
		wanted = append(wanted, api.SmartPort{Kind: n.NodeType + "-udp", Port: port, Security: n.TLSType, Sing: n.Sing})
		used[port] = true
	} else if n.Transport == "kcp" || n.Transport == "mkcp" || n.NodeType == "Shadowsocks" {
		used[port] = true
	}
	var errs []error
	if len(n.SmartPorts) <= maxSmartPorts {
		for _, p := range n.SmartPorts {
			if strings.HasSuffix(strings.TrimSuffix(p.Kind, ":secure"), "-kcp") || strings.HasPrefix(p.Kind, "shadowsocks-") {
				used[p.Port] = true
			}
		}
		for _, p := range n.SmartPorts {
			if singKind(p) == "" {
				continue
			}
			if used[p.Port] {
				errs = append(errs, fmt.Errorf("UDP port %d already in use", p.Port))
				continue
			}
			used[p.Port] = true
			wanted = append(wanted, p)
		}
	}
	for p, s := range c.sing.active {
		keep := false
		for _, w := range wanted {
			if w == p {
				keep = true
			}
		}
		if !keep || changed {
			_ = s.Close()
			delete(c.sing.active, p)
		}
	}
	for _, p := range wanted {
		if c.sing.active[p] != nil {
			continue
		}
		s, err := c.startSing(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s UDP port %d: %w", singKind(p), p.Port, err))
			continue
		}
		c.sing.active[p] = s
	}
	return errors.Join(errs...)
}

func (c *Controller) startSing(p api.SmartPort) (*adapter.Scope, error) {
	n, o, proto := c.nodeInfo, p.Sing, singKind(p)
	if p.Security != "tls" || c.config.CertConfig == nil || p.Port < 1 || p.Port > 65535 || proto == "" || o.Protocol != proto || o.Up < 1 || o.Down < 1 || o.Up > 100000 || o.Down > 100000 || len(o.Obfs) > 256 || len(o.Masquerade) > 4096 || proto == "hysteria" && o.Masquerade != "" {
		return nil, errors.New("invalid sing-box settings or missing TLS")
	}
	ports, err := listenerPorts(p.Port, o)
	if err != nil {
		return nil, err
	}
	mode, domain := n.CertMode, n.CertDomain
	if n.TLSType != "tls" || mode == "" || mode == "none" {
		mode, domain = "file", p.SNI
	}
	cert, key, err := getCertFile(c.config.CertConfig, mode, domain)
	if err != nil {
		return nil, err
	}
	listen := option.ListenOptions{ListenPort: uint16(p.Port)}
	if n.ListenIP != "" {
		ip, e := netip.ParseAddr(n.ListenIP)
		if e != nil {
			return nil, e
		}
		addr := badoption.Addr(ip)
		listen.Listen = &addr
	}
	tls := option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{Enabled: true, CertificatePath: cert, KeyPath: key}}
	v1 := option.HysteriaInboundOptions{ListenOptions: listen, InboundTLSOptionsContainer: tls, UpMbps: o.Up, DownMbps: o.Down, Obfs: o.Obfs}
	v2 := option.Hysteria2InboundOptions{ListenOptions: listen, InboundTLSOptionsContainer: tls, UpMbps: o.Up, DownMbps: o.Down}
	if o.Obfs != "" {
		v2.Obfs = &option.Hysteria2Obfs{Type: "salamander", Password: o.Obfs}
	}
	if o.Masquerade != "" {
		v2.Masquerade = &option.Hysteria2Masquerade{Type: "string", StringOptions: option.Hysteria2MasqueradeString{Content: o.Masquerade, StatusCode: 200}}
	}
	seen := map[string]bool{}
	for _, u := range *c.subscriptionList {
		if u.UUID == "" || seen[u.UUID] {
			return nil, errors.New("missing or duplicate subscription credential")
		}
		seen[u.UUID] = true
		name := c.buildUserTag(&u)
		v1.Users = append(v1.Users, option.HysteriaUser{Name: name, AuthString: u.UUID})
		v2.Users = append(v2.Users, option.Hysteria2User{Name: name, Password: u.UUID})
	}
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(context.Background(), logger)
	router := &singRouter{dispatcher: c.dispatcher, tag: c.Tag}
	if o.Ports != "" || o.Proxy != "" || o.QUIC != (api.SingQUIC{}) || o.Ignore || o.BBR != "" {
		if err := startAdvanced(scope, logger, router, n.ListenIP, ports, o, *tls.TLS, v1.Users); err != nil {
			_ = scope.Close()
			return nil, err
		}
		return scope, nil
	}
	var in adapter.Inbound
	if proto == "hysteria" {
		in, err = hysteria.NewInbound(scope.Context(), router, logger, c.Tag, v1)
	} else {
		in, err = hysteria2.NewInbound(scope.Context(), router, logger, c.Tag, v2)
	}
	if err == nil {
		err = scope.Start(proto, in, adapter.StartStateStart)
	}
	if err != nil {
		_ = scope.Close()
		return nil, err
	}
	return scope, nil
}
