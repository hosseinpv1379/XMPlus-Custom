package controller

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/XMPlusDev/XMPlus/internal/livequic"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type singListeners struct {
	sync.Mutex
	closed bool
	users  livequic.Users[string]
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
		if !keep {
			_ = s.Close()
			delete(c.sing.active, p)
		}
	}
	if len(wanted) > 0 && (changed || len(c.sing.active) == 0) {
		credentials := make(map[string]string, len(*c.subscriptionList))
		invalid := make(map[string]bool)
		for _, u := range *c.subscriptionList {
			if _, exists := credentials[u.UUID]; u.UUID == "" || exists {
				invalid[u.UUID] = true
				continue
			}
			credentials[u.UUID] = c.buildUserTag(&u)
		}
		// Reject ambiguous credentials without evicting unrelated users.
		if len(invalid) > 0 {
			for id := range invalid {
				delete(credentials, id)
			}
			errs = append(errs, errors.New("skipped missing or duplicate subscription credentials"))
		}
		c.sing.users.Replace(credentials)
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
	tls := option.InboundTLSOptions{Enabled: true, CertificatePath: cert, KeyPath: key}
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(context.Background(), logger)
	router := &singRouter{dispatcher: c.dispatcher, tag: c.Tag}
	if err := startQUIC(scope, logger, router, n.ListenIP, ports, o, tls, &c.sing.users); err != nil {
		_ = scope.Close()
		return nil, err
	}
	return scope, nil
}
