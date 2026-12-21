package controller

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/proxy"
)

// Only the manager sees the unique lookup tag. The actual Xray worker
// keeps the parent's inbound tag for routing, quotas and traffic accounting.
type smartHandler struct {
	inbound.Handler
	getter proxy.GetInbound
	name   string
}

func (h *smartHandler) GetInbound() proxy.Inbound { return h.getter.GetInbound() }
func (h *smartHandler) Tag() string               { return h.name }

// 23 Xray combinations plus two sing-box listeners, excluding the primary.
const maxSmartPorts = 24

var smartProtocols = map[string]string{
	"vmess": "Vmess", "vless": "Vless", "trojan": "Trojan", "shadowsocks": "Shadowsocks",
}

func smartNode(parent *api.NodeInfo, p api.SmartPort) (*api.NodeInfo, error) {
	proto, net, ok := strings.Cut(p.Kind, "-")
	typ := smartProtocols[proto]
	if !ok || typ == "" || (smartProtocols[strings.ToLower(parent.NodeType)] == "" && !isSing(parent.NodeType)) || p.Port < 1 || p.Port > 65535 || (strconv.Itoa(p.Port) == parent.Port && (!isSing(parent.NodeType) || strings.HasPrefix(net, "kcp"))) || strings.Contains(parent.Port, "-") {
		return nil, fmt.Errorf("invalid Smart port or protocol")
	}
	// The suffix prevents older nodes from accepting an override as inherited security.
	net = strings.TrimSuffix(net, ":secure")
	if proto == "shadowsocks" && net != "tcp" && net != "http" {
		return nil, fmt.Errorf("Shadowsocks requires TCP")
	}
	n := *parent
	if p.Security != "" {
		n.TLSType = p.Security
		switch p.Security {
		case "tls":
			if parent.TLSType != "tls" || n.CertMode == "none" || n.CertMode == "" {
				n.CertMode = "file"
				if p.SNI != "" {
					n.CertDomain = p.SNI
				}
				n.CurvePreferences = "X25519"
				n.Fingerprint = ""
				if n.CertDomain == "" {
					return nil, fmt.Errorf("missing TLS server name")
				}
			}
		case "reality":
			if parent.TLSType != "reality" {
				if p.Dest == "" || p.SNI == "" || p.PrivateKey == "" {
					return nil, fmt.Errorf("missing REALITY settings")
				}
				n.Dest, n.PrivateKey = p.Dest, p.PrivateKey
				n.ServerNames, n.ShortIds = []string{p.SNI}, []string{p.ShortID}
			}
		case "none":
		default:
			return nil, fmt.Errorf("invalid Smart security")
		}
		if n.TLSType != "reality" {
			n.PrivateKey, n.Dest = "", ""
			n.ShortIds, n.ServerNames = nil, nil
		}
	}
	if n.TLSType == "reality" && (net == "ws" || net == "httpupgrade" || net == "kcp") {
		return nil, fmt.Errorf("transport incompatible with REALITY")
	}
	n.NodeType, n.Port, n.Transport = typ, strconv.Itoa(p.Port), net
	n.SmartPorts = nil
	n.SmartListener = true
	n.Flow, n.Host, n.Path, n.Mode, n.Seed, n.Authority, n.ServiceName = "", "", "", "", "", "", ""
	n.XHTTP, n.Header = nil, nil
	if len(p.Host) > 1024 || strings.ContainsAny(p.Host, " /\\?#\t\r\n\x00") {
		return nil, fmt.Errorf("invalid Smart Host")
	}
	if net == "http" || net == "ws" || net == "httpupgrade" || net == "xhttp" {
		n.Host = p.Host
	}
	n.NoGRPCHeader, n.NoSSEHeader, n.ProxyProtocol, n.HeartbeatPeriod = false, false, false, 0
	if typ != "Vless" || parent.NodeType != "Vless" {
		n.Encryption = ""
	}
	if typ == "Shadowsocks" {
		n.CypherMethod = "chacha20-ietf-poly1305"
		n.ServerKey = ""
	}
	if len(p.Path) > 256 || strings.ContainsAny(p.Path, " \t\r\n?#\x00") {
		return nil, fmt.Errorf("invalid Smart path")
	}
	switch net {
	case "tcp", "kcp":
	case "grpc":
		if p.Path == "" || strings.Contains(p.Path, "/") {
			return nil, fmt.Errorf("invalid Smart service name")
		}
		n.ServiceName = p.Path
	case "ws", "httpupgrade", "xhttp", "http":
		if !strings.HasPrefix(p.Path, "/") {
			return nil, fmt.Errorf("invalid Smart path")
		}
		n.Path = p.Path
		if net == "xhttp" {
			n.Mode = "auto"
		}
		if net == "http" {
			n.Transport = "tcp"
			n.Header = api.HTTPHeader(p.Path, p.Host)
		}
	default:
		return nil, fmt.Errorf("unknown Smart transport")
	}
	return &n, nil
}

func (c *Controller) addSmartUsers(n *api.NodeInfo, users []api.SubscriptionInfo, tag string) error {
	switch n.NodeType {
	case "Vmess":
		return c.addInboundSubscriptions(c.buildVmessUser(&users), tag)
	case "Vless":
		return c.addInboundSubscriptions(c.buildVlessUser(&users, ""), tag)
	case "Trojan":
		return c.addInboundSubscriptions(c.buildTrojanUser(&users), tag)
	case "Shadowsocks":
		// The primary protocol can use a different credential format.
		// Never mutate the shared subscription list.
		accounts := append([]api.SubscriptionInfo(nil), users...)
		for i := range accounts {
			if accounts[i].UUID == "" {
				return fmt.Errorf("missing Smart subscription ID")
			}
			accounts[i].Passwd = accounts[i].UUID
		}
		return c.addInboundSubscriptions(c.buildSSUser(&accounts, n.CypherMethod), tag)
	}
	return fmt.Errorf("unsupported Smart protocol")
}

func (c *Controller) startSmart(n *api.NodeInfo, tag string) error {
	cfg := *c.config
	cfg.EnableFallback = false
	if n.TLSType == "tls" && cfg.CertConfig == nil {
		return fmt.Errorf("missing TLS certificate configuration")
	}
	if c.nodeInfo.NodeType != "Vless" {
		cfg.VLESSDecryption = "none"
		n.Encryption = ""
	}
	in, err := InboundBuilder(&cfg, n, c.Tag)
	if err != nil {
		return err
	}
	raw, err := core.CreateObject(c.server, in)
	if err != nil {
		return err
	}
	h, ok := raw.(inbound.Handler)
	if !ok {
		return fmt.Errorf("invalid Smart handler")
	}
	u, ok := raw.(proxy.GetInbound)
	if !ok {
		_ = h.Close()
		return fmt.Errorf("missing Smart user manager")
	}
	return c.ibm.AddHandler(context.Background(), &smartHandler{h, u, tag})
}

func (c *Controller) stopSmart() {
	for p, tag := range c.smart {
		_ = c.removeInbound(tag)
		delete(c.smart, p)
	}
}

func (c *Controller) syncSmart(deleted, added []api.SubscriptionInfo) {
	ports := c.nodeInfo.SmartPorts
	if len(ports) == 0 || len(ports) > maxSmartPorts {
		c.stopSmart()
		return
	}
	if c.smart == nil {
		c.smart = make(map[api.SmartPort]string)
	}
	wanted := make(map[api.SmartPort]*api.NodeInfo)
	seen := make(map[int]bool)
	for _, p := range ports {
		if singKind(p) != "" {
			continue
		}
		if seen[p.Port] {
			log.Printf("duplicate Smart port %d", p.Port)
			continue
		}
		seen[p.Port] = true
		n, err := smartNode(c.nodeInfo, p)
		if err != nil {
			log.Printf("Smart port %d: %v", p.Port, err)
			continue
		}
		wanted[p] = n
	}
	for p, tag := range c.smart {
		if wanted[p] == nil {
			_ = c.removeInbound(tag)
			delete(c.smart, p)
		}
	}
	for p, n := range wanted {
		tag, active := c.smart[p]
		users := added
		var err error
		if !active {
			tag = c.Tag + "/smart/" + n.Port
			if err = c.startSmart(n, tag); err != nil {
				log.Printf("Smart port %d unavailable, retrying on next sync: %v", p.Port, err)
				continue
			}
			c.smart[p] = tag
			users = *c.subscriptionList
		} else if len(deleted) > 0 {
			emails := make([]string, len(deleted))
			for i := range deleted {
				emails[i] = c.buildUserTag(&deleted[i])
			}
			err = c.removeInboundSubscriptions(emails, tag)
		}
		if err == nil && len(users) > 0 {
			err = c.addSmartUsers(n, users, tag)
		}
		if err != nil {
			_ = c.removeInbound(tag)
			delete(c.smart, p)
			log.Printf("Smart port %d user sync failed, retrying on next sync", p.Port)
		}
	}
}
