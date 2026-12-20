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

func smartNode(parent *api.NodeInfo, p api.SmartPort) (*api.NodeInfo, error) {
	n := *parent
	if (n.NodeType != "Vmess" && n.NodeType != "Vless") || p.Port < 1 || p.Port > 65535 || strconv.Itoa(p.Port) == n.Port || strings.Contains(n.Port, "-") {
		return nil, fmt.Errorf("invalid Smart port or parent")
	}
	n.Port = strconv.Itoa(p.Port)
	n.SmartPorts = nil
	n.Transport = "tcp"
	n.Flow, n.Host, n.Path, n.Mode = "", "", "", ""
	n.XHTTP, n.Header = nil, nil
	n.NoGRPCHeader, n.NoSSEHeader, n.ProxyProtocol = false, false, false
	switch p.Kind {
	case "vmess-tcp":
		n.NodeType = "Vmess"
		n.Encryption = ""
	case "vless-tcp":
		n.NodeType = "Vless"
	case "vless-xhttp":
		if !strings.HasPrefix(p.Path, "/") || len(p.Path) > 256 || strings.ContainsAny(p.Path, " \t\r\n?#") {
			return nil, fmt.Errorf("invalid Smart XHTTP path")
		}
		n.NodeType, n.Transport, n.Mode, n.Path = "Vless", "xhttp", "auto", p.Path
	default:
		return nil, fmt.Errorf("unknown Smart transport")
	}
	return &n, nil
}

func (c *Controller) startSmart(n *api.NodeInfo, tag string) error {
	cfg := *c.config
	cfg.EnableFallback = false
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
	if len(ports) == 0 || len(ports) > 2 {
		c.stopSmart()
		return
	}
	if c.smart == nil {
		c.smart = make(map[api.SmartPort]string)
	}
	wanted := make(map[api.SmartPort]*api.NodeInfo)
	for _, p := range ports {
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
			if n.NodeType == "Vmess" {
				err = c.addInboundSubscriptions(c.buildVmessUser(&users), tag)
			} else {
				err = c.addInboundSubscriptions(c.buildVlessUser(&users, ""), tag)
			}
		}
		if err != nil {
			_ = c.removeInbound(tag)
			delete(c.smart, p)
			log.Printf("Smart port %d user sync failed, retrying on next sync", p.Port)
		}
	}
}
