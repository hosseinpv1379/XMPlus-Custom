package controller

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/XMPlusDev/XMPlus/internal/livequic"
	hy "github.com/XMPlusDev/XMPlus/internal/livequic/hysteria"
	hy2 "github.com/XMPlusDev/XMPlus/internal/livequic/hysteria2"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	quic "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/hysteria"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Use sing-box's QUIC services directly for custom packet listeners and
// the restricted reverse proxy. The controller still owns the TLS lifecycle.
type advancedHandler struct {
	router *singRouter
	proto  string
}

func (h advancedHandler) metadata(ctx context.Context, src, dst M.Socksaddr) adapter.InboundContext {
	user, _ := auth.UserFromContext[string](ctx)
	return adapter.InboundContext{Source: src, Destination: dst, InboundType: h.proto, Inbound: h.router.tag, User: user}
}
func (h advancedHandler) NewConnectionEx(ctx context.Context, c net.Conn, src, dst M.Socksaddr, done N.CloseHandlerFunc) {
	h.router.RouteConnectionEx(ctx, c, h.metadata(ctx, src, dst), done)
}
func (h advancedHandler) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, src, dst M.Socksaddr, done N.CloseHandlerFunc) {
	h.router.RoutePacketConnectionEx(ctx, c, h.metadata(ctx, src, dst), done)
}

type quicService interface {
	Start(net.PacketConn) error
	Close() error
}

func startQUIC(scope *adapter.Scope, logger log.ContextLogger, router *singRouter, ip string, ports []int, o api.SingOptions, t option.InboundTLSOptions, users *livequic.Users[string]) error {
	ctx := scope.Context()
	cfg, err := tls.NewServer(ctx, logger, t)
	if err != nil {
		return err
	}
	if err = cfg.Start(); err != nil {
		return err
	}
	scope.Add(cfg.Close)
	handler := advancedHandler{router, o.Protocol}
	q := o.QUIC
	opts := quic.QUICOptions{IdleTimeout: time.Duration(q.Idle) * time.Second, KeepAlivePeriod: time.Duration(q.Keep) * time.Second, StreamReceiveWindow: uint64(q.Stream) << 20, ConnectionReceiveWindow: uint64(q.Connection) << 20, MaxConcurrentStreams: q.Streams, InitialPacketSize: q.Packet, DisablePathMTUDiscovery: q.NoPMTU}
	send, receive := uint64(o.Up)*hysteria.MbpsToBps, uint64(o.Down)*hysteria.MbpsToBps
	var srv quicService
	if o.Protocol == "hysteria" {
		service, e := hy.NewService[string](hy.ServiceOptions{Context: ctx, Logger: logger, TLSConfig: cfg, Handler: handler, QUICOptions: opts, UDPTimeout: C.UDPTimeout, SendBPS: send, ReceiveBPS: receive, XPlusPassword: o.Obfs})
		if e != nil {
			return e
		}
		service.Users = users
		srv = service
	} else {
		var mask http.Handler
		if o.Proxy != "" {
			proxy, transport, e := masqueradeProxy(o.Proxy, o.Rewrite)
			if e != nil {
				return e
			}
			mask = proxy
			scope.Add(func() error { transport.CloseIdleConnections(); return nil })
		} else if o.Masquerade != "" {
			mask = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Write([]byte(o.Masquerade))
			})
		}
		// Hysteria2 selects BBR with zero server bandwidth and no client rates.
		// Ignore with nonzero rates instead requires a bandwidth-aware client.
		if o.BBR != "" {
			send, receive = 0, 0
		}
		service, e := hy2.NewService[string](hy2.ServiceOptions{Context: ctx, Logger: logger, TLSConfig: cfg, Handler: handler, QUICOptions: opts, UDPTimeout: C.UDPTimeout, SendBPS: send, ReceiveBPS: receive, SalamanderPassword: o.Obfs, BBRProfile: o.BBR, IgnoreClientBandwidth: o.Ignore, MasqueradeHandler: mask})
		if e != nil {
			return e
		}
		service.Users = users
		srv = service
	}
	socket, err := listenHops(ip, ports)
	if err != nil {
		return err
	}
	scope.Add(socket.Close)
	if err = srv.Start(socket); err != nil {
		return err
	}
	scope.Add(srv.Close)
	return nil
}
