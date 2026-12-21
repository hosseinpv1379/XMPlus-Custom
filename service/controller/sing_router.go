package controller

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	sb "github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xn "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

// These two sing-box inbounds only call the extended stream and packet
// methods. Xray retains ownership of routing, user counters and limits.
type singRouter struct {
	adapter.Router
	dispatcher routing.Dispatcher
	tag        string
}

func (r *singRouter) dispatch(ctx context.Context, m adapter.InboundContext, d M.Socksaddr, network xn.Network) (*transport.Link, error) {
	if m.User == "" || !m.Source.IsIP() || !d.IsValid() || d.Port == 0 || ctx.Err() != nil {
		return nil, errors.New("invalid sing-box session")
	}
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: r.tag, Name: m.InboundType, User: &protocol.MemoryUser{Email: m.User}, Source: xn.UDPDestination(xn.IPAddress(m.Source.Addr.AsSlice()), xn.Port(m.Source.Port))})
	return r.dispatcher.Dispatch(ctx, xn.Destination{Network: network, Address: xn.ParseAddress(d.AddrString()), Port: xn.Port(d.Port)})
}

func (r *singRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, m adapter.InboundContext, done N.CloseHandlerFunc) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer conn.Close()
	l, err := r.dispatch(ctx, m, m.Destination, xn.Network_TCP)
	if done != nil {
		defer func() { done(err) }()
	}
	if err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { conn.Close(); common.Interrupt(l.Reader); common.Interrupt(l.Writer) })
	defer func() {
		if stop() {
			common.Interrupt(l.Reader)
			common.Interrupt(l.Writer)
		}
	}()
	go func() {
		e := buf.Copy(buf.NewReader(conn), l.Writer)
		common.Close(l.Writer)
		if e != nil {
			cancel()
		}
	}()
	err = buf.Copy(l.Reader, buf.NewWriter(conn))
}

func (r *singRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, done N.CloseHandlerFunc) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer conn.Close()
	var err error
	if done != nil {
		defer func() { done(err) }()
	}
	links := make(map[M.Socksaddr]*transport.Link)
	defer func() {
		for _, l := range links {
			common.Interrupt(l.Reader)
			common.Interrupt(l.Writer)
		}
	}()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	packet := sb.NewSize(65535)
	defer packet.Release()
	for {
		packet.Reset()
		conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		var d M.Socksaddr
		d, err = conn.ReadPacket(packet)
		if err != nil {
			return
		}
		l := links[d]
		if l == nil {
			if len(links) >= 64 {
				return
			}
			l, err = r.dispatch(ctx, m, d, xn.Network_UDP)
			if err != nil {
				return
			}
			links[d] = l
			go func(l *transport.Link, addr M.Socksaddr) {
				defer cancel()
				for {
					data, e := l.Reader.ReadMultiBuffer()
					for i, b := range data {
						out := sb.NewSize(int(b.Len()))
						out.Write(b.Bytes())
						b.Release()
						if conn.WritePacket(out, addr) != nil {
							buf.ReleaseMulti(data[i+1:])
							return
						}
					}
					if e != nil {
						return
					}
				}
			}(l, d)
		}
		b := buf.NewWithSize(int32(packet.Len()))
		b.Write(packet.Bytes())
		err = l.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
		if err != nil {
			return
		}
	}
}
