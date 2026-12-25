package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type managedTunnel struct {
	checkMu  sync.Mutex
	recovery recoveryState
	plan     *managedPlan
	digest   [32]byte
	mu       sync.Mutex
	refs     int
	ns       netns.NsHandle
	routes   []netip.Prefix
	ctx      context.Context
	cancel   context.CancelFunc
}
type managedExit struct {
	outbound.Handler
	internet.Dialer
	forward proxy.Outbound
	tunnel  *managedTunnel
	once    sync.Once
}

func (c *Controller) prepareManaged(g *xdispatcher.Generation, entries []managedEntry) error {
	if len(entries) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var exits []*managedExit
	seen := map[wgtypes.Key]bool{}
	for _, e := range entries {
		plan, err := parseManaged(e.raw)
		if err != nil {
			return fmt.Errorf("wg-settings-%d", e.index)
		}
		pub := plan.config.PrivateKey.PublicKey()
		if seen[pub] {
			return fmt.Errorf("wg-duplicate-%d", e.index)
		}
		seen[pub] = true
		base, ok := g.Handlers[e.tag].(interface {
			internet.Dialer
			GetOutbound() proxy.Outbound
		})
		if !ok {
			return errors.New("wg-linux")
		}
		digest := sha256.Sum256(e.raw)
		var t *managedTunnel
		if old := c.panel.generation; old != nil {
			if h, ok := old.Handlers[e.tag].(*managedExit); ok && h.tunnel.digest == digest {
				t = h.tunnel
				t.mu.Lock()
				t.refs++
				t.mu.Unlock()
			}
		}
		if t == nil {
			if err := plan.resolve(ctx); err != nil {
				return fmt.Errorf("wg-endpoint-%d", e.index)
			}
			ns, err := createTunnel(plan)
			if err != nil {
				return fmt.Errorf("wg-linux-%d", e.index)
			}
			lifetime, stop := context.WithCancel(context.Background())
			t = &managedTunnel{plan: plan, recovery: recoveryState{started: time.Now()}, digest: digest, ns: ns, refs: 1, routes: plan.prefixes, ctx: lifetime, cancel: stop}
		}
		h := &managedExit{Handler: g.Handlers[e.tag], Dialer: base, forward: base.GetOutbound(), tunnel: t}
		g.Handlers[e.tag] = h
		check := g.WireGuard[e.tag]
		check.Inspect = t.inspect
		g.WireGuard[e.tag] = check
		exits = append(exits, h)
	}
	g.Retire = func() {
		for _, h := range exits {
			h.release()
		}
	}
	return nil
}

// No named namespace, host address, policy rule, or host route. The netlink
// socket is opened on the host so the outer encrypted UDP socket lives there.
// IFLA_NET_NS_FD places the device directly in the new namespace.
func createTunnel(p *managedPlan) (netns.NsHandle, error) {
	type result struct {
		ns  netns.NsHandle
		err error
	}
	ready := make(chan result)
	go func() {
		runtime.LockOSThread()
		// Exiting locked discards this OS thread, including on setup failure.
		host, err := netlink.NewHandle(unix.NETLINK_ROUTE)
		if err != nil {
			ready <- result{netns.None(), err}
			return
		}
		defer host.Close()
		ns, err := netns.New()
		if err == nil {
			err = configureTunnel(host, ns, p)
			if err != nil {
				ns.Close()
			}
		}
		ready <- result{ns, err}
	}()
	r := <-ready
	return r.ns, r.err
}

const privateLink = "xmwg0"

func configureTunnel(host *netlink.Handle, ns netns.NsHandle, p *managedPlan) error {
	attr := netlink.NewLinkAttrs()
	// RTM_NEWLINK checks for name collisions in the request namespace
	// even when the target namespace is supplied.
	attr.Name = "xmw" + rand.Text()[:12]
	attr.Namespace = netlink.NsFd(ns)
	attr.MTU = p.mtu
	if err := host.LinkAdd(&netlink.Wireguard{LinkAttrs: attr}); err != nil {
		return err
	}
	local, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer local.Close()
	dev, err := local.LinkByName(attr.Name)
	if err != nil || dev.Type() != "wireguard" {
		return errors.New("missing isolated link")
	}
	if err = local.LinkSetName(dev, privateLink); err != nil {
		return err
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()
	device, err := client.Device(privateLink)
	if err != nil || device.Type != wgtypes.LinuxKernel {
		return errors.New("kernel WireGuard unavailable")
	}
	if err = client.ConfigureDevice(privateLink, p.config); err != nil {
		return err
	}
	for _, a := range p.addresses {
		addr := &netlink.Addr{IPNet: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}, Flags: unix.IFA_F_NODAD}
		if err = local.AddrAdd(dev, addr); err != nil {
			return err
		}
	}
	if err = local.LinkSetUp(dev); err != nil {
		return err
	}
	for _, r := range p.prefixes {
		dst := &net.IPNet{IP: r.Addr().AsSlice(), Mask: net.CIDRMask(r.Bits(), r.Addr().BitLen())}
		if err = local.RouteAdd(&netlink.Route{LinkIndex: dev.Attrs().Index, Dst: dst}); err != nil {
			return err
		}
	}
	return nil
}

func (h *managedExit) release() {
	h.once.Do(func() {
		t := h.tunnel
		t.mu.Lock()
		defer t.mu.Unlock()
		t.refs--
		if t.refs == 0 {
			t.cancel()
			t.ns.Close()
		}
	})
}
func (h *managedExit) Close() error { h.release(); return h.Handler.Close() }

func (h *managedExit) Dispatch(ctx context.Context, link *transport.Link) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	h.tunnel.mu.Lock()
	stop := context.AfterFunc(h.tunnel.ctx, cancel)
	h.tunnel.mu.Unlock()
	defer stop()
	if err := h.forward.Process(ctx, link, h); err != nil {
		session.SubmitOutboundErrorToOriginator(ctx, err)
		common.Interrupt(link.Writer)
	} else {
		common.Close(link.Writer)
	}
	common.Interrupt(link.Reader)
}

func (h *managedExit) Dial(ctx context.Context, d xnet.Destination) (stat.Connection, error) {
	var ips []netip.Addr
	if d.Address.Family().IsDomain() {
		var err error
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", d.Address.Domain())
		if err != nil {
			return nil, err
		}
	} else if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok {
		ips = []netip.Addr{ip}
	}
	t := h.tunnel
	err := errors.New("no WireGuard route")
	for _, ip := range ips {
		ip = ip.Unmap()
		for _, r := range t.routes {
			if !r.Contains(ip) {
				continue
			}
			var conn net.Conn
			conn, err = t.dial(ctx, d.Network, netip.AddrPortFrom(ip, uint16(d.Port)))
			if err == nil {
				return conn, nil
			}
			break
		}
	}
	return nil, err
}

func (t *managedTunnel) dial(ctx context.Context, network xnet.Network, target netip.AddrPort) (net.Conn, error) {
	// Only socket creation needs a locked thread. Restore the original
	// namespace in Control, before waiting for a TCP handshake.
	var conn net.Conn
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		original, e := netns.Get()
		if e != nil {
			err = e
			runtime.UnlockOSThread()
			return
		}
		defer original.Close()
		t.mu.Lock()
		if t.refs == 0 {
			e = net.ErrClosed
		} else {
			e = netns.Set(t.ns)
		}
		t.mu.Unlock()
		if e != nil {
			err = e
			runtime.UnlockOSThread()
			return
		}
		tid := unix.Gettid()
		restored := false
		control := func(_, _ string, raw syscall.RawConn) error {
			if restored || unix.Gettid() != tid {
				return net.ErrClosed
			}
			var bindErr error
			if e := raw.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), privateLink) }); e != nil {
				return e
			}
			if bindErr != nil {
				return bindErr
			}
			if e := netns.Set(original); e != nil {
				return e
			}
			restored = true
			runtime.UnlockOSThread()
			return nil
		}
		family, local := "4", "0.0.0.0:0"
		if target.Addr().Is6() {
			family, local = "6", "[::]:0"
		}
		switch network {
		case xnet.Network_TCP:
			dialer := net.Dialer{Control: control}
			conn, err = dialer.DialContext(ctx, "tcp"+family, target.String())
		case xnet.Network_UDP:
			lc := net.ListenConfig{Control: control}
			var pc net.PacketConn
			pc, err = lc.ListenPacket(ctx, "udp"+family, local)
			if err == nil {
				conn = &xnet.PacketConnWrapper{PacketConn: pc, Dest: net.UDPAddrFromAddrPort(target)}
			}
		default:
			err = net.ErrClosed
		}
		if !restored {
			if netns.Set(original) == nil {
				runtime.UnlockOSThread()
			}
			if conn != nil {
				conn.Close()
				conn = nil
			}
			if err == nil {
				err = net.ErrClosed
			}
		}
	}()
	<-done
	return conn, err
}

func latestHandshake(name string) int64 {
	client, err := wgctrl.New()
	if err != nil {
		return -1
	}
	defer client.Close()
	device, err := client.Device(name)
	if err != nil || len(device.Peers) == 0 {
		return -1
	}
	var latest int64
	for _, p := range device.Peers {
		latest = max(latest, p.LastHandshakeTime.Unix())
	}
	return latest
}

func nativeInspector(name string) func(context.Context, bool) (int64, int64) {
	return func(context.Context, bool) (int64, int64) { return latestHandshake(name), 0 }
}

// Use a disposable OS thread, as in createTunnel. Never move a worker or its
// cached sockets into the tunnel namespace.
func (t *managedTunnel) handshake() int64 {
	done := make(chan int64, 1)
	go func() {
		runtime.LockOSThread()
		t.mu.Lock()
		ok := t.refs > 0 && netns.Set(t.ns) == nil
		t.mu.Unlock()
		if !ok {
			done <- -1
			return
		}
		done <- latestHandshake(privateLink)
	}()
	return <-done
}

func (t *managedTunnel) inspect(ctx context.Context, reachable bool) (int64, int64) {
	t.checkMu.Lock()
	defer t.checkMu.Unlock()
	last := t.handshake()
	r := &t.recovery
	if ctx.Err() != nil || t.ctx.Err() != nil || !r.due(time.Now(), t.plan.autoRecover, reachable, last) {
		return last, r.result
	}
	// Re-resolve on the host. Keep the old interface until a replacement is ready.
	timeout, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r.result = -r.attempted.Unix()
	if t.plan.resolve(timeout) != nil {
		return last, r.result
	}
	ns, err := createTunnel(t.plan)
	if err != nil {
		return last, r.result
	}
	latest := t.handshake()
	t.mu.Lock()
	defer t.mu.Unlock()
	if latest < 0 || latest > last || t.refs == 0 || timeout.Err() != nil {
		ns.Close()
		return latest, r.result
	}
	old := t.ns
	t.cancel()
	t.ctx, t.cancel = context.WithCancel(context.Background())
	t.ns = ns
	old.Close()
	r.result = r.attempted.Unix()
	return 0, r.result
}
