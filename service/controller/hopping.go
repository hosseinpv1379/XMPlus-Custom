package controller

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
)

func listenerPorts(base int, o api.SingOptions) ([]int, error) {
	if o.Protocol == "hysteria" && (o.Ignore || o.BBR != "" || o.Proxy != "" || o.Rewrite || o.MaxInterval != 0) {
		return nil, errors.New("option requires Hysteria2")
	}
	if o.Proxy != "" && o.Masquerade != "" || o.Proxy == "" && o.Rewrite {
		return nil, errors.New("conflicting masquerade settings")
	}
	switch o.BBR {
	case "", "standard", "conservative", "aggressive":
	default:
		return nil, errors.New("invalid BBR profile")
	}
	q := o.QUIC
	optional := func(v, min, max int) bool { return v == 0 || v >= min && v <= max }
	idle, keep := q.Idle, q.Keep
	if idle == 0 {
		idle = 30
	}
	if keep == 0 {
		keep = 10
	}
	stream, connection := q.Stream, q.Connection
	if stream == 0 {
		stream = 8
	}
	if connection == 0 {
		connection = 20
	}
	if !optional(q.Idle, 5, 600) || !optional(q.Keep, 1, 300) || keep >= idle || !optional(q.Stream, 1, 256) || !optional(q.Connection, 1, 512) || stream > connection || !optional(q.Streams, 1, 65535) || !optional(q.Packet, 1200, 1452) {
		return nil, errors.New("invalid QUIC sizes or timers")
	}
	ports := []int{base}
	if o.Ports == "" {
		if o.Interval != 0 || o.MaxInterval != 0 {
			return nil, errors.New("missing hop ports")
		}
		return ports, nil
	}
	if len(o.Ports) > 2048 || o.Interval < 5 || o.Interval > 3600 || o.MaxInterval != 0 && (o.MaxInterval < o.Interval || o.MaxInterval > 3600) {
		return nil, errors.New("invalid hop interval or port list")
	}
	seen := map[int]bool{}
	for _, part := range strings.Split(o.Ports, ",") {
		a, b, ok := strings.Cut(part, "-")
		if !ok {
			b = a
		}
		lo, e1 := strconv.Atoi(a)
		hi, e2 := strconv.Atoi(b)
		if e1 != nil || e2 != nil || lo < 1 || hi > 65535 || hi < lo || strconv.Itoa(lo) != a || strconv.Itoa(hi) != b {
			return nil, errors.New("invalid hop port range")
		}
		for i := lo; i <= hi; i++ {
			if seen[i] || len(seen) >= 512 {
				return nil, errors.New("duplicate hop port or more than 512 ports")
			}
			seen[i] = true
			if i != base {
				ports = append(ports, i)
			}
		}
	}
	if len(seen) < 2 {
		return nil, errors.New("choose at least two hop ports")
	}
	return ports, nil
}

// Feed every UDP port to the same QUIC service. Keep the receiving socket
// with the peer so replies have the correct source port after a hop.
type hopPeer struct {
	net.Addr
	socket net.PacketConn
}
type hopPacket struct {
	data []byte
	peer hopPeer
	err  error
	ack  chan struct{}
}
type hopListener struct {
	sockets  []net.PacketConn
	packets  chan hopPacket
	done     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	deadline time.Time
	wake     chan struct{}
}

func listenHops(ip string, ports []int) (net.PacketConn, error) {
	h := &hopListener{packets: make(chan hopPacket), done: make(chan struct{}), wake: make(chan struct{})}
	for _, port := range ports {
		c, err := net.ListenPacket("udp", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err != nil {
			h.Close()
			return nil, fmt.Errorf("UDP port %d: %w", port, err)
		}
		h.sockets = append(h.sockets, c)
	}
	if len(ports) == 1 {
		return h.sockets[0], nil
	}
	for _, socket := range h.sockets {
		go h.receive(socket)
	}
	return h, nil
}
func (h *hopListener) receive(s net.PacketConn) {
	data := make([]byte, 2048)
	ack := make(chan struct{})
	for {
		n, peer, err := s.ReadFrom(data)
		if err != nil && errors.Is(err, net.ErrClosed) {
			return
		}
		select {
		case h.packets <- hopPacket{data[:n], hopPeer{peer, s}, err, ack}:
		case <-h.done:
			return
		}
		<-ack
		if err != nil {
			return
		}
	}
}
func (h *hopListener) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		h.mu.Lock()
		deadline, wake := h.deadline, h.wake
		h.mu.Unlock()
		var tick <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			tick = timer.C
		}
		select {
		case p := <-h.packets:
			if timer != nil {
				timer.Stop()
			}
			n := copy(b, p.data)
			p.ack <- struct{}{}
			return n, p.peer, p.err
		case <-h.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-tick:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}
func (h *hopListener) WriteTo(b []byte, a net.Addr) (int, error) {
	peer, ok := a.(hopPeer)
	if !ok {
		return 0, net.InvalidAddrError("unknown UDP peer")
	}
	return peer.socket.WriteTo(b, peer.Addr)
}
func (h *hopListener) LocalAddr() net.Addr { return h.sockets[0].LocalAddr() }
func (h *hopListener) SetReadDeadline(t time.Time) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.deadline = t
	close(h.wake)
	h.wake = make(chan struct{})
	return nil
}
func (h *hopListener) SetWriteDeadline(t time.Time) error {
	for _, s := range h.sockets {
		if e := s.SetWriteDeadline(t); e != nil {
			return e
		}
	}
	return nil
}
func (h *hopListener) SetDeadline(t time.Time) error {
	h.SetReadDeadline(t)
	return h.SetWriteDeadline(t)
}
func (h *hopListener) Close() error {
	h.once.Do(func() {
		close(h.done)
		for _, s := range h.sockets {
			s.Close()
		}
	})
	return nil
}
