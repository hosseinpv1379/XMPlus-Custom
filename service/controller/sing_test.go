package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
	"github.com/XMPlusDev/XMPlus/utility/mylego"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
)

func TestSingRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"test.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	check(t, err)
	raw, err := x509.MarshalECPrivateKey(key)
	check(t, err)
	check(t, os.WriteFile(dir+"/cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	check(t, os.WriteFile(dir+"/key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}), 0600))
	cfg := &Config{CertConfig: &mylego.CertConfig{CertFile: dir + "/cert", KeyFile: dir + "/key"}}
	target, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer target.Close()
	go func() {
		for {
			c, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	check(t, err)
	defer udp.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, e := udp.ReadFrom(b)
			if e != nil {
				return
			}
			udp.WriteTo(b[:n], a)
		}
	}()
	for _, advanced := range []bool{false, true} {
		for _, proto := range []string{"hysteria", "hysteria2"} {
			t.Run(proto, func(t *testing.T) {
				l, err := net.ListenPacket("udp", "127.0.0.1:0")
				check(t, err)
				port := l.LocalAddr().(*net.UDPAddr).Port
				o := api.SingOptions{Protocol: proto, Up: 100, Down: 100, Obfs: "demo-obfs"}
				if proto == "hysteria2" {
					o.Masquerade = "Welcome"
				}
				var hops []string
				if advanced {
					extra, e := net.ListenPacket("udp", "127.0.0.1:0")
					check(t, e)
					alt := strconv.Itoa(extra.LocalAddr().(*net.UDPAddr).Port)
					extra.Close()
					o.Ports = strconv.Itoa(port) + "," + alt
					o.Interval = 5
					hops = []string{strconv.Itoa(port) + ":" + strconv.Itoa(port), alt + ":" + alt}
					o.QUIC = api.SingQUIC{Idle: 45, Keep: 4, Stream: 4, Connection: 12, Packet: 1250, Streams: 50, NoPMTU: true}
					if proto == "hysteria2" {
						o.BBR = "conservative"
						o.Ignore = true
						o.MaxInterval = 6
						o.Masquerade = ""
						o.Proxy = "https://example.org"
						o.Rewrite = true
					}
				}
				l.Close()
				node := &api.NodeInfo{NodeType: "Vless", Port: strconv.Itoa(port), ListenIP: "127.0.0.1", Transport: "tcp", SmartPorts: []api.SmartPort{{Kind: proto + "-udp:secure", Port: port, Security: "tls", SNI: "test.example", Sing: o}}}
				in, err := InboundBuilder(cfg, node, "in")
				check(t, err)
				out, err := OutboundBuilder(cfg, node, "direct")
				check(t, err)
				local, err := (&conf.FreedomConfig{FinalRules: []*conf.FreedomFinalRuleConfig{{Action: "allow", IP: &conf.StringList{"127.0.0.1/32"}}}}).Build()
				check(t, err)
				out.ProxySettings = serial.ToTypedMessage(local)
				server := instance(t, in, out)
				users := []api.SubscriptionInfo{{UID: 1, Email: "node@example.org", UUID: "dc64f7e0-96ab-4743-8a26-98c05298a111", DeviceLimit: 1, SpeedLimit: 10000000}}
				c := &Controller{config: cfg, nodeInfo: node, Tag: "in", subscriptionList: &users, dispatcher: server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher), stm: server.GetFeature(stats.ManagerType()).(stats.Manager)}
				check(t, c.AddInboundLimiter("in", 0, &users, nil))
				if proto == "hysteria2" {
					node.NodeType, node.Transport, node.TLSType, node.CertMode, node.CertDomain, node.Sing = proto, "udp", "tls", "file", "test.example", o
					node.SmartPorts = nil
				}
				check(t, c.syncSing(false))
				defer c.stopSing()
				logger := log.NewNOPFactory().Logger()
				ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
				defer cancel()
				scope := adapter.NewScope(ctx, logger)
				defer scope.Close()
				opts := option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(port)}
				tls := option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "test.example", CertificatePath: dir + "/cert"}}
				newClient := func(password string) adapter.Outbound {
					var err error
					var client adapter.Outbound
					if proto == "hysteria" {
						client, err = hysteria.NewOutbound(ctx, nil, logger, "test", option.HysteriaOutboundOptions{ServerPorts: hops, HopInterval: badoption.Duration(5 * time.Second), ServerOptions: opts, OutboundTLSOptionsContainer: tls, UpMbps: 100, DownMbps: 100, AuthString: password, Obfs: o.Obfs})
					} else {
						client, err = hysteria2.NewOutbound(ctx, nil, logger, "test", option.Hysteria2OutboundOptions{ServerPorts: hops, HopInterval: badoption.Duration(5 * time.Second), BBRProfile: o.BBR, ServerOptions: opts, OutboundTLSOptionsContainer: tls, UpMbps: 100, DownMbps: 100, Password: password, Obfs: &option.Hysteria2Obfs{Type: "salamander", Password: o.Obfs}})
					}
					check(t, err)
					check(t, scope.Start("client", client.(adapter.Lifecycle), adapter.StartStateInitialize))
					return client
				}
				client := newClient(users[0].UUID)
				for _, a := range []net.Addr{target.Addr(), udp.LocalAddr()} {
					conn, e := client.DialContext(ctx, a.Network(), M.SocksaddrFromNet(a))
					check(t, e)
					conn.SetDeadline(time.Now().Add(4 * time.Second))
					_, e = conn.Write([]byte("hello"))
					check(t, e)
					data := make([]byte, 5)
					_, e = io.ReadFull(conn, data)
					check(t, e)
					for range 2 {
						devices, err := c.GetOnlineDevice(c.Tag)
						check(t, err)
						if len(*devices) != 1 || (*devices)[0] != (api.OnlineIP{UID: 1, IP: "127.0.0.1"}) {
							t.Fatalf("%s missing active IP: %v", a.Network(), *devices)
						}
					}
					if a.Network() == "tcp" {
						users = append(users, api.SubscriptionInfo{UID: 2, Email: "new@example.org", UUID: "dc64f7e0-96ab-4743-8a26-98c05298a222"})
						var second net.Conn
						for _, change := range []string{"purchase", "renewal", "removal"} {
							switch change {
							case "renewal":
								users[1].SpeedLimit = 2000000
							case "removal":
								users = users[:1]
							}
							check(t, c.syncSing(true))
							if change == "purchase" {
								second, e = newClient(users[1].UUID).DialContext(ctx, "tcp", M.SocksaddrFromNet(a))
								check(t, e)
								defer second.Close()
								second.SetDeadline(time.Now().Add(3 * time.Second))
							}
							if change != "removal" {
								_, e = second.Write([]byte("world"))
								check(t, e)
								_, e = io.ReadFull(second, data)
								check(t, e)
								if string(data) != "world" {
									t.Fatal("new subscription echo mismatch")
								}
							} else {
								second.Write([]byte("world"))
								if _, e = second.Read(data); e == nil {
									t.Fatal("removed subscription still active")
								}
							}
							if _, e = conn.Write([]byte("hello")); e != nil {
								t.Fatalf("%s interrupted write: %v", change, e)
							}
							if _, e = io.ReadFull(conn, data); e != nil || string(data) != "hello" {
								t.Fatalf("%s interrupted echo: %v", change, e)
							}
						}
					}
					if advanced && a.Network() == "tcp" {
						conn.SetDeadline(time.Now().Add(11 * time.Second))
						time.Sleep(6 * time.Second)
						_, e = conn.Write([]byte("hello"))
						check(t, e)
						_, e = io.ReadFull(conn, data)
						check(t, e)
					}
					conn.Close()
					if string(data) != "hello" {
						t.Fatal("echo mismatch")
					}
				}
				for _, dir := range []string{"uplink", "downlink"} {
					counter := c.stm.GetCounter("user>>>" + c.buildUserTag(&users[0]) + ">>>traffic>>>" + dir)
					if counter == nil || counter.Value() != map[bool]int64{true: 30, false: 25}[advanced] {
						t.Fatalf("incorrect %s accounting", dir)
					}
				}
				if bucket, limited, _ := c.dispatcher.Limiter.GetUserBucket(c.Tag, c.buildUserTag(&users[0]), "127.0.0.1"); !limited || bucket == nil {
					t.Fatal("missing user rate limit")
				}
				if _, _, reject := c.dispatcher.Limiter.GetUserBucket(c.Tag, c.buildUserTag(&users[0]), "192.0.2.1"); !reject {
					t.Fatal("shared device limit ignored")
				}
				users = nil
				check(t, c.syncSing(true))
				denied, e := client.DialContext(ctx, "tcp", M.SocksaddrFromNet(target.Addr()))
				if e == nil {
					defer denied.Close()
					denied.SetDeadline(time.Now().Add(time.Second))
					denied.Write([]byte("x"))
					if _, e = denied.Read(make([]byte, 1)); e == nil {
						t.Fatal("revoked session still active")
					}
				}
			})
		}
	}
}
