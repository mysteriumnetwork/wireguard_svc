// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const mtu = 1420

// world is all the addresses there are, seen from one network: whatever a
// program connects to answers with the name of the world. So the answer tells
// which way the program went.
type world struct {
	name  string
	stack *stack.Stack
	link  *channel.Endpoint
	asked atomic.Int32 // questions to its DNS servers
	delay atomic.Int64 // of their answers
	pings atomic.Int32
	luid  winipcfg.LUID
}

func newWorld(t *testing.T, name string) *world {
	t.Helper()
	w := &world{name: name, link: channel.New(1024, mtu, "")}
	w.answerAfter(100 * time.Millisecond)
	w.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := w.stack.CreateNIC(1, w.link); err != nil {
		t.Fatal(err)
	}
	w.stack.SetPromiscuousMode(1, true)
	w.stack.SetSpoofing(1, true)
	w.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})

	w.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(w.stack, 0, 1024, func(r *tcp.ForwarderRequest) {
		var queue waiter.Queue
		end, err := r.CreateEndpoint(&queue)
		r.Complete(err != nil)
		if err != nil {
			return
		}
		c := gonet.NewTCPConn(&queue, end)
		go func() {
			defer c.Close()
			fmt.Fprintln(c, w.name)
			io.Copy(c, c)
		}()
	}).HandlePacket)
	w.stack.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(w.stack, func(r *udp.ForwarderRequest) bool {
		var queue waiter.Queue
		end, err := r.CreateEndpoint(&queue)
		if err != nil {
			return false
		}
		c := gonet.NewUDPConn(&queue, end)
		go func() {
			defer c.Close()
			buf := make([]byte, 2048)
			for {
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				if r.ID().LocalPort == 53 && string(buf[:n]) != "?" {
					// The tunnel's server is in the tunnel only.
					if w.name == "vpn" || r.ID().LocalAddress.String() != "10.99.0.1" {
						w.answer(c, buf[:n])
					}
					continue
				}
				fmt.Fprintln(c, w.name)
			}
		}()
		return true
	}).HandlePacket)
	return w
}

// answerAfter says how far away the DNS servers are. Some questions should always
// be on their way.
func (w *world) answerAfter(delay time.Duration) { w.delay.Store(int64(delay)) }

// answer knows names below .example only, and some of them to be missing. The
// machine's real DNS servers have to take care of the others.
func (w *world) answer(c io.Writer, question []byte) {
	name := bytes.Index(question, []byte("\x07example\x00"))
	if name < 0 || len(question) < name+13 {
		return
	}
	w.asked.Add(1)
	time.Sleep(time.Duration(w.delay.Load()))
	end := name + 13 // of the question: the name, its type and class
	a := append([]byte(nil), question[:end]...)
	copy(a[2:], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
	if bytes.Contains(question, []byte("missing")) {
		a[3] |= 3
	} else if question[end-3] == 1 { // an IPv4 address is asked for
		a[7] = 1
		a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 198, 51, 100, 53)
	}
	c.Write(a)
}

func (w *world) inject(packet []byte) {
	if len(packet) == 0 {
		return
	}
	protocol := header.IPv4ProtocolNumber
	if packet[0]>>4 == 6 {
		protocol = header.IPv6ProtocolNumber
	} else if ip := header.IPv4(packet); ip.TransportProtocol() == header.ICMPv4ProtocolNumber && header.ICMPv4(ip.Payload()).Type() == header.ICMPv4Echo {
		w.pings.Add(1)
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), packet...))})
	w.link.InjectInbound(protocol, p)
	p.DecRef()
}

// next is the next packet from this world, nil at its end.
func (w *world) next(ctx context.Context) []byte {
	p := w.link.ReadContext(ctx)
	if p == nil {
		return nil
	}
	defer p.DecRef()
	return p.ToView().AsSlice()
}

// plug connects the world to the machine by a network adapter.
func (w *world) plug(t *testing.T, id windows.GUID, addresses ...string) {
	t.Helper()
	tun.WintunTunnelType = "End-to-end test"
	tun.WintunStaticRequestedGUID = &id
	device, err := tun.CreateTUN("e2e "+w.name, mtu)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); device.Close() })
	w.luid = winipcfg.LUID(device.(*tun.NativeTun).LUID())

	go func() {
		bufs, sizes := make([][]byte, device.BatchSize()), make([]int, device.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, 65535)
		}
		for {
			n, err := device.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := range n {
				w.inject(bufs[i][:sizes[i]])
			}
		}
	}()
	go func() {
		for p := w.next(ctx); p != nil; p = w.next(ctx) {
			device.Write([][]byte{p}, 0)
		}
	}()

	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		row, err := w.luid.IPInterface(family)
		if err != nil {
			t.Fatal(err)
		}
		row.UseAutomaticMetric = false
		row.Metric = 1
		row.DadTransmits = 0
		row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		if family == windows.AF_INET {
			row.SitePrefixLength = 0
		}
		if err := row.Set(); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range addresses {
		if err := w.luid.AddIPAddress(netip.MustParsePrefix(a)); err != nil {
			t.Fatalf("%s: %v", a, err)
		}
	}
}

func (w *world) route(t *testing.T, to, by string, metric uint32) {
	t.Helper()
	if err := w.luid.AddRoute(netip.MustParsePrefix(to), netip.MustParseAddr(by), metric); err != nil {
		t.Fatalf("%s: route %s: %v", w.name, to, err)
	}
}

func (w *world) unroute(t *testing.T, to, by string) {
	t.Helper()
	if err := w.luid.DeleteRoute(netip.MustParsePrefix(to), netip.MustParseAddr(by)); err != nil {
		t.Fatalf("%s: remove route %s: %v", w.name, to, err)
	}
}

// inside is the world as the network interface of a WireGuard server.
type inside struct {
	*world
	ctx    context.Context
	cancel context.CancelFunc
	events chan tun.Event
}

func (w *world) inside() *inside {
	i := &inside{world: w, events: make(chan tun.Event, 1)}
	i.ctx, i.cancel = context.WithCancel(context.Background())
	i.events <- tun.EventUp
	return i
}

func (i *inside) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	p := i.next(i.ctx)
	if p == nil {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], p)
	return 1, nil
}

func (i *inside) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		i.inject(b[offset:])
	}
	return len(bufs), nil
}

func (i *inside) File() *os.File           { return nil }
func (i *inside) MTU() (int, error)        { return mtu, nil }
func (i *inside) Name() (string, error)    { return i.name, nil }
func (i *inside) Events() <-chan tun.Event { return i.events }
func (i *inside) BatchSize() int           { return 1 }
func (i *inside) Close() error             { i.cancel(); return nil }
