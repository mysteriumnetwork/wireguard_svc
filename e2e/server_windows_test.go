// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package e2e

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func newKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// startServer runs a WireGuard server at an address of one world. What comes
// out of its tunnel from the client's addresses gets into another.
func startServer(t *testing.T, at netip.AddrPort, in, out *world, key *ecdh.PrivateKey, client *ecdh.PublicKey, addresses ...string) {
	t.Helper()
	address := tcpip.AddrFromSlice(at.Addr().AsSlice())
	if err := in.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: address.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(out.inside(), &bind{world: in, at: tcpip.FullAddress{NIC: 1, Addr: address, Port: at.Port()}},
		device.NewLogger(device.LogLevelError, "server: "))
	t.Cleanup(server.Close)
	if err := server.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s\n", key.Bytes(), client.Bytes(), strings.Join(addresses, "\nallowed_ip="))); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
}

// bind has the server send and receive in a world.
type bind struct {
	world *world
	at    tcpip.FullAddress
	mu    sync.Mutex
	conn  *gonet.UDPConn
}

func (b *bind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	c, err := gonet.DialUDP(b.world.stack, &b.at, nil, ipv4.ProtocolNumber)
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	b.conn = c
	b.mu.Unlock()
	return []conn.ReceiveFunc{func(packets [][]byte, sizes []int, from []conn.Endpoint) (int, error) {
		n, sender, err := c.ReadFrom(packets[0])
		if err != nil {
			return 0, net.ErrClosed
		}
		sizes[0], from[0] = n, endpoint(sender.(*net.UDPAddr).AddrPort())
		return 1, nil
	}}, b.at.Port, nil
}

func (b *bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}

func (b *bind) Send(packets [][]byte, to conn.Endpoint) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	for _, p := range packets {
		if _, err := c.WriteTo(p, net.UDPAddrFromAddrPort(netip.AddrPort(to.(endpoint)))); err != nil {
			return err
		}
	}
	return nil
}

func (b *bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return endpoint(a), err
}

func (b *bind) SetMark(uint32) error { return nil }
func (b *bind) BatchSize() int       { return 1 }

type endpoint netip.AddrPort

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e endpoint) DstIP() netip.Addr   { return netip.AddrPort(e).Addr() }
func (e endpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e endpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}
