// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package e2e

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The test program under other names plays the programs whose traffic is split.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		probe(os.Args[2:])
		return
	}
	os.Exit(m.Run())
}

const patience = 1500 * time.Millisecond

// probe prints the name of the world that answers.
//
//	probe tcp|udp|sendto <address> [<own address>]
//	probe dual-tcp|dual-udp <address>
//	probe hold <address>   once more for every line of input
//	probe lookup <name>
//	probe ping <address>   waits for no answer
func probe(args []string) {
	own := ""
	if len(args) > 2 {
		own = args[2]
	}
	answer, err := "", error(nil)
	switch kind, to := args[0], args[1]; kind {
	case "tcp", "udp":
		answer, err = connected(kind, to, own)
	case "sendto":
		answer, err = sendto(to, own)
	case "dual-tcp", "dual-udp":
		answer, err = dualStack(kind, netip.MustParseAddrPort(to))
	case "lookup":
		var found []string
		found, err = net.DefaultResolver.LookupHost(context.Background(), to)
		answer = strings.Join(found, " ")
	case "ping":
		err = ping(netip.MustParseAddr(to))
	case "hold":
		hold(to)
		return
	}
	fmt.Println(strings.TrimSpace(answer))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

func connected(network, to, own string) (string, error) {
	d := net.Dialer{Timeout: patience}
	if own != "" && network == "tcp" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(own)}
	} else if own != "" {
		d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(own)}
	}
	c, err := d.Dial(network, to)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(patience))
	if network == "udp" {
		if _, err := c.Write([]byte("?")); err != nil {
			return "", err
		}
	}
	return bufio.NewReader(c).ReadString('\n')
}

func sendto(to, own string) (string, error) {
	address, err := net.ResolveUDPAddr("udp", to)
	if err != nil {
		return "", err
	}
	network := "udp4"
	if address.IP.To4() == nil {
		network = "udp6"
	}
	c, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(own)})
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(patience))
	if _, err := c.WriteTo([]byte("?"), address); err != nil {
		return "", err
	}
	buf := make([]byte, 2048)
	n, _, err := c.ReadFrom(buf)
	return string(buf[:n]), err
}

// dualStack reaches an IPv4 address from an IPv6 socket, as many programs do
// and Go does not.
func dualStack(kind string, to netip.AddrPort) (string, error) {
	const v6Only, receiveTimeout = 27, 0x1006
	typ, protocol := windows.SOCK_STREAM, windows.IPPROTO_TCP
	if kind == "dual-udp" {
		typ, protocol = windows.SOCK_DGRAM, windows.IPPROTO_UDP
	}
	s, err := windows.Socket(windows.AF_INET6, typ, protocol)
	if err != nil {
		return "", err
	}
	defer windows.Closesocket(s)
	// Windows itself would try to connect for 21 seconds.
	defer time.AfterFunc(patience, func() { windows.Closesocket(s) }).Stop()
	windows.SetsockoptInt(s, windows.IPPROTO_IPV6, v6Only, 0)
	ms := uint32(patience.Milliseconds())
	windows.Setsockopt(s, windows.SOL_SOCKET, receiveTimeout, (*byte)(unsafe.Pointer(&ms)), 4)
	address := &windows.SockaddrInet6{Port: int(to.Port()), Addr: to.Addr().As16()}

	buf := make([]byte, 2048)
	in := windows.WSABuf{Len: uint32(len(buf)), Buf: &buf[0]}
	var n, flags uint32
	if kind == "dual-udp" {
		if err := windows.Sendto(s, []byte("?"), 0, address); err != nil {
			return "", err
		}
		var from windows.RawSockaddrAny
		size := int32(unsafe.Sizeof(from))
		err = windows.WSARecvFrom(s, &in, 1, &n, &flags, &from, &size, nil, nil)
	} else {
		if err := windows.Connect(s, address); err != nil {
			return "", err
		}
		err = windows.WSARecv(s, &in, 1, &n, &flags, nil, nil)
	}
	return string(buf[:n]), err
}

func ping(to netip.Addr) error {
	iphlpapi := windows.NewLazySystemDLL("iphlpapi.dll")
	handle, _, err := iphlpapi.NewProc("IcmpCreateFile").Call()
	if windows.Handle(handle) == windows.InvalidHandle {
		return err
	}
	address, question, reply := to.As4(), [1]byte{'?'}, [256]byte{}
	_, _, err = iphlpapi.NewProc("IcmpSendEcho").Call(handle, uintptr(binary.LittleEndian.Uint32(address[:])),
		uintptr(unsafe.Pointer(&question)), unsafe.Sizeof(question), 0,
		uintptr(unsafe.Pointer(&reply)), unsafe.Sizeof(reply), 200)
	return err
}

func hold(to string) {
	c, err := net.DialTimeout("tcp", to, patience)
	if err != nil {
		fmt.Println()
		return
	}
	answers := bufio.NewReader(c)
	name, _ := answers.ReadString('\n')
	fmt.Print(name)
	for lines := bufio.NewScanner(os.Stdin); lines.Scan(); {
		c.SetDeadline(time.Now().Add(patience))
		fmt.Fprint(c, name)
		answer, _ := answers.ReadString('\n')
		fmt.Println(strings.TrimSpace(answer))
	}
}

// install copies the test program to a path, where it is a program of its own.
func install(t *testing.T, path ...string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(path...)
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return to
}

// ask runs a probe of a program.
func ask(program string, args ...string) (answer, problem string) {
	var stderr strings.Builder
	cmd := exec.Command(program, append([]string{"probe"}, args...)...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", err.Error()
	}
	return strings.TrimSpace(string(out)), strings.TrimSpace(stderr.String())
}

// goes checks where a program's traffic for an address ends up, in every way
// a program can send it. The empty world is nowhere.
type goes struct {
	program, to, world string
}

func check(t *testing.T, list ...goes) {
	t.Helper()
	var wait sync.WaitGroup
	for _, g := range list {
		kinds := []string{"tcp", "udp", "sendto"}
		if !strings.HasPrefix(g.to, "[") {
			kinds = append(kinds, "dual-tcp", "dual-udp")
		}
		for _, kind := range kinds {
			wait.Go(func() {
				if got, problem := ask(g.program, kind, g.to); got != g.world {
					t.Errorf("%s, %s to %s: got %q, want %q %s", filepath.Base(g.program), kind, g.to, got, g.world, problem)
				}
			})
		}
	}
	wait.Wait()
}

// find checks what a program finds under a name. A server that is out of reach
// must not keep it waiting.
func find(t *testing.T, program, name, want string) {
	t.Helper()
	start := time.Now()
	got, problem := ask(program, "lookup", name)
	if took := time.Since(start); got != want || took > 2*time.Second {
		t.Errorf("%s finds %q for %s after %v, want %q %s", filepath.Base(program), got, name, took.Round(time.Millisecond), want, problem)
	}
}

// eventually is for what follows a change of the network.
func eventually(t *testing.T, g goes) {
	t.Helper()
	start := time.Now()
	for {
		got, problem := ask(g.program, "tcp", g.to)
		if got == g.world {
			t.Logf("%s to %s: %q after %v", filepath.Base(g.program), g.to, got, time.Since(start).Round(10*time.Millisecond))
			return
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("%s to %s: still %q, want %q %s", filepath.Base(g.program), g.to, got, g.world, problem)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// held is a connection that a program keeps open.
type held struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Scanner
}

func keepOpen(t *testing.T, program, to string) *held {
	t.Helper()
	h := &held{cmd: exec.Command(program, "probe", "hold", to)}
	h.in, _ = h.cmd.StdinPipe()
	out, _ := h.cmd.StdoutPipe()
	h.out = bufio.NewScanner(out)
	if err := h.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.in.Close(); h.cmd.Wait() })
	h.out.Scan()
	if h.out.Text() == "" {
		t.Fatalf("%s could not connect to %s", filepath.Base(program), to)
	}
	return h
}

func (h *held) alive() bool {
	fmt.Fprintln(h.in)
	return h.out.Scan() && h.out.Text() != ""
}
