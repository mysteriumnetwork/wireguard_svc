// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

// Package e2e runs the real service with the real WireGuard driver against a
// server of its own and looks where programs end up.
package e2e

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/mysteriumnetwork/wireguard_svc/splittunnel"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/windows/ringlogger"
)

const (
	serviceName = "WireGuardServiceTest"
	nameRule    = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\MysteriumWireGuardDns-` + serviceName
	managed     = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`

	far     = "198.51.100.7:7000" // somewhere on the Internet
	far6    = "[2001:db8:100::7]:7000"
	server  = "203.0.113.5"
	nearby  = "192.168.77.9:7000" // in the home network
	nearby6 = "[fd77::9]:7000"
	lab     = "172.30.5.9:7000" // behind another adapter
)

func TestSplitTunneling(t *testing.T) {
	exe := os.Getenv("WIREGUARD_SVC")
	if exe == "" {
		t.Skip("WIREGUARD_SVC is not the path of the service, with wireguard.dll next to it")
	}
	if !splittunnel.Supported() {
		if build := windows.RtlGetVersion().BuildNumber; build < 26100 {
			t.Skipf("Windows build %d cannot split a tunnel", build)
		}
		t.Fatal("this Windows can split a tunnel, and the package does not see it")
	}

	home, laboratory, phone, vpn := newWorld(t, "home"), newWorld(t, "lab"), newWorld(t, "phone"), newWorld(t, "vpn")
	id := windows.GUID{Data1: 0x0d0ca4a3, Data2: 0x6f0b, Data3: 0x4f55, Data4: [8]byte{0x9d, 0x56, 0x6d, 0x5f, 0xd5, 0x8b, 0x1d, 1}}
	home.plug(t, id, "192.168.77.2/24", "fd77::2/64")
	id.Data4[7]++
	laboratory.plug(t, id, "172.30.5.2/24", "192.0.2.200/32")
	id.Data4[7]++
	phone.plug(t, id, "192.168.88.2/24")
	if err := home.luid.SetDNS(windows.AF_INET, []netip.Addr{netip.MustParseAddr("192.168.77.1")}, nil); err != nil {
		t.Fatal(err)
	}

	// What runs already, such as the agent of the CI, stays connected while
	// the machine moves into the test's networks.
	others, err := splittunnel.Start(splittunnel.Config{Mode: splittunnel.Exclude, Programs: running(t), Tunnel: home.luid, Log: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(others.Close)
	home.route(t, "0.0.0.0/0", "192.168.77.1", 0)
	home.route(t, "::/0", "fd77::1", 0)
	t.Cleanup(func() { exec.Command("ipconfig", "/flushdns").Run() })

	clientKey, serverKey := newKey(t), newKey(t)
	startServer(t, netip.MustParseAddrPort(server+":51820"), home, vpn, serverKey, clientKey.PublicKey(), "10.99.0.2/32", "fd00:99::2/128")

	// Names that mean trouble in a configuration file, a path of WFP or both.
	dir := t.TempDir()
	picked := install(t, dir, "Größe, Имя #1 100%", "Picked.exe")
	helper := install(t, dir, "Größe, Имя #1 100%", "app-1.2.3", "ПОМОЩНИК.exe")
	sibling := install(t, dir, "Größe, Имя #1 100% more", "sibling.exe")
	single := install(t, dir, "single", "single.exe")
	other := install(t, dir, "single", "other.exe")
	programs := []string{filepath.Join(dir, "Größe, Имя #1 100%", "*"), single, filepath.Join(dir, "not", "there.exe")}

	const own6 = "fe80::1234:5678:90ab:cdef/128"
	// Everything without a /0, and with a gap.
	most := []string{"::/1", "8000::/1"}
	for _, p := range allBut(netip.MustParseAddr(server)) {
		most = append(most, p.String())
	}
	config := func(own6, extra string, allowed ...string) string {
		if len(allowed) == 0 {
			allowed = most
		}
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32, %s\nDNS = 10.99.0.1\n%s\n\n"+
			"[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = %s\n",
			base64.StdEncoding.EncodeToString(clientKey.Bytes()), own6, extra,
			base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()), server, strings.Join(allowed, ", "))
	}
	exclude, include := config(own6, applications("ExcludedApplications", programs)), config(own6, applications("IncludedApplications", programs))
	service := newService(t, exe)

	listen(t, "0.0.0.0:7001")
	listen(t, "[::]:7001")
	itself := func(program string) []goes {
		return []goes{{program, "127.0.0.1:7001", "itself"}, {program, "[::1]:7001", "itself"}, {program, "192.168.77.2:7001", "itself"}, {program, "172.30.5.2:7001", "itself"},
			{program, "192.0.2.200:7001", "itself"}}
	}
	normal := []goes{{picked, far, "home"}, {picked, far6, "home"}, {other, far, "home"}, {other, far6, "home"}, {picked, nearby, "home"}, {picked, lab, "lab"},
		{picked, "192.168.77.1:53", "home"}}
	// fromTunnel sends from the tunnel's address, which gets a program in there
	// whatever its policy says.
	fromTunnel := func(program, want string) {
		t.Helper()
		for _, kind := range []string{"tcp", "udp", "sendto"} {
			if got, problem := ask(program, kind, far, "10.99.0.2"); got != want {
				t.Errorf("%s, %s from the tunnel's address gets to %q, want %q %s", filepath.Base(program), kind, got, want, problem)
			}
		}
	}

	// pings checks which way a ping takes.
	pings := func(program string, way *world) {
		t.Helper()
		inside, outside := vpn.pings.Load(), home.pings.Load()
		_, problem := ask(program, "ping", "198.51.100.7")
		if inside, outside = vpn.pings.Load()-inside, home.pings.Load()-outside; (inside > 0) != (way == vpn) || (outside > 0) != (way == home) {
			t.Errorf("%s: %d ping(s) in the tunnel and %d outside, want them in %q %s", filepath.Base(program), inside, outside, way.name, problem)
		}
	}

	t.Run("without a tunnel", func(t *testing.T) { check(t, append(itself(picked), normal...)...); pings(picked, home) })

	t.Run("without a split", func(t *testing.T) {
		service.start(t, config(own6, ""))
		defer service.stop(t)
		check(t, append(itself(other), goes{picked, far, "vpn"}, goes{other, far, "vpn"}, goes{other, far6, ""}, goes{other, nearby, "home"}, goes{other, lab, "lab"})...)
	})

	t.Run("exclude", func(t *testing.T) {
		before := keepOpen(t, picked, far)
		service.start(t, exclude)
		defer func() { service.stop(t); check(t, normal...) }()

		for _, program := range []string{picked, helper, single} {
			check(t, append(itself(program), goes{program, far, "home"}, goes{program, far6, "home"},
				goes{program, nearby, "home"}, goes{program, nearby6, "home"}, goes{program, lab, "lab"},
				goes{program, "10.99.0.1:7000", "vpn"})...)
		}
		for _, program := range []string{sibling, other} {
			check(t, append(itself(program), goes{program, far, "vpn"}, goes{program, nearby, "home"}, goes{program, lab, "lab"})...)
		}
		if !before.alive() {
			t.Error("a connection from before the tunnel is gone")
		}
		fromTunnel(picked, "")
		fromTunnel(other, "vpn")
		pings(picked, vpn)
		pings(other, vpn)
		vpn.alone(t, home, picked, "exclude")
		vpn.alone(t, home, other, "exclude-other")

		t.Run("in another network", func(t *testing.T) {
			// The phone's network is better, and then the only one.
			home.unroute(t, "0.0.0.0/0", "192.168.77.1")
			phone.route(t, "0.0.0.0/0", "192.168.88.1", 0)
			eventually(t, goes{picked, far, "phone"})
			check(t, goes{helper, far, "phone"}, goes{helper, nearby, "home"}, goes{helper, "192.168.88.9:7000", "phone"})
			phone.unroute(t, "0.0.0.0/0", "192.168.88.1")
			home.route(t, "0.0.0.0/0", "192.168.77.1", 0)
			eventually(t, goes{picked, far, "home"})
			check(t, goes{helper, far, "home"}, goes{other, far, "vpn"})
		})
	})

	t.Run("include", func(t *testing.T) {
		before, bystander := keepOpen(t, picked, far), keepOpen(t, other, far)
		home.answerAfter(700 * time.Millisecond)
		calm := busy(t, other, "starting")
		service.start(t, include)
		calm()
		home.answerAfter(100 * time.Millisecond)
		defer func() {
			calm := busy(t, other, "stopping")
			service.stop(t)
			calm()
			check(t, normal...)
			home.findsNames(t, other, "after")
		}()

		for _, program := range []string{picked, helper, single} {
			check(t, append(itself(program), goes{program, far, "vpn"}, goes{program, far6, ""},
				goes{program, nearby, "home"}, goes{program, nearby6, "home"}, goes{program, lab, "lab"},
				goes{program, "10.99.0.1:7000", "vpn"}, goes{program, server + ":7000", "home"})...)
		}
		for _, program := range []string{sibling, other} {
			check(t, append(itself(program), goes{program, far, "home"}, goes{program, far6, "home"}, goes{program, nearby, "home"}, goes{program, lab, "lab"},
				goes{program, "10.99.0.1:7000", "vpn"})...)
		}
		if before.alive() {
			t.Error("a connection of a chosen program from before the tunnel is still open")
		}
		if !bystander.alive() {
			t.Error("a connection of another program is gone")
		}
		for _, kind := range []string{"tcp", "udp", "sendto"} {
			if got, _ := ask(picked, kind, far, "192.168.77.2"); got != "" {
				t.Errorf("%s from the address of the home network gets to %q", kind, got)
			}
		}
		// Windows does not tell whose it is.
		pings(picked, home)
		pings(other, home)

		t.Run("names", func(t *testing.T) {
			exec.Command("ipconfig", "/flushdns").Run()
			inside, outside := vpn.asked.Load(), home.asked.Load()
			for i, program := range []string{picked, other, picked} {
				find(t, program, fmt.Sprintf("name%d.example", i), "198.51.100.53")
				find(t, program, fmt.Sprintf("missing%d.example", i), "")
			}
			if rule, err := registry.OpenKey(registry.LOCAL_MACHINE, nameRule, registry.CREATE_SUB_KEY); err != nil {
				t.Errorf("the rule for names: %v", err)
			} else {
				// Below a key that goes with a restart of Windows, all have to.
				if _, _, err := registry.CreateKey(rule, "lasting", registry.READ); !errors.Is(err, windows.ERROR_CHILD_MUST_BE_VOLATILE) {
					t.Errorf("the rule for names outlives a restart of Windows: %v", err)
				}
				rule.Close()
			}
			if vpn.asked.Load() == inside || home.asked.Load() != outside {
				t.Errorf("the tunnel's server was asked %d times, the one outside %d times", vpn.asked.Load()-inside, home.asked.Load()-outside)
			}
			check(t, goes{picked, "192.168.77.1:53", ""}, goes{other, "192.168.77.1:53", "home"})
		})

		t.Run("names without the rule for them", func(t *testing.T) {
			// As if Windows had dropped it.
			service.settle()
			if err := registry.DeleteKey(registry.LOCAL_MACHINE, nameRule); err != nil {
				t.Fatal(err)
			}
			exec.Command("ipconfig", "/flushdns").Run()
			start, outside := time.Now(), home.asked.Load()
			got, _ := ask(picked, "lookup", "name-dropped.example")
			t.Logf("found %q after %v", got, time.Since(start).Round(100*time.Millisecond))
			if home.asked.Load() != outside {
				t.Error("the server outside the tunnel was asked")
			}
			for !exists(nameRule) {
				if time.Since(start) > 15*time.Second {
					t.Fatal("the service does not write it again")
				}
				time.Sleep(100 * time.Millisecond)
			}
			vpn.findsNames(t, other, "again")
		})

		t.Run("after a change of the network", func(t *testing.T) {
			home.unroute(t, "0.0.0.0/0", "192.168.77.1")
			time.Sleep(500 * time.Millisecond)
			check(t, goes{picked, far, ""})
			home.route(t, "0.0.0.0/0", "192.168.77.1", 0)
			eventually(t, goes{picked, far, "vpn"})
			check(t, goes{other, far, "home"})

			// Another private network comes and goes.
			const branch = "10.77.0.9:7000"
			check(t, goes{picked, branch, "vpn"}, goes{other, branch, "home"})
			laboratory.route(t, "10.77.0.0/16", "172.30.5.1", 0)
			eventually(t, goes{picked, branch, "lab"})
			check(t, goes{other, branch, "lab"}, goes{picked, lab, "lab"}, goes{picked, far, "vpn"})
			laboratory.unroute(t, "10.77.0.0/16", "172.30.5.1")
			eventually(t, goes{picked, branch, "vpn"})
			check(t, goes{other, branch, "home"}, goes{picked, lab, "lab"}, goes{picked, far, "vpn"})
			vpn.findsNames(t, picked, "elsewhere")
		})
	})

	t.Run("include with IPv6 in the tunnel", func(t *testing.T) {
		service.start(t, config("fd00:99::2/128", applications("IncludedApplications", programs)))
		defer service.stop(t)
		check(t, goes{picked, far6, "vpn"}, goes{helper, far, "vpn"}, goes{other, far6, "home"})

		// Now the tunnel is the only way there, and still not for everybody.
		home.unroute(t, "::/0", "fd77::1")
		defer home.route(t, "::/0", "fd77::1", 0)
		time.Sleep(500 * time.Millisecond)
		check(t, goes{picked, far6, "vpn"}, goes{other, far6, ""})
	})

	t.Run("with a /0", func(t *testing.T) {
		service.start(t, config(own6, applications("ExcludedApplications", programs), "0.0.0.0/0", "::/0"))
		check(t, goes{picked, far, "home"}, goes{picked, far6, "home"}, goes{helper, nearby, "home"}, goes{other, far, "vpn"}, goes{other, far6, ""})
		service.stop(t)

		service.start(t, config(own6, applications("IncludedApplications", programs), "0.0.0.0/0"))
		defer service.stop(t)
		check(t, goes{picked, far, "vpn"}, goes{picked, far6, ""}, goes{helper, nearby, "home"}, goes{other, far, "home"}, goes{other, far6, "home"})
	})

	t.Run("with a killed service", func(t *testing.T) {
		service.start(t, include)
		service.kill(t)
		eventually(t, goes{picked, far, "home"})
		check(t, normal...)
		for start := time.Now(); exists(nameRule); time.Sleep(20 * time.Millisecond) {
			if time.Since(start) > 5*time.Second {
				t.Fatal("the rule for names is still there")
			}
		}
		home.findsNames(t, other, "killed")
		service.start(t, exclude)
		defer service.stop(t)
		check(t, goes{picked, far, "home"}, goes{other, far, "vpn"})
	})

	t.Run("from one mode to the other and back", func(t *testing.T) {
		for range 2 {
			service.start(t, include)
			check(t, goes{picked, far, "vpn"}, goes{other, far, "home"})
			service.stop(t)
			service.start(t, exclude)
			check(t, goes{picked, far, "home"}, goes{other, far, "vpn"})
			service.stop(t)
		}
	})

	t.Run("that cannot be done", func(t *testing.T) {
		for want, extra := range map[uint32]string{
			2:   "ExcludedApplications = C:\\a.exe\nIncludedApplications = C:\\b.exe",
			100: `IncludedApplications = C:\a.exe, b.exe`,
		} {
			service.configure(t, config(own6, extra))
			service.Start()
			if status := service.wait(t, svc.Stopped); status.ServiceSpecificExitCode != want {
				t.Errorf("%s: exit code %d, want %d", extra, status.ServiceSpecificExitCode, want)
			}
		}
		check(t, normal...)
	})

	// The last one, as Windows goes by the policies from here on.
	t.Run("include on a managed machine", func(t *testing.T) {
		table, there, err := registry.CreateKey(registry.LOCAL_MACHINE, managed, registry.READ)
		if err != nil || there {
			t.Fatalf("the table is there: %v, error: %v", there, err)
		}
		table.Close()
		defer registry.DeleteKey(registry.LOCAL_MACHINE, managed)
		service.start(t, include)
		if exists(nameRule) {
			t.Error("the rule is in the table that Windows ignores")
		}
		vpn.soonFindsNames(t, picked, "managed")
		vpn.findsNames(t, other, "managed-too")
		service.stop(t)
		home.soonFindsNames(t, other, "managed-after")
		service.start(t, include)
		service.kill(t)
		home.soonFindsNames(t, other, "managed-killed")
	})
}

func exists(key string) bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.READ)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

// soonFindsNames is for a change of the policies, which Windows is told about and
// follows when it gets to it.
func (w *world) soonFindsNames(t *testing.T, program, name string) {
	t.Helper()
	start, before := time.Now(), w.asked.Load()
	for i := 0; w.asked.Load() == before; i++ {
		if time.Since(start) > 15*time.Second {
			t.Fatalf("the server of %s is still not asked", w.name)
		}
		ask(program, "lookup", fmt.Sprintf("name-%s-%d.example", name, i))
	}
	t.Logf("%s is asked after %v", w.name, time.Since(start).Round(10*time.Millisecond))
	w.findsNames(t, program, name)
}

// findsNames checks that names are looked up in this world, without delay.
func (w *world) findsNames(t *testing.T, program, name string) {
	t.Helper()
	before := w.asked.Load()
	find(t, program, "name-"+name+".example", "198.51.100.53")
	find(t, program, "missing-"+name+".example", "")
	if w.asked.Load() == before {
		t.Errorf("the server of %s was not asked for the names of %q", w.name, name)
	}
}

// busy has a program look up names without a break until the returned function is
// called. None may be left waiting for a server that it cannot reach any more.
func busy(t *testing.T, program, name string) (calm func()) {
	t.Helper()
	const long = 4 * time.Second
	var stop atomic.Bool
	var wait sync.WaitGroup
	var mu sync.Mutex
	count, longest := 0, time.Duration(0)
	for line := range 4 {
		wait.Go(func() {
			for i := 0; !stop.Load(); i++ {
				start := time.Now()
				got, problem := ask(program, "lookup", fmt.Sprintf("name-%s-%d-%d.example", name, line, i))
				took := time.Since(start)
				mu.Lock()
				count, longest = count+1, max(longest, took)
				mu.Unlock()
				if got == "" || took > long {
					t.Errorf("while %s: found %q after %v %s", name, got, took.Round(time.Millisecond), problem)
				}
			}
		})
	}
	time.Sleep(200 * time.Millisecond)
	return func() {
		t.Helper()
		stop.Store(true)
		wait.Wait()
		t.Logf("while %s: %d lookups, the longest took %v", name, count, longest.Round(time.Millisecond))
	}
}

// applications writes the list as an app has to.
func applications(key string, programs []string) string {
	var list []string
	for _, p := range programs {
		list = append(list, strings.NewReplacer("%", "%25", ",", "%2C", "#", "%23").Replace(p))
	}
	return key + " = " + strings.Join(list, ", ")
}

func allBut(a netip.Addr) (list []netip.Prefix) {
	for bits := 1; bits <= 32; bits++ {
		b := a.As4()
		b[(bits-1)/8] ^= 0x80 >> ((bits - 1) % 8)
		p, _ := netip.AddrFrom4(b).Prefix(bits)
		list = append(list, p)
	}
	return list
}

func listen(t *testing.T, at string) {
	t.Helper()
	network := "tcp4"
	if strings.HasPrefix(at, "[") {
		network = "tcp6"
	}
	l, err := net.Listen(network, at)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.ListenPacket(strings.Replace(network, "tcp", "udp", 1), at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); c.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprintln(c, "itself")
			c.Close()
		}
	}()
	go func() {
		buf := make([]byte, 100)
		for {
			_, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			c.WriteTo([]byte("itself\n"), from)
		}
	}()
}

// running returns the programs of this machine. The service that looks up names
// is not among them, nor is the test: they have to see the test's networks.
func running(t *testing.T) (paths []string) {
	t.Helper()
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if entry.ProcessID == uint32(os.Getpid()) {
			continue
		}
		process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID)
		if err != nil {
			continue
		}
		buf := make([]uint16, 1024)
		size := uint32(len(buf))
		if windows.QueryFullProcessImageName(process, 0, &buf[0], &size) == nil {
			path := windows.UTF16ToString(buf[:size])
			if !strings.EqualFold(filepath.Base(path), "svchost.exe") && !slices.Contains(paths, path) {
				paths = append(paths, path)
			}
		}
		windows.CloseHandle(process)
	}
	return paths
}

// service is set up the way the app does it.
type service struct {
	*mgr.Service
	exe, dir string
	configs  int
	running  time.Time
}

func newService(t *testing.T, exe string) *service {
	t.Helper()
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		StartType:    mgr.StartManual,
		Dependencies: []string{"Nsi", "TcpIp"},
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Control(svc.Stop); s.Delete(); s.Close() })
	return &service{Service: s, exe: exe, dir: t.TempDir()}
}

func (s *service) configure(t *testing.T, config string) {
	t.Helper()
	s.configs++
	path := filepath.Join(s.dir, fmt.Sprintf("e2e%d.conf", s.configs))
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := s.Config()
	if err != nil {
		t.Fatal(err)
	}
	c.BinaryPathName = fmt.Sprintf(`"%s" -service -config-file="%s"`, s.exe, path)
	if err := s.UpdateConfig(c); err != nil {
		t.Fatal(err)
	}
}

func (s *service) start(t *testing.T, config string) {
	t.Helper()
	s.configure(t, config)
	start := time.Now()
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if status := s.wait(t, svc.Running); status.State != svc.Running {
		t.Fatalf("the service stopped with %d (%d)\n%s", status.Win32ExitCode, status.ServiceSpecificExitCode, s.log())
	}
	s.running = time.Now()
	t.Logf("running after %v", s.running.Sub(start).Round(time.Millisecond))
	// The second address family may still be on its way.
	time.Sleep(300 * time.Millisecond)
}

// settle waits until the other DNS servers are blocked, which takes 5 seconds.
func (s *service) settle() { time.Sleep(time.Until(s.running.Add(6 * time.Second))) }

func (s *service) stop(t *testing.T) {
	t.Helper()
	if t.Failed() {
		t.Logf("log of the service:\n%s", s.log())
	}
	start := time.Now()
	s.Control(svc.Stop)
	if status := s.wait(t, svc.Stopped); status.Win32ExitCode != 0 {
		t.Errorf("the service stopped with %d (%d)\n%s", status.Win32ExitCode, status.ServiceSpecificExitCode, s.log())
	}
	t.Logf("stopped after %v", time.Since(start).Round(time.Millisecond))
	if exists(nameRule) {
		t.Error("the rule for names is still there")
	}
}

func (s *service) kill(t *testing.T) {
	t.Helper()
	status, err := s.Query()
	if err != nil {
		t.Fatal(err)
	}
	process, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, status.ProcessId)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	if err := windows.TerminateProcess(process, 1); err != nil {
		t.Fatal(err)
	}
	s.wait(t, svc.Stopped)
}

// wait returns when the service is in the state or has stopped.
func (s *service) wait(t *testing.T, state svc.State) svc.Status {
	t.Helper()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		status, err := s.Query()
		if err != nil {
			t.Fatal(err)
		}
		if status.State == state || status.State == svc.Stopped {
			return status
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("the service is still in state %d\n%s", status.State, s.log())
		}
	}
}

func (s *service) log() string {
	var out bytes.Buffer
	if err := ringlogger.DumpTo(filepath.Join(s.dir, "log.bin"), &out, false); err != nil {
		return err.Error()
	}
	return out.String()
}
