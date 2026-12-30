// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package e2e

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// A tunnel for all programs, on every Windows that WireGuard runs on: names are
// looked up by the tunnel's servers and by no others. Those of the home network
// are nearer than anything in the tunnel.
func TestNames(t *testing.T) {
	exe := os.Getenv("WIREGUARD_SVC")
	if exe == "" {
		t.Skip("WIREGUARD_SVC is not the path of the service, with wireguard.dll next to it")
	}
	home, vpn := newWorld(t, "home"), newWorld(t, "vpn")
	home.plug(t, windows.GUID{Data1: 0x0d0ca4a3, Data2: 0x6f0b, Data3: 0x4f55, Data4: [8]byte{0x9d, 0x56, 0x6d, 0x5f, 0xd5, 0x8b, 0x1d, 9}}, "192.168.77.2/24", "fd77::2/64")
	nearest := []netip.Addr{netip.MustParseAddr("192.168.77.1")}
	if err := home.luid.SetDNS(windows.AF_INET, nearest, nil); err != nil {
		t.Fatal(err)
	}
	home.route(t, server+"/32", "192.168.77.1", 0)
	t.Cleanup(func() { exec.Command("ipconfig", "/flushdns").Run() })

	clientKey, serverKey := newKey(t), newKey(t)
	startServer(t, netip.MustParseAddrPort(server+":51820"), home, vpn, serverKey, clientKey.PublicKey(), "10.99.0.2/32", "fd00:99::2/128")
	var most []string
	for _, p := range allBut(netip.MustParseAddr(server)) {
		most = append(most, p.String())
	}
	config := func(dns string) string {
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32, fe80::1234:5678:90ab:cdef/128\n%s\n\n"+
			"[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = %s, ::/1, 8000::/1\n",
			base64.StdEncoding.EncodeToString(clientKey.Bytes()), dns,
			base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()), server, strings.Join(most, ", "))
	}
	service := newService(t, exe)
	program := install(t, t.TempDir(), "program.exe")

	t.Run("in the tunnel", func(t *testing.T) {
		// Whatever is with this server when the tunnel comes up gets its answer.
		home.answerAfter(700 * time.Millisecond)
		calm := busy(t, program, "starting-all")
		service.start(t, config("DNS = 10.99.0.1"))
		calm()
		home.answerAfter(100 * time.Millisecond)
		defer func() {
			calm := busy(t, program, "stopping-all")
			service.stop(t)
			calm()
			home.findsNames(t, program, "after-all")
		}()
		vpn.alone(t, home, program, "all")

		// As if Windows had dropped the rule.
		service.settle()
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, nameRule); err != nil {
			t.Fatal(err)
		}
		exec.Command("ipconfig", "/flushdns").Run()
		start, outside := time.Now(), home.asked.Load()
		got, _ := ask(program, "lookup", "name-dropped-all.example")
		t.Logf("without the rule: found %q after %v", got, time.Since(start).Round(100*time.Millisecond))
		if home.asked.Load() != outside {
			t.Error("without the rule the server outside the tunnel was asked")
		}
		for !exists(nameRule) {
			if time.Since(start) > 15*time.Second {
				t.Fatal("the service does not write the rule again")
			}
			time.Sleep(100 * time.Millisecond)
		}
		vpn.alone(t, home, program, "again-all")
	})

	t.Run("with a killed service", func(t *testing.T) {
		service.start(t, config("DNS = 10.99.0.1"))
		service.kill(t)
		for start := time.Now(); exists(nameRule); time.Sleep(20 * time.Millisecond) {
			if time.Since(start) > 5*time.Second {
				t.Fatal("the rule for names is still there")
			}
		}
		home.findsNames(t, program, "killed-all")
	})

	t.Run("with a server in the home network", func(t *testing.T) {
		service.start(t, config("DNS = 192.168.77.1"))
		defer service.stop(t)
		home.alone(t, vpn, program, "near")
	})

	t.Run("without a server", func(t *testing.T) {
		service.start(t, config(""))
		defer service.stop(t)
		if exists(nameRule) {
			t.Error("there is a rule for names")
		}
		home.findsNames(t, program, "none")
	})

	// The last one, as Windows goes by the policies from here on.
	t.Run("on a managed machine", func(t *testing.T) {
		table, there, err := registry.CreateKey(registry.LOCAL_MACHINE, managed, registry.READ)
		if err != nil || there {
			t.Fatalf("the table is there: %v, error: %v", there, err)
		}
		table.Close()
		defer registry.DeleteKey(registry.LOCAL_MACHINE, managed)
		service.start(t, config("DNS = 10.99.0.1"))
		vpn.soonFindsNames(t, program, "managed-all")
		vpn.alone(t, home, program, "managed-too-all")
		service.stop(t)
		if _, err := registry.OpenKey(registry.LOCAL_MACHINE, managed+`\MysteriumWireGuardDns-`+serviceName, registry.READ); !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			t.Errorf("the rule is still in the table of the policies: %v", err)
		}
		home.soonFindsNames(t, program, "managed-after-all")
	})
}

// alone checks that names are looked up in this world, and that nobody asks in
// the other one.
func (w *world) alone(t *testing.T, other *world, program, name string) {
	t.Helper()
	exec.Command("ipconfig", "/flushdns").Run()
	before := other.asked.Load()
	for i := range 3 {
		w.findsNames(t, program, fmt.Sprintf("%s-%d", name, i))
	}
	if asked := other.asked.Load() - before; asked > 0 {
		t.Errorf("the server of %s was asked %d times", other.name, asked)
	}
}
