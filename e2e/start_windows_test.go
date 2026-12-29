// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package e2e

import (
	"encoding/base64"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

const eventSource = `SYSTEM\CurrentControlSet\Services\EventLog\Application\wireguard_svc`

// newMachine returns the service on a machine whose event log does not know it.
func newMachine(t *testing.T) string {
	t.Helper()
	exe := os.Getenv("WIREGUARD_SVC")
	if exe == "" {
		t.Skip("WIREGUARD_SVC is not the path of the service, with wireguard.dll next to it")
	}
	forget := func() { registry.DeleteKey(registry.LOCAL_MACHINE, eventSource) }
	forget()
	t.Cleanup(forget)
	return exe
}

// Windows can refuse the service the event log, most often at its first start
// on a machine. So a start has to leave it alone.
func TestStartWithoutTheEventLog(t *testing.T) {
	service := newService(t, newMachine(t))
	service.start(t, "[Interface]\nPrivateKey = "+base64.StdEncoding.EncodeToString(newKey(t).Bytes())+"\nAddress = 10.98.0.2/32\n")
	service.stop(t)
	if exists(eventSource) {
		t.Error("the service has used the event log")
	}
}

func TestReasonInTheEventLog(t *testing.T) {
	exe := newMachine(t)
	if out, err := exec.Command(exe, "-service", "-config-file", `C:\not a name.conf`).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	const last = "*[System[Provider[@Name='wireguard_svc'] and TimeCreated[timediff(@SystemTime) <= 30000]]]"
	out, err := exec.Command("wevtutil", "qe", "Application", "/q:"+last, "/rd:true", "/c:1", "/f:xml").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "Service run error") {
		t.Errorf("the event log does not say why the service has not started:\n%s", out)
	}
}
