// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package tunnel

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/mysteriumnetwork/wireguard_svc/splittunnel"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// names has Windows ask the tunnel's DNS servers and no others. On its own it asks
// those of all interfaces at once.
//
// A rule of the name resolution policy table does that. The servers outside are
// blocked too, in case the rule is lost, and only the rule spares Windows from
// giving each lookup 12 seconds in case they answer after all.
//
// Such a rule is in the registry and outlives the service. Left behind, it sends
// the lookups of the whole machine to a server that is out of reach. So it goes
// with a restart of Windows, and if the service is killed, Windows runs
// [CleanUp] in its place.
type names struct {
	service string
	servers []netip.Addr
	luid    winipcfg.LUID
	split   *split

	check <-chan time.Time // says when to call keepRule
	block *splittunnel.Names
}

const (
	// Followed by the name of the service, as there can be several.
	nameRule = "MysteriumWireGuardDns-"

	nameRules = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	// Of a machine that is managed. If it exists, Windows ignores the other one,
	// and does not look at this one unless it is told that the policy changed.
	managedNameRules = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`

	nameRuleCheck = 5 * time.Second
	// For lookups that are with the tunnel's servers when their rule goes. Without
	// an answer each would take 12 seconds to fail.
	lastAnswers = 300 * time.Millisecond
)

var (
	procRegCreateKeyEx         = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")
	procFlushDNSResolverCache  = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")
	procGenerateGPNotification = windows.NewLazySystemDLL("userenv.dll").NewProc("GenerateGPNotification")
)

// ready is for when the tunnel has the addresses and routes of a family. Asked
// before that, its servers do not answer.
func (n *names) ready(family winipcfg.AddressFamily) {
	ofFamily := func(a netip.Addr) bool { return a.Is6() == (family == windows.AF_INET6) }
	if n.check != nil || !slices.ContainsFunc(n.servers, ofFamily) {
		return
	}
	if err := n.writeRule(); err != nil {
		log.Printf("Lookups of names are going to be slow: %v", err)
	}
	n.check = time.Tick(nameRuleCheck)
	if !n.split.isInclude() {
		n.block = splittunnel.OnlyResolvers(n.luid, n.servers, log.Printf)
	}
}

// keepRule puts the rule back where it is missing: another program can have
// cleared the table, and Windows goes by the other table once the machine is a
// managed one.
func (n *names) keepRule() {
	if rule, err := registry.OpenKey(registry.LOCAL_MACHINE, nameTable()+`\`+nameRule+n.service, registry.READ); err == nil {
		rule.Close()
		return
	}
	log.Println("The rule for names is gone and is written again")
	if err := n.writeRule(); err != nil {
		log.Println(err)
	}
}

// leave is for the end, while the tunnel and its servers are still there. What
// blocks the servers outside goes first, as Windows asks them once the rule is
// gone; with included programs that is the split. Nil is returned for a session
// that it has closed.
func (n *names) leave(session *splittunnel.Session) *splittunnel.Session {
	if n.split.isInclude() {
		session.Close()
		session = nil
	}
	n.block.Close()
	if CleanUp(n.service) {
		time.Sleep(lastAnswers)
	}
	return session
}

func (n *names) writeRule() error {
	if err := cleanUpIfKilled(n.service); err != nil {
		return err
	}
	return addNameRule(n.service, n.servers)
}

// CleanUp removes the rule of a service and tells whether there was one. A
// service that was killed has left it behind.
func CleanUp(service string) bool {
	local := registry.DeleteKey(registry.LOCAL_MACHINE, nameRules+`\`+nameRule+service) == nil
	managed := registry.DeleteKey(registry.LOCAL_MACHINE, managedNameRules+`\`+nameRule+service) == nil
	if local || managed {
		nameRulesChanged(managed)
	}
	return local || managed
}

// nameRulesChanged has Windows go by the rules as they are now. On its own it
// misses a change now and then while names are being looked up, and keeps to a
// rule that is gone.
func nameRulesChanged(managed bool) {
	if managed && procGenerateGPNotification.Find() == nil {
		product, _ := windows.UTF16PtrFromString("Mysterium VPN")
		if code, _, _ := procGenerateGPNotification.Call(1, uintptr(unsafe.Pointer(product)), 0); code != 0 {
			log.Printf("Windows may keep to the old rules for names: %v", windows.Errno(code))
		}
	}
	if err := tellDNSService(); err != nil {
		log.Printf("Windows may keep to the old rules for names: %v", err)
	}
	// What was found by the old rules.
	_, _, _ = procFlushDNSResolverCache.Call()
}

func tellDNSService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	name, err := windows.UTF16PtrFromString("Dnscache")
	if err != nil {
		return err
	}
	// Not with mgr, which asks for more than Windows grants for this one.
	service, err := windows.OpenService(m.Handle, name, windows.SERVICE_PAUSE_CONTINUE)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS
	return windows.ControlService(service, windows.SERVICE_CONTROL_PARAMCHANGE, &status)
}

// nameTable is the one that Windows goes by.
func nameTable() string {
	if table, err := registry.OpenKey(registry.LOCAL_MACHINE, managedNameRules, registry.READ); err == nil {
		table.Close()
		return managedNameRules
	}
	return nameRules
}

func cleanUpIfKilled(service string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(service)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.SetRecoveryCommand(windows.ComposeCommandLine([]string{exe, "-clean-up=" + service})); err != nil {
		return err
	}
	return s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.RunCommand}}, 0)
}

func addNameRule(service string, servers []netip.Addr) error {
	path := nameTable()
	// Others need the table to last, so it is not left to the call for the rule.
	table, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	defer table.Close()
	rule, err := createVolatileKey(table, nameRule+service)
	if err != nil {
		return err
	}
	defer rule.Close()

	var list []string
	for _, s := range servers {
		list = append(list, s.String())
	}
	const all, useServers = ".", 8
	for _, err := range []error{
		rule.SetDWordValue("Version", 2),
		rule.SetStringValue("DisplayName", "Mysterium VPN"),
		rule.SetStringsValue("Name", []string{all}),
		rule.SetStringValue("GenericDNSServers", strings.Join(list, ";")),
		rule.SetDWordValue("ConfigOptions", useServers),
	} {
		if err != nil {
			CleanUp(service)
			return err
		}
	}
	nameRulesChanged(path == managedNameRules)
	return nil
}

// createVolatileKey is for a key that is gone after a restart. The registry
// package cannot do that.
func createVolatileKey(parent registry.Key, name string) (key registry.Key, err error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	const volatile = 1
	code, _, _ := procRegCreateKeyEx.Call(uintptr(parent), uintptr(unsafe.Pointer(path)), 0, 0, volatile,
		registry.SET_VALUE, 0, uintptr(unsafe.Pointer(&key)), 0)
	if code != 0 {
		return 0, fmt.Errorf("create a volatile key: %w", windows.Errno(code))
	}
	return key, nil
}
