// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

//go:build amd64 || arm64

package splittunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// DefaultRouteMetric is for the default route that a tunnel needs with
// [Include], where nothing but the chosen programs may use it. No other default
// route has one as high.
const DefaultRouteMetric = 9000

const (
	// A change of network arrives as a burst.
	settle = 250 * time.Millisecond
	// How long to wait after a change could not be followed.
	retry = 5 * time.Second
	// How often to look at the drives, of which no word comes.
	glance = 5 * time.Second
)

// ErrUnsupported is returned where Windows is too old.
var ErrUnsupported = errors.New("split tunneling needs Windows 11 24H2 or Windows Server 2025")

// Supported tells whether this Windows can pin programs to an interface.
func Supported() bool { return procConnectionPolicyAdd.Find() == nil }

// Config describes the split for one tunnel.
type Config struct {
	Mode Mode
	// Programs are the chosen ones: full paths of executables, or beginnings
	// of paths with a trailing *, as in C:\Program Files\App\*
	//
	// Links in them are followed, and so are those that a * stands for itself,
	// but none further down. That is done again with every change of the
	// network or of the drives.
	Programs []string
	// Tunnel is the tunnel's interface. It may still be without addresses and
	// routes. Best is to add those only after [Start].
	//
	// With [Include] the routes are a default route of [DefaultRouteMetric]
	// and one to each resolver. Only a tunnel that carries IPv6 should have
	// an IPv6 default route: without, programs notice at once that there is none.
	Tunnel winipcfg.LUID
	// Carried is what the tunnel has a use for. With [Include], the programs
	// reach anything else without the tunnel.
	Carried []netip.Prefix
	// Resolvers are the tunnel's DNS servers. With [Include], Windows can ask no
	// others, on behalf of any program. It still tries, and a lookup can take 12
	// seconds then, unless a rule of the name resolution policy table names
	// these. Without Resolvers, names are looked up outside the tunnel.
	Resolvers []netip.Addr
	// Log receives what happens after Start. It names no programs.
	Log func(format string, args ...any)
}

// Session is split tunneling in force.
type Session struct {
	config     Config
	dnsService *windows.SECURITY_DESCRIPTOR
	engine     *engine

	// What is in force. After Start, only for follow.
	drives   [26]string
	found    [][]program // for each of config.Programs
	lost     []string    // those that cannot be found now
	programs []program
	rules    []rule
	outside  []span
	policies []windows.GUID
	filters  []uint64

	routes     *winipcfg.RouteChangeCallback
	interfaces *winipcfg.InterfaceChangeCallback
	changed    chan struct{}
	stop       chan struct{}
	stopped    sync.WaitGroup
}

// Start splits the traffic until the session is closed. It has to run as an
// administrator. A connection that is already open keeps its way with
// [Exclude]; with [Include] it is cut if it belongs to a chosen program.
func Start(config Config) (*Session, error) {
	if !Supported() {
		return nil, ErrUnsupported
	}
	if config.Mode != Exclude && config.Mode != Include {
		return nil, fmt.Errorf("unknown mode %d", config.Mode)
	}
	if config.Log == nil {
		config.Log = func(string, ...any) {}
	}
	s := &Session{
		config:  config,
		changed: make(chan struct{}, 1),
		stop:    make(chan struct{}),
		drives:  drives(),
		found:   make([][]program, len(config.Programs)),
	}
	for i, path := range config.Programs {
		var err error
		if s.found[i], err = findPrograms(path); err != nil {
			err = fmt.Errorf("program %d of %d: %w", i+1, len(config.Programs), err)
			if config.Mode == Include {
				// Left out, it would run without the tunnel it was meant for.
				return nil, err
			}
			config.Log("Not excluded: %v", err)
		}
	}
	if config.Mode == Include {
		if len(config.Programs) == 0 {
			return nil, errors.New("no program to use the tunnel")
		}
		var err error
		if s.dnsService, err = serviceDescriptor("Dnscache"); err != nil {
			return nil, err
		}
	}

	if err := enableRoutePolicies("ipv4"); err != nil {
		return nil, err
	}
	if err := enableRoutePolicies("ipv6"); err != nil {
		// Without IPv6 on the machine nothing is lost. With it, excluded
		// programs have IPv6 through the tunnel, included ones have none.
		config.Log("%v", err)
	}
	var err error
	if s.engine, err = openEngine("Split tunneling"); err != nil {
		return nil, err
	}
	// Before the first look at the routes, or a change in between is missed.
	if err := s.watch(); err != nil {
		s.Close()
		return nil, fmt.Errorf("watch the network: %w", err)
	}
	if err := s.apply(); err != nil {
		s.Close()
		return nil, err
	}
	s.stopped.Go(s.follow)
	return s, nil
}

// Close ends the split. The tunnel's routes should be gone by then, or excluded
// programs would still get into a tunnel that is about to go.
func (s *Session) Close() {
	if s == nil {
		return
	}
	if s.routes != nil {
		_ = s.routes.Unregister()
	}
	if s.interfaces != nil {
		_ = s.interfaces.Unregister()
	}
	close(s.stop)
	s.stopped.Wait()
	s.engine.close()
}

func (s *Session) watch() (err error) {
	poke := func() {
		select {
		case s.changed <- struct{}{}:
		default:
		}
	}
	s.routes, err = winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { poke() })
	if err != nil {
		return err
	}
	s.interfaces, err = winipcfg.RegisterInterfaceChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { poke() })
	return err
}

// follow keeps the split right while the machine moves between networks and
// drives come and go.
func (s *Session) follow() {
	for wait := settle; ; {
		if wait == settle {
			select {
			case <-s.stop:
				return
			case <-s.changed:
			case <-time.After(glance):
				now := drives()
				if now == s.drives && !slices.ContainsFunc(s.lost, isThere) {
					continue
				}
				s.drives = now
			}
		}
		select {
		case <-s.stop:
			return
		case <-time.After(wait):
		}
		// What came in the meantime is covered by the look that follows.
		select {
		case <-s.changed:
		default:
		}
		wait = settle
		if err := s.apply(); err != nil {
			s.config.Log("Split tunneling could not follow a change: %v", err)
			wait = retry
		}
	}
}

// look finds out what Windows knows the programs by now.
func (s *Session) look() (programs []program) {
	s.lost = nil
	for i, path := range s.config.Programs {
		if found, err := findPrograms(path); err == nil {
			s.found[i] = found
		} else {
			// Its drive may have been taken out. It stays what it was.
			s.lost = append(s.lost, path)
		}
		for _, p := range s.found[i] {
			programs = with(programs, p)
		}
	}
	return programs
}

// apply puts in force what the routing table and the drives ask for now.
func (s *Session) apply() error {
	programs := s.look()
	routes, err := readRoutes(s.config.Tunnel)
	if err != nil {
		return fmt.Errorf("read routes: %w", err)
	}
	tunnel := uint64(s.config.Tunnel)
	var rules []rule
	var outside []span
	if s.config.Mode == Exclude {
		rules = planExclude(tunnel, s.config.Resolvers, routes)
	} else {
		rules, outside = planInclude(tunnel, s.config.Resolvers, s.config.Carried, routes)
	}
	if s.rules != nil && slices.EqualFunc(programs, s.programs, program.equal) &&
		slices.Equal(rules, s.rules) && slices.Equal(outside, s.outside) {
		return nil
	}

	var policies []windows.GUID
	var filters []uint64
	err = s.engine.change(func() error {
		for _, key := range s.policies {
			if err := s.engine.deletePolicy(key); err != nil {
				return err
			}
		}
		for _, id := range s.filters {
			if err := s.engine.deleteFilter(id); err != nil {
				return err
			}
		}
		if len(programs) == 0 {
			return nil
		}
		if policies, err = s.addPolicies(programs, rules); err != nil {
			return err
		}
		filters, err = s.addFilters(programs, outside)
		return err
	})
	if err != nil {
		return err
	}
	s.programs, s.rules, s.outside, s.policies, s.filters = programs, rules, outside, policies, filters
	s.config.Log("Split tunneling: %d program(s), %d rule(s)", len(programs), len(rules))
	return nil
}

func (s *Session) addPolicies(programs []program, rules []rule) (keys []windows.GUID, err error) {
	var m memory
	defer m.Unpin()
	for _, p := range programs {
		for _, r := range rules {
			key, err := s.engine.addPolicy(r.first.Is6(), r.weight, r.iface, m.isProgram(p), m.isRemote(r.span))
			if err != nil {
				return nil, err
			}
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// addFilters makes sure that the chosen programs stay out of the tunnel, or that
// it is for them only and they get out nowhere else. The policies alone do not
// do that: a program can choose an interface itself, and with [Include] the
// machine would send everything to the tunnel while it has no other connection.
func (s *Session) addFilters(programs []program, outside []span) (ids []uint64, err error) {
	var m memory
	defer m.Unpin()
	var chosen []condition
	for _, p := range programs {
		chosen = append(chosen, m.isProgram(p))
	}
	inTunnel := m.isOn(uint64(s.config.Tunnel))

	for _, layer := range []struct {
		key windows.GUID
		v6  bool
	}{{layerConnect4, false}, {layerAccept4, false}, {layerConnect6, true}, {layerAccept6, true}} {
		add := func(weight uint8, action uint32, conditions ...condition) {
			if err != nil {
				return
			}
			var id uint64
			id, err = s.engine.addFilter(layer.key, weight, action, conditions...)
			ids = append(ids, id)
		}

		add(15, actionPermit, isLocal)
		// Within the tunnel anyone may ask its DNS servers.
		for _, a := range s.config.Resolvers {
			if a.Is6() == layer.v6 {
				add(14, actionPermit, m.isRemote(span{a, a}), inTunnel)
			}
		}
		if s.config.Mode == Exclude {
			// Browsers use every interface in calls, for one, and would tell the
			// tunnel's address together with the usual one.
			add(8, actionBlock, append(slices.Clone(chosen), inTunnel)...)
			continue
		}

		// Names are looked up by a service on behalf of all programs. It asks
		// the servers of every interface, so the names the chosen programs
		// need would become known outside.
		if len(s.config.Resolvers) > 0 {
			add(13, actionBlock, m.isUser(s.dnsService), not(inTunnel), isPort(53), isPort(443), isPort(853))
		}
		add(12, actionBlock, append(slices.Clone(chosen), not(inTunnel), isPort(53))...)

		var reachable []condition
		for _, o := range outside {
			if o.first.Is6() == layer.v6 {
				reachable = append(reachable, m.isRemote(o))
			}
		}
		if len(reachable) > 0 {
			add(11, actionPermit, append(reachable, chosen...)...)
		}
		add(10, actionBlock, append(slices.Clone(chosen), not(inTunnel))...)
		add(9, actionPermit, append(slices.Clone(chosen), inTunnel)...)
		add(8, actionBlock, inTunnel)
	}
	return ids, err
}

// serviceDescriptor matches the processes of a Windows service.
func serviceDescriptor(name string) (*windows.SECURITY_DESCRIPTOR, error) {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\`+name)
	if err != nil {
		return nil, fmt.Errorf("find the service %s: %w", name, err)
	}
	return windows.SecurityDescriptorFromString("D:(A;;CC;;;" + sid.String() + ")")
}

// enableRoutePolicies has Windows look at connection policies at all. This is
// for the whole machine and until it restarts, and is left on: without a policy
// it changes nothing, and another tunnel may be using it too. There is no
// documented call for it.
func enableRoutePolicies(family string) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	netsh := exec.CommandContext(ctx, filepath.Join(system, "netsh.exe"),
		"interface", family, "set", "global", "routepolicies=enabled", "store=active")
	netsh.SysProcAttr = &windows.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := netsh.CombinedOutput(); err != nil {
		return fmt.Errorf("enable route policies for %s: %w: %s", family, err, bytes.TrimSpace(out))
	}
	return nil
}

// readRoutes returns the machine's routes except those into the tunnel.
func readRoutes(tunnel winipcfg.LUID) ([]route, error) {
	var routes []route
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		rows, err := winipcfg.GetIPForwardTable2(family)
		if err != nil && family == windows.AF_INET6 {
			continue // the machine may be without
		}
		if err != nil {
			return nil, err
		}
		own := map[netip.Addr]bool{}
		addresses, _ := winipcfg.GetUnicastIPAddressTable(family)
		for i := range addresses {
			own[addresses[i].Address.Addr()] = true
		}
		type state struct {
			up     bool
			metric uint32
		}
		interfaces := map[winipcfg.LUID]state{}
		for i := range rows {
			luid := rows[i].InterfaceLUID
			if luid == tunnel {
				continue
			}
			iface, known := interfaces[luid]
			if !known {
				link, err1 := luid.Interface()
				ip, err2 := luid.IPInterface(family)
				if err1 == nil && err2 == nil {
					iface = state{link.OperStatus == winipcfg.IfOperStatusUp, ip.Metric}
				}
				interfaces[luid] = iface
			}
			if iface.up {
				to := rows[i].DestinationPrefix.Prefix()
				routes = append(routes, route{to, uint64(luid), rows[i].Metric + iface.metric, to.IsSingleIP() && own[to.Addr()]})
			}
		}
	}
	return routes, nil
}
