// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

package splittunnel

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
)

const (
	tunnel = iota + 1
	wifi
	ethernet
	virtual
	otherVPN
)

var names = map[uint64]string{0: "routing table", nowhere: "nowhere", tunnel: "tunnel", wifi: "wifi", ethernet: "ethernet", virtual: "virtual", otherVPN: "other vpn"}

func routes(lines ...any) (list []route) {
	for i := 0; i < len(lines); i += 3 {
		list = append(list, route{prefix: netip.MustParsePrefix(lines[i].(string)), iface: uint64(lines[i+1].(int)), metric: uint32(lines[i+2].(int))})
	}
	return list
}

func addresses(list ...string) (parsed []netip.Addr) {
	for _, a := range list {
		parsed = append(parsed, netip.MustParseAddr(a))
	}
	return parsed
}

func prefixes(list ...string) (parsed []netip.Prefix) {
	for _, p := range list {
		parsed = append(parsed, netip.MustParsePrefix(p))
	}
	return parsed
}

// leadsTo is what Windows does with the rules, 0 without a rule.
func leadsTo(t *testing.T, rules []rule, a netip.Addr) uint64 {
	t.Helper()
	var best rule
	for _, r := range rules {
		if r.first.Is6() != a.Is6() || a.Less(r.first) || r.last.Less(a) {
			continue
		}
		if r.weight == best.weight && r.iface != best.iface {
			t.Errorf("%s: two rules of weight %d disagree", a, r.weight)
		}
		if r.weight > best.weight {
			best = r
		}
	}
	return best.iface
}

func covers(spans []span, a netip.Addr) bool {
	for _, s := range spans {
		if s.first.Is6() == a.Is6() && !a.Less(s.first) && !s.last.Less(a) {
			return true
		}
	}
	return false
}

var home = routes(
	"0.0.0.0/0", wifi, 35,
	"192.168.1.0/24", wifi, 291,
	"192.168.1.7/32", wifi, 291,
	"192.168.1.255/32", wifi, 291,
	"224.0.0.0/4", wifi, 291,
	"255.255.255.255/32", wifi, 291,
	"127.0.0.0/8", 9, 331,
	"fe80::/64", wifi, 291,
	"ff00::/8", wifi, 291,
	"::1/128", 9, 331,
)

func TestExclude(t *testing.T) {
	resolvers := addresses("10.99.0.1", "fd00:99::1")
	for _, test := range []struct {
		name   string
		routes []route
		want   map[string]uint64
	}{
		{"nothing connected", nil, map[string]uint64{"8.8.8.8": nowhere, "2001:db8::1": nowhere, "10.99.0.1": tunnel, "127.0.0.1": 0, "::1": 0}},
		{"a network without a way out", routes("192.168.1.0/24", wifi, 291), map[string]uint64{"8.8.8.8": nowhere, "192.168.1.1": wifi, "192.168.2.1": nowhere}},
		{"one network without IPv6", home, map[string]uint64{
			"8.8.8.8": wifi, "192.168.1.1": wifi, "192.168.1.7": wifi, "223.255.255.255": wifi,
			"10.99.0.1": tunnel, "fd00:99::1": tunnel,
			"2001:db8::1": nowhere, // which fails at once, instead of waiting for the tunnel
			"127.0.0.1":   0, "127.8.8.8": 0, "::1": 0, "fe80::1": 0, "ff02::1": 0, "224.0.0.251": 0, "255.255.255.255": 0,
		}},
		{"the better of two", append(routes("0.0.0.0/0", ethernet, 25, "192.168.1.0/24", ethernet, 281, "::/0", wifi, 50), home...), map[string]uint64{
			"8.8.8.8": ethernet, "192.168.1.1": ethernet, "2001:db8::1": wifi,
		}},
		{"networks elsewhere", append(routes(
			"172.20.0.0/20", virtual, 5256, "fd20::/64", virtual, 5256,
			"10.0.0.0/8", otherVPN, 5, "10.8.0.2/32", otherVPN, 261, "10.5.0.0/16", wifi, 36, "10.5.6.0/24", virtual, 9, "10.5.7.0/24", otherVPN, 9,
		), home...), map[string]uint64{
			"8.8.8.8": wifi, "172.20.3.4": virtual, "172.20.16.1": wifi, "fd20::5": virtual, "fd21::5": nowhere,
			"10.1.2.3": otherVPN, "10.8.0.2": otherVPN, "10.5.1.1": wifi, "10.5.6.7": virtual, "10.5.7.7": otherVPN, "10.99.0.1": tunnel,
		}},
		{"another VPN with halves", append(routes("0.0.0.0/1", otherVPN, 5, "128.0.0.0/1", otherVPN, 5, "::/1", otherVPN, 5, "8000::/1", otherVPN, 5), home...), map[string]uint64{
			"8.8.8.8": otherVPN, "150.1.1.1": otherVPN, "2001:db8::1": otherVPN, "fd20::5": otherVPN, "192.168.1.1": wifi,
			"127.0.0.1": 0, "::1": 0, "fe80::1": 0,
		}},
		{"nothing but another VPN with halves", routes("0.0.0.0/1", otherVPN, 5, "128.0.0.0/1", otherVPN, 5), map[string]uint64{"8.8.8.8": otherVPN, "150.1.1.1": otherVPN, "2001:db8::1": nowhere}},
		{"only IPv6", routes("::/0", wifi, 50, "2001:db8:1::/64", wifi, 300), map[string]uint64{"8.8.8.8": nowhere, "2001:db8::1": wifi}},
	} {
		t.Run(test.name, func(t *testing.T) {
			rules := planExclude(tunnel, resolvers, test.routes)
			for a, want := range test.want {
				if got := leadsTo(t, rules, netip.MustParseAddr(a)); got != want {
					t.Errorf("%s goes to %s, want %s", a, names[got], names[want])
				}
			}
		})
	}
}

func TestInclude(t *testing.T) {
	everything := prefixes("0.0.0.0/0", "::/0")
	allButOne := append(allBut(netip.MustParseAddr("5.6.7.8")), prefixes("::/1", "8000::/1")...)
	resolvers := addresses("10.99.0.1")
	machine := append(routes(
		"172.20.0.0/20", virtual, 5256, "fd20::/64", virtual, 5256, "2001:db8:1::/64", wifi, 300, "::/0", wifi, 50,
		"1.0.0.0/8", wifi, 1, "169.254.0.0/16", ethernet, 281, "100.100.0.0/16", otherVPN, 5, "10.99.0.0/16", otherVPN, 5,
	), home...)
	for _, p := range prefixes("203.0.113.9/32", "2001:db8:1::9/128") {
		machine = append(machine, route{prefix: p, iface: wifi, metric: 291, own: true})
	}

	for _, test := range []struct {
		name    string
		carried []netip.Prefix
		routes  []route
		want    map[string]uint64
		outside map[string]bool
	}{
		{"nothing connected", everything, nil,
			map[string]uint64{"8.8.8.8": tunnel, "2001:db8::1": tunnel, "192.168.1.1": tunnel, "10.99.0.1": tunnel, "127.0.0.1": 0, "::1": 0},
			map[string]bool{"8.8.8.8": false, "192.168.1.1": false, "2001:db8::1": false, "fe80::1": true, "224.0.0.251": true, "255.255.255.255": true, "ff02::fb": true}},
		{"networks around", everything, machine,
			map[string]uint64{
				"8.8.8.8": tunnel, "2001:db8::1": tunnel, "2001:db8:1::5": tunnel,
				"1.1.1.1":     tunnel, // however the local network routes it
				"192.168.1.1": wifi, "192.168.2.1": tunnel, "172.20.3.4": virtual, "fd20::5": virtual, "169.254.3.3": ethernet, "100.100.1.1": otherVPN,
				"10.99.0.1": tunnel, "10.99.0.2": otherVPN,
				"203.0.113.9": wifi, "203.0.113.8": tunnel, "2001:db8:1::9": wifi, // the machine itself
			},
			map[string]bool{"8.8.8.8": false, "1.1.1.1": false, "2001:db8:1::5": false, "192.168.1.1": true, "192.168.2.1": false, "172.20.3.4": true, "fd20::5": true}},
		{"a tunnel with a gap", allButOne, home,
			map[string]uint64{"5.6.7.7": tunnel, "5.6.7.8": 0, "5.6.7.9": tunnel, "1.0.0.0": tunnel, "223.255.255.255": tunnel, "2001:db8::1": tunnel, "192.168.1.1": wifi},
			map[string]bool{"5.6.7.7": false, "5.6.7.8": true, "5.6.7.9": false, "2001:db8::1": false, "127.0.0.1": false}},
		{"a tunnel for one network", prefixes("10.99.0.0/16"), home,
			map[string]uint64{"10.99.3.4": tunnel, "8.8.8.8": 0, "2001:db8::1": 0},
			map[string]bool{"10.99.3.4": false, "8.8.8.8": true, "2001:db8::1": true}},
		{"a tunnel for a part of what is around", prefixes("10.20.0.0/16"), append(routes("10.0.0.0/8", ethernet, 5, "10.20.30.0/24", virtual, 5), home...),
			map[string]uint64{"10.20.1.1": tunnel, "10.21.1.1": ethernet, "10.20.30.1": virtual, "192.168.1.1": wifi},
			map[string]bool{"10.21.1.1": true, "10.20.30.1": true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			rules, outside := planInclude(tunnel, resolvers, test.carried, test.routes)
			for a, want := range test.want {
				if got := leadsTo(t, rules, netip.MustParseAddr(a)); got != want {
					t.Errorf("%s goes to %s, want %s", a, names[got], names[want])
				}
			}
			for a, want := range test.outside {
				if got := covers(outside, netip.MustParseAddr(a)); got != want {
					t.Errorf("%s reachable outside the tunnel: %v, want %v", a, got, want)
				}
			}
		})
	}
}

// Two looks at the same routes must not look like a change, or every
// notification would replace all policies.
func TestPlanDoesNotDependOnTheOrderOfRoutes(t *testing.T) {
	machine := append(routes("172.20.0.0/20", virtual, 5256, "0.0.0.0/0", ethernet, 35, "10.0.0.0/8", otherVPN, 5, "10.0.0.0/8", virtual, 5, "::/0", wifi, 50), home...)
	want := fmt.Sprint(planExclude(tunnel, nil, machine))
	wantRules, wantOutside := planInclude(tunnel, nil, prefixes("0.0.0.0/0"), machine)
	for range 50 {
		rand.Shuffle(len(machine), func(i, j int) { machine[i], machine[j] = machine[j], machine[i] })
		if got := fmt.Sprint(planExclude(tunnel, nil, machine)); got != want {
			t.Fatalf("exclude: got %s\nwant %s", got, want)
		}
		rules, outside := planInclude(tunnel, nil, prefixes("0.0.0.0/0"), machine)
		if fmt.Sprint(rules, outside) != fmt.Sprint(wantRules, wantOutside) {
			t.Fatalf("include: got %v %v\nwant %v %v", rules, outside, wantRules, wantOutside)
		}
	}
}

func TestPlanStaysSmall(t *testing.T) {
	if n := len(planExclude(tunnel, addresses("10.99.0.1"), home)); n != len(routable)+1 {
		t.Errorf("%d rules for a plain home network", n)
	}
	machine := home
	for i := range 5000 {
		machine = append(machine, route{prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), 0}), 24), iface: otherVPN, metric: 5})
	}
	if n := len(planExclude(tunnel, nil, machine)); n > len(routable)+maxNetworks {
		t.Errorf("%d rules for a machine with thousands of routes", n)
	}
	// One address less takes a network apart into dozens.
	if n := len(spansOf(allBut(netip.MustParseAddr("5.6.7.8")))); n != 3 {
		t.Errorf("%d spans, want 3", n)
	}
}

// Against addresses picked at random and next to every edge.
func TestSpans(t *testing.T) {
	for range 200 {
		var list []netip.Prefix
		for range rand.IntN(8) {
			list = append(list, randomPrefix())
		}
		spans := spansOf(list)
		missing := gaps(spans)
		probes := []netip.Addr{}
		for _, s := range append(append([]span{}, spans...), missing...) {
			if s.last.Less(s.first) {
				t.Fatalf("%v: span %v is upside down", list, s)
			}
			probes = append(probes, s.first, s.last, s.first.Prev(), s.last.Next())
		}
		for range 50 {
			probes = append(probes, randomPrefix().Addr())
		}
		for _, a := range probes {
			if !a.IsValid() {
				continue
			}
			inPrefixes := false
			for _, p := range list {
				inPrefixes = inPrefixes || p.Contains(a)
			}
			inRoutable := covers(routable, a)
			if got, want := covers(spans, a), inPrefixes && inRoutable; got != want {
				t.Fatalf("%v: %s in spans: %v, want %v", list, a, got, want)
			}
			if got, want := covers(missing, a), !inPrefixes && inRoutable; got != want {
				t.Fatalf("%v: %s in gaps: %v, want %v", list, a, got, want)
			}
		}
	}
}

func randomPrefix() netip.Prefix {
	if rand.IntN(2) == 0 {
		var a [4]byte
		for i := range a {
			a[i] = byte(rand.UintN(256))
		}
		p, _ := netip.AddrFrom4(a).Prefix(rand.IntN(33))
		return p
	}
	var a [16]byte
	for i := range a {
		a[i] = byte(rand.UintN(256))
	}
	p, _ := netip.AddrFrom16(a).Prefix(rand.IntN(129))
	return p
}

// allBut is every IPv4 network that does not contain a, as a list of AllowedIPs.
func allBut(a netip.Addr) (list []netip.Prefix) {
	for bits := 1; bits <= 32; bits++ {
		b := a.As4()
		b[(bits-1)/8] ^= 0x80 >> ((bits - 1) % 8)
		p, _ := netip.AddrFrom4(b).Prefix(bits)
		list = append(list, p)
	}
	return list
}
