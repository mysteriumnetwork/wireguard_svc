// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

// Package splittunnel decides program by program whether traffic uses a tunnel
// or the machine's normal connection.
//
// It needs no driver. Since Windows 11 24H2 and Windows Server 2025 an
// administrator can pin the connections of a program to a network interface
// (FwpmConnectionPolicyAdd0): programs that skip the tunnel are pinned to the
// interface of the normal connection, or programs that alone use the tunnel are
// pinned to the tunnel. Filters see to it that no program gets around that.
//
// All this belongs to a session with the filter engine which Windows ends with
// the process, however the process ends. Only the setting without which Windows
// ignores connection policies, routepolicies, stays on until Windows restarts.
package splittunnel

import (
	"cmp"
	"math"
	"net/netip"
	"slices"
)

// Mode says what the chosen programs do.
type Mode int

const (
	// Exclude sends them past the tunnel and everything else through it.
	Exclude Mode = iota + 1
	// Include sends them through the tunnel and everything else past it.
	Include
)

// span is a run of addresses of one family, both ends included.
type span struct{ first, last netip.Addr }

// routable is what rules may cover. Not loopback: a rule for it cuts a program
// off from itself. Not link-local IPv6 either: such an address already names
// its interface.
var routable = []span{
	{netip.MustParseAddr("1.0.0.0"), netip.MustParseAddr("126.255.255.255")},
	{netip.MustParseAddr("128.0.0.0"), netip.MustParseAddr("223.255.255.255")},
	{netip.MustParseAddr("::2"), netip.MustParseAddr("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
}

// onLink never leaves the local network, whichever interface it is sent to:
// link-local addresses, multicast and broadcast.
var onLink = []span{
	{netip.MustParseAddr("224.0.0.0"), netip.MustParseAddr("239.255.255.255")},
	{netip.MustParseAddr("255.255.255.255"), netip.MustParseAddr("255.255.255.255")},
	{netip.MustParseAddr("fe80::"), netip.MustParseAddr("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
	{netip.MustParseAddr("ff00::"), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
}

// private is where the networks around a machine are, as opposed to the Internet.
var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// route is an entry of the machine's routing table that is not the tunnel's.
type route struct {
	prefix netip.Prefix
	iface  uint64 // LUID
	metric uint32 // the interface's included
	own    bool   // to an address of the machine itself
}

// nowhere is an interface that cannot exist, as the lowest 24 bits of a LUID are
// always zero. What is sent there fails at once.
const nowhere = 0x35_000000_fff000

// rule sends what the chosen programs have for some addresses to an interface.
// Where several cover an address, the heaviest counts.
type rule struct {
	span
	iface  uint64
	weight uint64
}

const (
	weightUsual = 1
	// A network's is this plus the length of its prefix.
	weightNetwork = 1
	// Above any network.
	weightResolver = 200

	// A machine has a handful. One that is told thousands, by another VPN
	// say, keeps the widest: each costs a rule per program.
	maxNetworks = 256
)

// planExclude has the programs use the machine's own routes as if the tunnel
// were not there. Where those lead nowhere, neither may the programs: a
// connection that got into the tunnel while the network was away would stay
// there.
func planExclude(tunnel uint64, resolvers []netip.Addr, routes []route) []rule {
	usual4, usual6 := usualInterface(routes, false), usualInterface(routes, true)
	usual := func(v6 bool) uint64 {
		if v6 {
			return usual6
		}
		return usual4
	}

	var rules []rule
	for _, s := range routable {
		rules = append(rules, rule{s, usual(s.first.Is6()), weightUsual})
	}
	rules = append(rules, networks(routes, usual)...)
	return append(rules, toResolvers(tunnel, resolvers)...)
}

// planInclude has the programs use the tunnel the way all programs do without a
// split: the machine itself and the networks around it stay reachable, and so
// does what the tunnel does not carry. Those are returned as outside, the only
// places where the programs may go without the tunnel.
func planInclude(tunnel uint64, resolvers []netip.Addr, carried []netip.Prefix, routes []route) (rules []rule, outside []span) {
	inside := spansOf(carried)
	for _, s := range inside {
		rules = append(rules, rule{s, tunnel, weightUsual})
	}
	// Private ones only. A route to anything else, which whoever runs the
	// local network can hand out, must not lead a program out of the tunnel.
	near := slices.DeleteFunc(slices.Clone(routes), func(r route) bool { return !r.own && !isPrivate(r.prefix) })
	// A narrow network in the tunnel wins over a wide one around the machine.
	for _, p := range carried {
		near = append(near, route{prefix: p.Masked(), iface: tunnel})
	}
	outside = append(slices.Clone(onLink), gaps(inside)...)
	for _, r := range networks(near, func(bool) uint64 { return tunnel }) {
		rules = append(rules, r)
		if r.iface != tunnel {
			outside = append(outside, r.span)
		}
	}
	return append(rules, toResolvers(tunnel, resolvers)...), outside
}

// usualInterface is where the best default route leads.
func usualInterface(routes []route, v6 bool) uint64 {
	iface, best := uint64(nowhere), uint32(math.MaxUint32)
	for _, r := range routes {
		if r.prefix.Bits() != 0 || r.prefix.Addr().Is6() != v6 {
			continue
		}
		if iface == nowhere || r.metric < best || (r.metric == best && r.iface < iface) {
			iface, best = r.iface, r.metric
		}
	}
	return iface
}

// networks returns rules for what is behind another interface than usual. The
// narrower a network, the heavier its rule, as in a routing table.
func networks(routes []route, usual func(v6 bool) uint64) []rule {
	sorted := slices.Clone(routes)
	slices.SortFunc(sorted, func(a, b route) int {
		return cmp.Or(
			cmp.Compare(a.prefix.Bits(), b.prefix.Bits()),
			a.prefix.Addr().Compare(b.prefix.Addr()),
			cmp.Compare(a.metric, b.metric),
			cmp.Compare(a.iface, b.iface),
		)
	})

	var rules []rule
	found := 0
	leads := make(map[netip.Prefix]uint64, len(sorted))
	for _, r := range sorted {
		if r.prefix.Bits() == 0 {
			continue
		}
		spans := clip(spanOf(r.prefix))
		if len(spans) == 0 {
			continue
		}
		if _, worse := leads[r.prefix]; worse {
			continue
		}
		wider := usual(r.prefix.Addr().Is6())
		for bits := r.prefix.Bits() - 1; bits > 0; bits-- {
			around, _ := r.prefix.Addr().Prefix(bits)
			if iface, ok := leads[around]; ok {
				wider = iface
				break
			}
		}
		leads[r.prefix] = r.iface
		if r.iface == wider {
			continue
		}
		if found++; found > maxNetworks {
			break
		}
		for _, s := range spans {
			rules = append(rules, rule{s, r.iface, weightNetwork + uint64(r.prefix.Bits())})
		}
	}
	return rules
}

// toResolvers keeps the tunnel's DNS servers reachable, for programs that ask
// them without the help of Windows.
func toResolvers(tunnel uint64, resolvers []netip.Addr) []rule {
	var rules []rule
	for _, a := range resolvers {
		for _, s := range clip(span{a, a}) {
			rules = append(rules, rule{s, tunnel, weightResolver})
		}
	}
	return rules
}

func isPrivate(p netip.Prefix) bool {
	return slices.ContainsFunc(private, func(around netip.Prefix) bool {
		return around.Bits() <= p.Bits() && around.Contains(p.Addr())
	})
}

func spanOf(p netip.Prefix) span {
	p = p.Masked()
	last := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(last)*8; bit++ {
		last[bit/8] |= 0x80 >> (bit % 8)
	}
	end, _ := netip.AddrFromSlice(last)
	return span{p.Addr(), end}
}

// clip is what of s is routable.
func clip(s span) []span {
	var parts []span
	for _, r := range routable {
		if s.first.Is6() != r.first.Is6() || s.last.Less(r.first) || r.last.Less(s.first) {
			continue
		}
		part := s
		if part.first.Less(r.first) {
			part.first = r.first
		}
		if r.last.Less(part.last) {
			part.last = r.last
		}
		parts = append(parts, part)
	}
	return parts
}

// spansOf joins prefixes into as few spans as possible, in ascending order.
func spansOf(prefixes []netip.Prefix) []span {
	var parts []span
	for _, p := range prefixes {
		parts = append(parts, clip(spanOf(p))...)
	}
	slices.SortFunc(parts, func(a, b span) int { return a.first.Compare(b.first) })
	var joined []span
	for _, s := range parts {
		if n := len(joined); n > 0 && s.first.Is6() == joined[n-1].last.Is6() &&
			(s.first.Compare(joined[n-1].last) <= 0 || s.first == joined[n-1].last.Next()) {
			if joined[n-1].last.Less(s.last) {
				joined[n-1].last = s.last
			}
			continue
		}
		joined = append(joined, s)
	}
	return joined
}

// gaps is what of routable is in none of the spans, which come from [spansOf].
func gaps(spans []span) []span {
	var missing []span
	for _, r := range routable {
		next := r.first
		for _, s := range spans {
			if s.first.Is6() != r.first.Is6() || s.last.Less(r.first) || r.last.Less(s.first) {
				continue
			}
			if next.Less(s.first) {
				missing = append(missing, span{next, s.first.Prev()})
			}
			next = s.last.Next()
		}
		if next.Compare(r.last) <= 0 {
			missing = append(missing, span{next, r.last})
		}
	}
	return missing
}
