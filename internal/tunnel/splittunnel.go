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

	"github.com/mysteriumnetwork/wireguard_svc/internal/wgquick"
	"github.com/mysteriumnetwork/wireguard_svc/splittunnel"
	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/services"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// errorSplitTunnel is an exit code of the service. WireGuard's own end at 16.
const errorSplitTunnel services.Error = 100

// split is what a configuration says about programs. Nil, all use the tunnel.
type split struct {
	mode     splittunnel.Mode
	programs []string
	// all is set by a /0, the wish that nothing gets around the tunnel.
	all bool
}

func (s *split) isInclude() bool { return s != nil && s.mode == splittunnel.Include }

func loadConfig(path string) (*conf.Config, *split, error) {
	if conf.PathIsEncrypted(path) {
		config, err := conf.LoadFromPath(path)
		return config, nil, err
	}
	name, err := conf.NameFromPath(path)
	if err != nil {
		return nil, nil, err
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	rest, mode, programs, err := wgquick.Applications(string(text))
	if err != nil {
		return nil, nil, err
	}
	config, err := conf.FromWgQuickWithUnknownEncoding(rest, name)
	if err != nil || mode == 0 {
		return config, nil, err
	}

	// WireGuard would block whatever is not in the tunnel, which is where a part
	// of the traffic now belongs. Two halves are the same without that.
	s := &split{mode: mode, programs: programs}
	for i := range config.Peers {
		var allowed []netip.Prefix
		for _, p := range config.Peers[i].AllowedIPs {
			if p.Bits() > 0 {
				allowed = append(allowed, p)
				continue
			}
			s.all = true
			lower := netip.PrefixFrom(p.Masked().Addr(), 1)
			upper := lower.Addr().AsSlice()
			upper[0] = 0x80
			addr, _ := netip.AddrFromSlice(upper)
			allowed = append(allowed, lower, netip.PrefixFrom(addr, 1))
		}
		config.Peers[i].AllowedIPs = allowed
	}
	return config, s, nil
}

func (s *split) start(config *conf.Config, luid winipcfg.LUID) (*splittunnel.Session, error) {
	if s == nil {
		return nil, nil
	}
	log.Println("Splitting the traffic by program")
	var carried []netip.Prefix
	for _, peer := range config.Peers {
		carried = append(carried, peer.AllowedIPs...)
	}
	if s.all {
		// Not in the other family either.
		carried = []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
	}
	session, err := splittunnel.Start(splittunnel.Config{
		Mode:      s.mode,
		Programs:  s.programs,
		Tunnel:    luid,
		Carried:   carried,
		Resolvers: config.Interface.DNS,
		Log:       log.Printf,
	})
	if err != nil {
		return nil, fmt.Errorf("split tunneling: %w", err)
	}
	return session, nil
}

// routes replaces those to the AllowedIPs, which would take all programs along.
func (s *split) routes(config *conf.Config, allowed []*winipcfg.RouteData) []*winipcfg.RouteData {
	if !s.isInclude() {
		return allowed
	}
	routes := []*winipcfg.RouteData{{
		Destination: netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		NextHop:     netip.IPv4Unspecified(),
		Metric:      splittunnel.DefaultRouteMetric,
	}}
	for _, address := range config.Interface.Addresses {
		if address.Addr().Is6() && !address.Addr().IsLinkLocalUnicast() {
			routes = append(routes, &winipcfg.RouteData{
				Destination: netip.PrefixFrom(netip.IPv6Unspecified(), 0),
				NextHop:     netip.IPv6Unspecified(),
				Metric:      splittunnel.DefaultRouteMetric,
			})
			break
		}
	}
	for _, server := range config.Interface.DNS {
		hop := netip.IPv4Unspecified()
		if server.Is6() {
			hop = netip.IPv6Unspecified()
		}
		routes = append(routes, &winipcfg.RouteData{Destination: netip.PrefixFrom(server, server.BitLen()), NextHop: hop})
	}
	return routes
}
