// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

//go:build amd64 || arm64

package splittunnel

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// lastLookups is what Windows gets to end the lookups that are with other servers.
const lastLookups = 5 * time.Second

// Names holds Windows to the DNS servers of a tunnel.
type Names struct {
	stop    chan struct{}
	stopped sync.WaitGroup
}

// OnlyResolvers blocks what Windows asks any other DNS server outside the
// tunnel, until it is closed or the process ends. Windows still tries, and a
// lookup can take 12 seconds then. So this is only to be sure, next to a rule of
// the name resolution policy table that names these servers.
//
// It begins 5 seconds later. A lookup that was with another server when the rule
// came would not get its answer any more. A program that asks a server by itself
// is not held back.
//
// This works on every Windows that WireGuard for Windows does. A [Session] with
// [Include] has it already.
func OnlyResolvers(tunnel winipcfg.LUID, resolvers []netip.Addr, log func(format string, args ...any)) *Names {
	n := &Names{stop: make(chan struct{})}
	n.stopped.Go(func() {
		select {
		case <-n.stop:
			return
		case <-time.After(lastLookups):
		}
		e, err := blockOthers(tunnel, resolvers)
		if err != nil {
			log("Other DNS servers are not blocked: %v", err)
			return
		}
		<-n.stop
		e.close()
	})
	return n
}

// Close lets Windows ask all servers again.
func (n *Names) Close() {
	if n == nil {
		return
	}
	close(n.stop)
	n.stopped.Wait()
}

func blockOthers(tunnel winipcfg.LUID, resolvers []netip.Addr) (*engine, error) {
	dnsService, err := serviceDescriptor("Dnscache")
	if err != nil {
		return nil, err
	}
	e, err := openEngine("Names in the tunnel")
	if err != nil {
		return nil, err
	}
	var m memory
	defer m.Unpin()
	err = e.change(func() error {
		for _, layer := range []struct {
			key windows.GUID
			v6  bool
		}{{layerConnect4, false}, {layerConnect6, true}} {
			var allowed []condition
			for _, a := range resolvers {
				if a.Is6() == layer.v6 {
					allowed = append(allowed, m.isRemote(span{a, a}))
				}
			}
			if len(allowed) > 0 {
				if _, err := e.addFilter(layer.key, 15, actionPermit, allowed...); err != nil {
					return err
				}
			}
			if _, err := e.addFilter(layer.key, 14, actionPermit, isLocal); err != nil {
				return err
			}
			if _, err := e.addFilter(layer.key, 13, actionBlock, m.isUser(dnsService), not(m.isOn(uint64(tunnel))), isPort(53), isPort(443), isPort(853)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}
