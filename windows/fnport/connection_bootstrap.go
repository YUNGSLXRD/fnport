package main

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
)

// These queries locate the VPN itself. They must neither enter its own tunnel
// nor depend on the DNS servers installed on Wintun.
func lookupVPNNode(ctx context.Context, host string) []netip.Addr {
	return vpn.ResolveVPNNode(ctx, host, func(ctx context.Context, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		return wnet.DialTCP(ctx, ap)
	})
}

func setupNodeDNS(b *vpn.NodeDNS, nodes map[string]map[string]any) (map[string]any, error) {
	if b.Lookup == nil {
		b.Lookup = lookupVPNNode
	}
	var failures connectionFailureWindow
	b.OnFailure = func() {
		if _, show := failures.record(time.Now()); show {
			logf("Подключения: не удалось определить адрес VPN-сервера (этап dns, DoH и DoT)")
		}
	}
	return b.Open(nodes)
}
