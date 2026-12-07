package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
	"golang.org/x/net/dns/dnsmessage"
)

// These queries locate the VPN itself. They must neither enter its own tunnel
// nor depend on the DNS servers installed on Wintun.
func lookupVPNNode(ctx context.Context, host string) []netip.Addr {
	return resolveVPNNode(ctx, host, func(ctx context.Context, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		return wnet.DialTCP(ctx, ap)
	})
}

func resolveVPNNode(parent context.Context, host string, dial func(context.Context, string) (net.Conn, error)) []netip.Addr {
	ctx, cancel := context.WithTimeout(parent, 4500*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	providers := [...]struct{ mode, name string }{
		{"https", "cloudflare"}, {"https", "google"}, {"https", "yandex"}, {"tls", "quad9"},
	}
	for i, p := range providers {
		if ctx.Err() != nil {
			break
		}
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(providers)-i))
		// net/http can otherwise keep a pending dial alive after the request ends.
		client := vpn.NewDoHClient(p.mode, p.name, func(_ context.Context, addr string) (net.Conn, error) {
			return dial(attempt, addr)
		})
		ips := client.LookupA(attempt, host)
		stop()
		client.CloseIdle()
		if len(ips) > 0 {
			return ips
		}
	}
	return nil
}

// sing-box uses exactly one explicit domain_resolver for a server address.
// Expose only the configured VPN hostnames over loopback. Keep the original
// server name in the outbound for TLS/Reality and let the core cache DNS.
type nodeDNS struct {
	socket *net.UDPConn
	hosts  map[string]bool
	lookup func(context.Context, string) []netip.Addr
	done   chan struct{}
}

func (b *nodeDNS) open(nodes map[string]map[string]any) (map[string]any, error) {
	b.hosts = make(map[string]bool)
	for _, node := range nodes {
		server, _ := node["server"].(string)
		name := strings.TrimSuffix(strings.ToLower(server), ".")
		if _, err := netip.ParseAddr(name); err != nil && name != "" && vpn.CleanDomain(name) == name {
			b.hosts[name] = true
		}
	}
	if len(b.hosts) == 0 {
		return nil, nil
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, errors.New("не открыть локальный DNS для адреса VPN")
	}
	b.socket = socket
	if b.lookup == nil {
		b.lookup = lookupVPNNode
	}
	return map[string]any{"type": "udp", "tag": "bootstrap", "server": "127.0.0.1", "server_port": socket.LocalAddr().(*net.UDPAddr).Port, "inet4_bind_address": "127.0.0.1"}, nil
}

func (b *nodeDNS) serve(ctx context.Context) {
	defer close(b.done)
	stop := context.AfterFunc(ctx, func() { b.socket.Close() })
	defer stop()
	defer b.socket.Close()
	var packet [1024]byte
	var failures connectionFailureWindow
	// Only configured names can enter this bounded cache. Coalesce bursts of
	// queries while sing-box is filling its own cache or an upstream is down.
	type recentAnswer struct {
		ips   []netip.Addr
		until time.Time
	}
	recent := make(map[string]recentAnswer)
	for ctx.Err() == nil {
		n, peer, err := b.socket.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			return
		}
		if !peer.Addr().IsLoopback() || n == len(packet) {
			continue
		}
		var query dnsmessage.Message
		if query.Unpack(packet[:n]) != nil || query.Response || query.OpCode != 0 || len(query.Questions) != 1 {
			continue
		}
		q := query.Questions[0]
		name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
		if q.Class != dnsmessage.ClassINET || !b.hosts[name] {
			continue
		}
		response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionDesired: query.RecursionDesired, RecursionAvailable: true}, Questions: query.Questions}
		if q.Type == dnsmessage.TypeA {
			entry := recent[name]
			if time.Now().After(entry.until) {
				entry.ips = b.lookup(ctx, name)
				entry.until = time.Now().Add(2 * time.Second)
				recent[name] = entry
			}
			for _, ip := range entry.ips {
				if !ip.Is4() {
					continue
				}
				response.Answers = append(response.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
					Body:   &dnsmessage.AResource{A: ip.As4()},
				})
				if len(response.Answers) == 8 {
					break
				}
			}
			if len(response.Answers) == 0 && ctx.Err() == nil {
				response.RCode = dnsmessage.RCodeServerFailure
				if _, show := failures.record(time.Now()); show {
					logf("Подключения: не удалось определить адрес VPN-сервера (этап dns, DoH и DoT)")
				}
			}
		}
		if wire, err := response.Pack(); err == nil {
			_, _ = b.socket.WriteToUDPAddrPort(wire, peer)
		}
	}
}
