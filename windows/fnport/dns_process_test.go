package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
	"golang.org/x/net/dns/dnsmessage"
)

func TestSelectedProcessDNS(t *testing.T) {
	src := netip.MustParseAddrPort("10.254.77.2:44444")
	dst := netip.AddrPortFrom(wnet.TunDNSAddr, 53)
	router := &connectionRouter{settings: connectionSettings{Enabled: true, Processes: []string{"chrome.exe"}}}
	b := newWinDNSBroker(router, nil, nil)
	for _, proto := range []uint8{6, 17} {
		for _, name := range []string{"chrome.exe", "svchost.exe", "other.exe", ""} {
			router.ownerLookup = func(p uint8, s, d netip.AddrPort) (wnet.ProcessOwner, error) {
				if p != proto || s != src || d != dst {
					t.Fatal("DNS ownership lookup used the wrong endpoints")
				}
				return wnet.ProcessOwner{Name: name}, nil
			}
			want := dnsOrdinary
			if name == "chrome.exe" {
				want = dnsSelected
			} else if name == "svchost.exe" {
				want = dnsWindows
			}
			if got := b.dnsCaller(proto, src, dst); got != want {
				t.Fatalf("protocol %d owner %q: selected=%v", proto, name, got)
			}
		}
	}

	router.settings.Processes = []string{"svchost.exe"}
	router.ownerLookup = func(uint8, netip.AddrPort, netip.AddrPort) (wnet.ProcessOwner, error) {
		return wnet.ProcessOwner{Name: "SVCHOST.EXE"}, nil
	}
	if b.dnsCaller(17, src, dst) != dnsWindows {
		t.Fatal("Windows DNS Client mistaken for an individual app")
	}
	router.settings.Processes = []string{"chrome.exe"}
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("www.example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{q}}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	msg.Response = true
	msg.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 60},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}},
	}}
	reply, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	b.dohPrimary = vpn.NewDoHClient("plain", "google", func(context.Context, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if query, err := vpn.ReadTCPDNS(server); err == nil && bytes.Equal(query, wire) {
				_ = vpn.WriteTCPDNS(server, reply)
			}
		}()
		return client, nil
	})
	if got := b.answer(context.Background(), wire, dnsSelected); !bytes.Equal(got, reply) {
		t.Fatal("query for an unlisted domain did not use the selected application's resolver")
	}
	if len(b.addedRoutes) != 0 || b.leases.ServiceOf(netip.MustParseAddr("192.0.2.42")) != "" {
		t.Fatal("an application query created routing policy for other applications")
	}
}

func TestTunnelDNSFallsBackAfterTimeout(t *testing.T) {
	for _, host := range []string{"discord.com.", "www.epicgames.com."} {
		t.Run(host, func(t *testing.T) {
			router := &connectionRouter{settings: connectionSettings{Enabled: true, Epic: true, Discord: true}}
			// Only the two tunnel resolvers are permitted in this test.
			router.always.Store(true)
			b := newWinDNSBroker(router, nil, nil)
			q := dnsmessage.Question{Name: dnsmessage.MustNewName(host), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
			m := dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{q}}
			wire, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			m.Response = true
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}},
			}}
			want, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			// The primary accepts a connection but never replies to TLS.
			client, silent := net.Pipe()
			defer client.Close()
			defer silent.Close()
			b.dohPrimary = vpn.NewDoHClient("https", "cloudflare", func(context.Context, string) (net.Conn, error) {
				return client, nil
			})
			b.dohFallback = vpn.NewDoHClient("plain", "google", func(ctx context.Context, _ string) (net.Conn, error) {
				calls++
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					if msg, err := vpn.ReadTCPDNS(server); err == nil && bytes.Equal(wire, msg) {
						_ = vpn.WriteTCPDNS(server, want)
					}
				}()
				return client, nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			got := b.answer(ctx, wire, dnsOrdinary)
			if calls != 1 || !bytes.Equal(got, want) {
				t.Fatalf("primary stalled, fallback calls=%d, correct reply=%v", calls, bytes.Equal(got, want))
			}
			if b.leases.ServiceOf(netip.MustParseAddr("192.0.2.42")) != b.service(host) {
				t.Fatal("fallback reply did not populate service routes")
			}
		})
	}
}

func TestHostRoutesSurviveServiceLeaseExpiry(t *testing.T) {
	router := &connectionRouter{settings: connectionSettings{Enabled: true, Epic: true}}
	cfg := testConfig()
	b := newWinDNSBroker(router, nil, cfg.routes)
	e := &engine{cfg: cfg, connection: router, dns: b}
	ip := netip.MustParseAddr("192.0.2.9")
	unrelated := netip.MustParseAddr("192.0.2.10")
	n := 0
	b.addRoute = func(p netip.Prefix) error {
		n++
		if p != netip.PrefixFrom(ip, 32) {
			t.Fatalf("unexpected route %v", p)
		}
		return nil
	}
	if e.routed(ip) || e.routed(unrelated) {
		t.Fatal("accepted unconfigured destination")
	}
	if added, ok := b.ensureRoute(ip); !added || !ok || !e.routed(ip) || b.leases.ServiceOf(ip) != "" {
		t.Fatal("UDP dropped between the WARP route and DNS refresh")
	}
	newIPs := b.leases.AddStatic("epic", []netip.Addr{ip}, time.Minute)
	if b.installIPs(newIPs) != 0 || n != 1 {
		t.Fatal("duplicate host route")
	}
	b.leases.Snapshot(time.Now().Add(2 * time.Minute))
	if b.leases.ServiceOf(ip) != "" || !e.routed(ip) || e.routed(unrelated) || inPrefixes(ip, e.cfg.routes) {
		t.Fatal("host route lost or game ranges changed")
	}
}

func TestFailedDynamicRouteRetried(t *testing.T) {
	router := &connectionRouter{settings: connectionSettings{Enabled: true, Epic: true}}
	b := newWinDNSBroker(router, nil, nil)
	ip := netip.MustParseAddr("192.0.2.42")
	n := 0
	b.addRoute = func(netip.Prefix) error {
		n++
		if n == 1 {
			return errors.New("temporary failure")
		}
		return nil
	}
	if b.installIPs(b.leases.AddStatic("epic", []netip.Addr{ip}, time.Minute)) != 0 || b.hasHostRoute(ip) {
		t.Fatal("cached a failed route")
	}
	if updates := b.leases.AddStatic("epic", []netip.Addr{ip}, time.Minute); len(updates) != 0 {
		t.Fatal("expected a renewal")
	}
	b.retryHostRoutes(context.Background())
	b.retryHostRoutes(context.Background())
	if !b.hasHostRoute(ip) || n != 2 || b.retryRoutes {
		t.Fatal("failed route lost or duplicated")
	}
}
