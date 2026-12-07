package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// A blocked Epic DNS request must neither delay the first endpoint attempt nor
// outlive the WARP session, including when endpoint selection itself fails.
func TestWarpStartupWithBlockedDNS(t *testing.T) {
	for _, outcome := range []string{"stop", "no endpoint"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			relay := &tcpRelay{ctx: ctx}
			lookupStarted := make(chan struct{})
			lookupStopped := make(chan struct{})
			lookup := func(ctx context.Context, host string) []netip.Addr {
				close(lookupStarted)
				<-ctx.Done()
				close(lookupStopped)
				return nil
			}
			called := false
			connect := func(ws warpSettings) (*warpTunnel, error) {
				select {
				case <-lookupStarted:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				called = ctx.Err() == nil
				if !relay.warpWait.Load() || !relay.warpName("epicgames.com") {
					t.Error("Epic policy was not installed before endpoint selection")
				}
				if outcome == "stop" {
					cancel()
					return nil, ws.ctx.Err()
				}
				return nil, errors.New("no endpoint")
			}
			runWarpSession(warpSettings{Always: true, Domains: []string{"epicgames.com"}}, relay, lookup, connect)
			if !called {
				t.Fatal("endpoint selection waited for DNS")
			}
			select {
			case <-lookupStopped:
			default:
				t.Fatal("DNS worker survived WARP shutdown")
			}
			if relay.warpWait.Load() {
				t.Fatal("connections still waiting for WARP after shutdown")
			}
		})
	}
}

func TestWarpAllowedCountriesAndFallback(t *testing.T) {
	cases := []struct {
		colo string
		rtt  time.Duration
	}{
		{"HKG", 10 * time.Millisecond}, {"DME", 5 * time.Millisecond}, {"FRA", 20 * time.Millisecond},
		{"HEL", 90 * time.Millisecond}, {"RIX", 65 * time.Millisecond}, {"WAW", 80 * time.Millisecond}, {"TLL", 70 * time.Millisecond}, {"ARN", 55 * time.Millisecond},
	}
	best := ""
	var rtt time.Duration
	for _, c := range cases {
		if betterWarpExit(c.colo, c.rtt, best, rtt) {
			best, rtt = c.colo, c.rtt
		}
	}
	if best != "ARN" {
		t.Fatalf("chose %s instead of lowest RTT in preferred countries", best)
	}
	if betterWarpExit("FRA", time.Millisecond, best, rtt) {
		t.Fatal("Germany displaced preferred country")
	}
	if betterWarpExit("HKG", time.Millisecond, "", 0) || betterWarpExit("XXX", time.Millisecond, "", 0) {
		t.Fatal("accepted excluded/unknown country")
	}
	best = ""
	rtt = 0
	for _, c := range []struct {
		colo string
		rtt  time.Duration
	}{{"DME", time.Millisecond}, {"MUC", 45 * time.Millisecond}, {"FRA", 60 * time.Millisecond}} {
		if betterWarpExit(c.colo, c.rtt, best, rtt) {
			best, rtt = c.colo, c.rtt
		}
	}
	if best != "MUC" {
		t.Fatal("Germany fallback not compared by RTT")
	}
}

func TestWarpProbeRequiresFullDownload(t *testing.T) {
	for _, size := range []int{256 << 10, warpProbeBytes} {
		t.Run(time.Duration(size).String(), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.CopyN(w, zeroReader{}, int64(size)) }))
			defer srv.Close()
			d, why := measureWarpDownload(context.Background(), srv.Client(), srv.URL+"/")
			if size < warpProbeBytes {
				if why == "" {
					t.Fatal("old small download still accepted")
				}
				return
			}
			if why != "" || d.Bytes != warpProbeBytes || d.mbps() <= 0 {
				t.Fatalf("full download rejected: %s", why)
			}
		})
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestWarpProbeRejectsBurstThenStall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.CopyN(w, zeroReader{}, 256<<10)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	d, why := measureWarpDownload(ctx, srv.Client(), srv.URL+"/")
	if why == "" || d.Bytes != 0 {
		t.Fatal("accepted burst followed by stalled tunnel")
	}
}

func TestWarpRouteVisibleToUDPBeforeEndOfWarmup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cfg := testConfig()
	router := &connectionRouter{settings: connectionSettings{Enabled: true, Epic: true}}
	dns := newWinDNSBroker(router, nil, cfg.routes)
	relay := &tcpRelay{ctx: ctx, dns: dns}
	e := &engine{cfg: cfg, connection: router, tcp: relay, dns: dns}
	ip := netip.MustParseAddr("192.0.2.8")
	dns.addRoute = func(netip.Prefix) error { return nil }
	second := make(chan struct{})
	lookup := func(ctx context.Context, host string) []netip.Addr {
		if host == "epicgames.com" {
			return []netip.Addr{ip}
		}
		close(second)
		<-ctx.Done()
		return nil
	}
	connect := func(warpSettings) (*warpTunnel, error) {
		select {
		case <-second:
			if !e.routed(ip) || relay.epicIP(ip) || dns.leases.ServiceOf(ip) != "" {
				t.Error("first host route should work before the TCP snapshot or DNS lease")
			}
		case <-ctx.Done():
			t.Error("second lookup never started")
		}
		cancel()
		return nil, ctx.Err()
	}
	runWarpSession(warpSettings{Always: true, Domains: []string{"epicgames.com", "fortnite.com"}}, relay, lookup, connect)
}
