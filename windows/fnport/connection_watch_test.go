package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
)

func TestVPNWatchSwitchesOnlyAfterHTTPSAndDrainsOldFlows(t *testing.T) {
	ctx := context.Background()
	oldMock := newTransportMock(t)
	oldMock.start()
	old := transportClient(oldMock)
	defer old.close()
	newMock := newTransportMock(t)
	newMock.start()
	next := transportClient(newMock)
	defer next.close()
	router := &connectionRouter{}
	router.transport.Store(old)
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	orig, err := router.dial(ctx, dst, false)
	if err != nil {
		t.Fatal(err)
	}
	defer orig.Close()
	router.exitReport.Store(&vpn.ExitReport{Country: "LV"})
	ctl := &controller{tcp: &tcpRelay{connection: router}}
	starts := 0
	w := &connectionWatch{
		start: func(context.Context) (*connectionTransport, error) { starts++; return next, nil },
		probe: func(_ context.Context, c *connectionTransport) (vpn.ExitReport, error) {
			if router.transport.Load() != old {
				t.Fatal("unverified core installed")
			}
			if c == old {
				return vpn.ExitReport{}, &vpn.ExitProbeError{Stage: vpn.ExitProbeTLS}
			}
			return vpn.ExitReport{Country: "FI"}, nil
		},
	}
	w.check(ctx, router)
	if starts != 0 || ctl.connectionExit() != nil || ctl.connectionStatus() != statusVPNUnverified {
		t.Fatal("stale success or premature restart")
	}
	w.check(ctx, router)
	if starts != 1 || router.transport.Load() != next || ctl.connectionStatus() != statusVPNOnline || ctl.connectionExit().Country != "FI" {
		t.Fatal("candidate was not promoted")
	}
	fresh, err := router.dial(ctx, dst, false)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if fresh.(*connectionTracked).owner != next {
		t.Fatal("new flow routed to old core")
	}
	for _, c := range []net.Conn{orig, fresh} {
		c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		var got [2]byte
		if _, err := io.ReadFull(c, got[:]); err != nil || string(got[:]) != "ok" {
			t.Fatal("flow interrupted", err)
		}
	}
	if old.ctx.Err() != nil {
		t.Fatal("old core stopped during traffic")
	}
	orig.Close()
	if old.ctx.Err() == nil {
		t.Fatal("idle retired core was not stopped")
	}
}

func TestVPNWatchRejectsUnhealthyOrCancelledReplacement(t *testing.T) {
	for _, cancelDuringProbe := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		old := transportClient(newTransportMock(t))
		next := transportClient(newTransportMock(t))
		r := &connectionRouter{}
		r.transport.Store(old)
		starts := 0
		w := &connectionWatch{
			start: func(context.Context) (*connectionTransport, error) { starts++; return next, nil },
			probe: func(_ context.Context, c *connectionTransport) (vpn.ExitReport, error) {
				if cancelDuringProbe && c == next {
					cancel()
					return vpn.ExitReport{Country: "FI"}, nil
				}
				return vpn.ExitReport{}, errors.New("untrusted")
			},
		}
		w.check(ctx, r)
		w.check(ctx, r)
		w.check(ctx, r)
		if starts != 1 || r.transport.Load() != old || old.ctx.Err() != nil || next.ctx.Err() == nil || r.exitReport.Load() != nil {
			t.Fatal("failed replacement disturbed active core or repeated too soon")
		}
		cancel()
		old.close()
	}
}

func TestVPNWatchRecoversExitedCoreAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &connectionRouter{}
	old := transportClient(newTransportMock(t))
	old.done = make(chan struct{})
	close(old.done)
	defer old.close()
	r.transport.Store(old)
	next := transportClient(newTransportMock(t))
	defer next.close()
	w := &connectionWatch{done: make(chan struct{}), manual: make(chan struct{}, 1), trouble: make(chan struct{}, 1)}
	w.start = func(context.Context) (*connectionTransport, error) { return next, nil }
	w.probe = func(_ context.Context, tr *connectionTransport) (vpn.ExitReport, error) {
		if tr != next {
			t.Error("checked exited core")
		}
		return vpn.ExitReport{Country: "LV"}, nil
	}
	r.watch = w
	go w.run(ctx, r)
	deadline := time.Now().Add(time.Second)
	for r.exitReport.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-w.done:
	case <-time.After(time.Second):
		t.Fatal("worker survived cancellation")
	}
	if r.transport.Load() != next || r.probing.Load() {
		t.Fatal("exit did not trigger verified replacement")
	}
}

func TestVPNProbeFailureStage(t *testing.T) {
	for _, s := range []string{"dns", "tcp", "tls", "http", "response"} {
		if exitFailureStage(&vpn.ExitProbeError{Stage: s}) != s {
			t.Fatal("wrong stage", s)
		}
	}
	if exitFailureStage(&connectionSetupError{stage: "socks_read"}) != "socks_read" || exitFailureStage(errors.New("secret")) != "unknown" {
		t.Fatal("unsafe diagnostic")
	}
}

func TestVPNWatchMeasuresServerPingOnDemandAndPreservesAcrossPeriodicChecks(t *testing.T) {
	ctx := context.Background()
	r := &connectionRouter{}
	pings := 0
	w := &connectionWatch{
		probe: func(context.Context, *connectionTransport) (vpn.ExitReport, error) {
			return vpn.ExitReport{Country: "NL", City: "Амстердам", RTT: 240 * time.Millisecond}, nil
		},
		ping: func(context.Context) time.Duration {
			pings++
			return 37 * time.Millisecond
		},
	}
	w.checkWithPing(ctx, r, true)
	got := r.exitReport.Load()
	if got == nil || got.ServerPing != 37*time.Millisecond || pings != 1 {
		t.Fatalf("initial ServerPing not recorded: %+v pings=%d", got, pings)
	}
	// Periodic background check must keep ServerPing without re-pinging the server.
	w.check(ctx, r)
	got = r.exitReport.Load()
	if got == nil || got.ServerPing != 37*time.Millisecond || pings != 1 {
		t.Fatalf("periodic check lost ServerPing or re-pinged: %+v pings=%d", got, pings)
	}
}
