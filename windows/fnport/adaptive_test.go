package main

import (
	"net/netip"
	"testing"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/qos"
)

func TestAdaptiveGameStall(t *testing.T) {
	now := time.Now()
	for _, n := range []int64{9, 12, 17, 25, 26} {
		f := &uflow{port: 30001}
		f.in.Store(n)
		f.out.Store(freezeOut)
		f.outAtReply = n
		if f.recordStop(now, time.Minute) || f.recordStop(now, time.Minute) {
			t.Fatal("a single port established a threshold", n)
		}
		f.port++
		if !f.recordStop(now, time.Minute) {
			t.Fatal("missed matching stalls on fresh ports", n)
		}
		f.port++
		f.waitingSince = now.Add(-3 * time.Second)
		f.last = now.Add(-time.Millisecond)
		needed := max(int64(probePkts), 2*n)
		f.out.Store(needed - 1)
		if f.stalled(now) {
			t.Fatal("too few sends", n)
		}
		f.out.Store(needed)
		if !f.stalled(now) || f.stalled(now.Add(time.Minute)) {
			t.Fatal("threshold or expiry", n)
		}
		f.stops.until = now
		if f.stalled(now) {
			t.Fatal("expired evidence", n)
		}
		f.stops.until = now.Add(time.Minute)
		f.outAtReply = needed - 1
		if f.stalled(now) {
			t.Fatal("too few sends after the latest reply", n)
		}
		f.outAtReply = n
		f.writeFailed = true
		if f.stalled(now) {
			t.Fatal("local write failure", n)
		}
		f.writeFailed = false
		f.last = f.waitingSince
		if f.stalled(now) {
			t.Fatal("idle game", n)
		}
		f.last = now
		f.waitingSince = now.Add(-time.Second)
		if f.stalled(now) {
			t.Fatal("did not wait for replies", n)
		}
		f.noteReply(now)
		if f.stops.confirmed || f.stalled(now) {
			t.Fatal("threshold survived new replies", n)
		}
	}
}

func TestGameStallRejectsUnrelatedCounts(t *testing.T) {
	now := time.Now()
	f := &uflow{port: 31000}
	f.out.Store(freezeOut)
	// Observed on 9070 and 9066. Varying final counts do not establish a limit.
	for _, n := range []int64{12, 9, 18, 16, 12, 0, 0, 27, 27} {
		f.port++
		f.in.Store(n)
		if f.recordStop(now, time.Minute) || f.stops.confirmed {
			t.Fatal("unrelated counts enabled early remap", n)
		}
	}
	f.in.Store(12)
	f.recordStop(now, time.Minute)
	f.port++
	if f.recordStop(now.Add(time.Minute), time.Minute) {
		t.Fatal("stale observation used")
	}
}

func TestAdaptiveEchoSelection(t *testing.T) {
	prefix := func(n int) probeReply {
		return probeReply{got: n, echoes: 1<<n - 1}
	}
	for _, n := range []int{12, 17, 25, 27, 29} {
		rs := map[int]probeReply{10001: prefix(n), 10002: prefix(n)}
		stop, beyond := echoBoundary(rs)
		if stop != n || beyond != 0 || rs[10001].passes(beyond) != (n >= probePass) {
			t.Fatal("missing positive control changed the pass rule", n)
		}
		rs[10003] = prefix(30)
		stop, beyond = echoBoundary(rs)
		if stop != n || beyond != n || rs[10001].passes(beyond) || !rs[10003].passes(beyond) {
			t.Fatal("port beyond repeated cutoff not preferred", n)
		}
	}
	rs := map[int]probeReply{1: prefix(12), 2: {got: 12, echoes: qos.Echoes(1<<12-1) << 18}, 3: prefix(30)}
	if stop, _ := echoBoundary(rs); stop != 0 {
		t.Fatal("gaps counted as a cutoff")
	}
}

func TestEarlyFreezeLearnCountsBatchNotSparse(t *testing.T) {
	cfg := testConfig()
	p := newProber(cfg, &counters{})
	// Sparse replies (< earlyFreezeMin) must never count as fake failures.
	for i := 0; i < 10; i++ {
		p.learn([]int{6, 6})
	}
	if p.fakeTries != 0 {
		t.Fatalf("sparse replies counted toward fakeTries: %d", p.fakeTries)
	}
	// A single 12-reply port mixed with silence is not a clean early-freeze batch.
	p.learn([]int{12, 0})
	if p.fakeTries != 0 {
		t.Fatalf("mixed early/silent batch counted toward fakeTries: %d", p.fakeTries)
	}
	// Repeated 11-13 reply batches (new TSPU cutoff) must drive fake switching.
	for i := 0; i < 8; i++ {
		p.learn([]int{11, 13})
	}
	if p.stat.snapshot().FakeSwitch != 1 {
		t.Fatalf("repeated 11-13 reply freezes did not switch fake (tries=%d, switches=%d)", p.fakeTries, p.stat.snapshot().FakeSwitch)
	}
}

func TestNoteFlowPassedDisablesCappedHandshakeProbes(t *testing.T) {
	cfg := testConfig()
	p := newProber(cfg, &counters{})
	dst := netip.MustParseAddrPort("198.51.100.10:15002")
	tg := p.target(dst)
	tg.sameCountVal, tg.sameCountHits = 25, 4
	p.noteFlowPassed(dst)
	if tg.mode != modeBlind || p.gameOffUntil.IsZero() {
		t.Fatalf("capped handshake probes not disabled after healthy game flow: mode=%v offUntil=%v", tg.mode, p.gameOffUntil)
	}
}
