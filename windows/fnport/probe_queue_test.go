package main

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Keep another assignment/probe running, as in a batch of regional connections
// from the real log. The queued flow must actually send UDP before that work
// releases its lock, while reporting its source port as untested.
func TestQueuedGameFlowSendsBeforeUnrelatedProbesFinish(t *testing.T) {
	for _, blocker := range []string{"assignment", "probe"} {
		t.Run(blocker, func(t *testing.T) {
			srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			cfg := testConfig()
			cfg.fakes = nil
			cfg.pairOffset = 0
			e := newEngine(cfg, newChanDev(), clientIP, nil)
			defer e.close()
			dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
			started := time.Now().Add(-maxProbeQueueWait + 100*time.Millisecond)
			payload := []byte("queued initial handshake")
			f := &uflow{key: flowKey{50000, dst, clientIP}, game: true, match: true, started: started, last: time.Now(), pending: [][]byte{payload}}
			e.flows[f.key] = f
			mu := &e.portMu
			if blocker == "probe" {
				mu = &e.prober.mu
			}
			mu.Lock()
			defer mu.Unlock()
			done := make(chan struct{})
			go func() { defer close(done); e.assign(f) }()
			srv.SetReadDeadline(time.Now().Add(time.Second))
			var buf [128]byte
			n, _, err := srv.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				t.Fatalf("queued flow did not send while unrelated %s stayed blocked: %v", blocker, err)
			}
			if !bytes.Equal(buf[:n], payload) {
				t.Fatal("initial game datagram changed")
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("assignment did not finish")
			}
			info := f.info(true)
			if q := info.Initial; q.wait < maxProbeQueueWait-100*time.Millisecond || q.packets != 1 || q.dropped != 0 {
				t.Fatalf("bad initial queue snapshot: %+v", q)
			}
			if !info.NoGood || info.Port == 0 || e.stat.snapshot().Tested != 0 {
				t.Fatalf("untested fallback misreported: %+v", info)
			}
		})
	}
}

func TestGameProbeQueueStopsWithEngine(t *testing.T) {
	e := newEngine(testConfig(), newChanDev(), clientIP, nil)
	e.portMu.Lock()
	defer e.portMu.Unlock()
	dst := netip.MustParseAddrPort("127.0.0.1:15123")
	f := &uflow{key: flowKey{50000, dst, clientIP}, game: true, started: time.Now(), last: time.Now(), pending: [][]byte{[]byte("cancelled")}}
	e.flows[f.key] = f
	assigned := make(chan struct{})
	go func() { defer close(assigned); e.assign(f) }()
	e.close()
	select {
	case <-assigned:
	case <-time.After(time.Second):
		t.Fatal("stopping left an assignment waiting")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn != nil {
		t.Fatal("a queued assignment opened a socket after shutdown")
	}
}

func TestProbeBudgetReportsOnceWithoutSending(t *testing.T) {
	cfg := testConfig()
	p := newProber(cfg, &counters{})
	p.budgetWindow = time.Now()
	p.budgetUsed = cfg.budget
	before := len(logLines())
	for _, dst := range []string{"127.0.0.1:15001", "127.0.0.1:15002"} {
		if choice := p.pick(netip.MustParseAddrPort(dst), func(int) bool { return false }); choice.port != 0 {
			t.Fatal("budget exhausted but a port was reported as passing")
		}
	}
	lines := logLines()[before:]
	if got := strings.Count(strings.Join(lines, "\n"), "лимит проверок исчерпан"); got != 1 {
		t.Fatalf("budget message repeated %d times: %v", got, lines)
	}
	if p.stat.snapshot().Tested != 0 || p.budgetUsed != cfg.budget {
		t.Fatal("new probe sent after budget was exhausted")
	}
}

// A few replies at a neighboring TTL can be rate limiting or loss. They must
// not replace the current TTL merely because the current flow was silent.
func TestSparseTTLRepliesDoNotChangeRuntimeTTL(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		var b [2048]byte
		counts := map[int]int{}
		for {
			n, from, err := srv.ReadFromUDPAddrPort(b[:])
			if err != nil {
				return
			}
			if n > 1000 {
				continue
			}
			counts[int(from.Port())]++
			if counts[int(from.Port())] <= 6 {
				srv.WriteToUDPAddrPort(b[:n], from)
			}
		}
	}()
	cfg := testConfig()
	cfg.budget = 1
	p := newProber(cfg, &counters{})
	dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, ok := p.searchTTL(dst, p.target(dst), func(int) bool { return false }, true, probeWindow{}); ok {
		t.Fatal("limited replies accepted as a passing port")
	}
	if got := p.fakeTTL(); got != cfg.fakeTTL {
		t.Fatalf("TTL changed from %d to %d on only six replies", cfg.fakeTTL, got)
	}
	if p.stat.snapshot().Tested != 1 {
		t.Fatal("expected exactly one bounded local probe")
	}
}

// Local model of a server that sends the first 25 replies on each port.
// Repeated rounds and the nested TTL search must share the original deadline.
func TestGameProbeDeadlineIncludesTTLSearch(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	payload := []byte("initial game datagram")
	got := make(chan time.Time, 1)
	go func() {
		var buf [2048]byte
		seen := make(map[netip.AddrPort]int)
		for {
			n, peer, err := srv.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			switch {
			case bytes.Equal(buf[:n], payload):
				got <- time.Now()
			case bytes.Equal(buf[:n], handshake):
				seen[peer]++
				if seen[peer] <= 25 {
					srv.WriteToUDPAddrPort(buf[:n], peer)
				}
			}
		}
	}()
	cfg := testConfig()
	cfg.fakeTTL = 3
	cfg.pairOffset = 0
	e := newEngine(cfg, newChanDev(), clientIP, nil)
	defer e.close()
	start := time.Now()
	f := &uflow{key: flowKey{50000, dst, clientIP}, game: true, started: start, last: start, pending: [][]byte{payload}}
	e.flows[f.key] = f
	done := make(chan struct{})
	go func() { defer close(done); e.assign(f) }()
	select {
	case received := <-got:
		if received.Sub(start) > maxProbeQueueWait+500*time.Millisecond {
			t.Fatal("game packet held by probes", received.Sub(start))
		}
	case <-time.After(maxProbeQueueWait + time.Second):
		t.Fatal("no game packet while waiting for TTL search")
	}
	<-done
	p := e.prober
	if !f.info(true).NoGood || p.stat.snapshot().Tested != 5 || p.pendingTTL == nil || p.pendingTTL.next != 1 || p.fakeTTL() != 3 {
		t.Fatal("expected two complete rounds and one neighboring TTL, with no partial verdict", p.stat.snapshot())
	}
	before := p.searchAfter
	p.searchTTL(dst, p.target(dst), e.busy, false, probeWindow{deadline: time.Now().Add(2 * time.Second)})
	if p.pendingTTL == nil || p.pendingTTL.next != 2 || p.searchAfter != before || p.stat.snapshot().Tested != 6 {
		t.Fatal("deferred search did not resume at the next TTL within the same cooldown")
	}
}

func TestProbeWindowDoesNotSpendBudgetOnPartialRounds(t *testing.T) {
	cfg := testConfig()
	p := newProber(cfg, &counters{})
	dst := netip.MustParseAddrPort("127.0.0.1:15099")
	tg := p.target(dst)
	none := func(int) bool { return false }
	short := time.Now().Add(200 * time.Millisecond)
	choice := p.pickBefore(dst, none, short, nil)
	if choice.port != 0 || len(tg.tried) != 0 || p.budgetUsed != 0 || tg.badRounds != 0 || tg.silentRounds != 0 {
		t.Fatal("started a round without room for full replies")
	}
	tg.good = []portChoice{{port: 31005, source: modeGame}}
	if c := p.pickBefore(dst, none, time.Now().Add(200*time.Millisecond), nil); c.port != 31005 || p.budgetUsed != 0 {
		t.Fatal("usable cached port discarded near deadline")
	}
	stop := make(chan struct{})
	close(stop)
	if (probeWindow{done: stop}).fits(0) {
		t.Fatal("probe admitted after stop")
	}
}

func TestProbePortsUseRemainingBudget(t *testing.T) {
	cfg := testConfig()
	cfg.budget = 24
	p := newProber(cfg, &counters{})
	dst := netip.MustParseAddrPort("127.0.0.1:15001")
	tg := p.target(dst)
	free := func(int) bool { return false }
	p.budgetWindow, p.budgetUsed = time.Now(), 16
	if got := p.probePorts(tg, 12, func(int) bool { return true }); len(got) != 0 || p.budgetUsed != 16 {
		t.Fatal("busy ports counted as probes")
	}
	if got := p.probePorts(tg, 12, free); len(got) != 8 || p.budgetUsed != 24 {
		t.Fatal("unused budget discarded", len(got), p.budgetUsed)
	}
	if got := p.probePorts(tg, 1, free); len(got) != 0 || p.budgetUsed != 24 {
		t.Fatal("went over budget")
	}
	p.budgetWindow = time.Now().Add(-time.Minute)
	if got := p.probePorts(tg, 2, free); len(got) != 2 || p.budgetUsed != 2 || p.budgetWarned {
		t.Fatal("next window did not reset")
	}
}

func TestReplacementPortEvidence(t *testing.T) {
	p := newProber(testConfig(), &counters{})
	dst := netip.MustParseAddrPort("127.0.0.1:15001")
	tg := p.target(dst)
	tg.good = []portChoice{{30001, modeBlind}, {30002, modeQoS}, {30003, modeGame}, {30004, modeGame}}
	free := func(int) bool { return false }
	if p.cachedTarget(dst) != tg || tg.available(free).port != 30003 {
		t.Fatal("a fresh game-port check should take priority")
	}
	p.drop(dst, 30003)
	if got := tg.available(func(n int) bool { return n == 30004 }); got.port != 30002 {
		t.Fatal("used a frozen or occupied port instead of echo", got)
	}
	if p.cachedTarget(netip.MustParseAddrPort("127.0.0.1:9001")) != nil {
		t.Fatal("shared evidence with another destination")
	}
	tg.ts = time.Now().Add(-p.cfg.verdictTTL - time.Second)
	if p.cachedTarget(dst) != nil || p.targets[dst] != tg {
		t.Fatal("expired cache reused or renewed during lookup")
	}
	if fresh := p.target(dst); fresh == tg || len(fresh.good) != 0 {
		t.Fatal("old ports survived a new search")
	}
}
