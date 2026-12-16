package main

import (
	"crypto/rand"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/fakes"
	"github.com/YUNGSLXRD/fnport/windows/internal/qos"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
)

// Whether a UDP flow stalls can depend on both endpoints. Probe the server's own game port with
// Unreal handshake packets (the server answers them statelessly) from several candidate source
// ports, each preceded by the fake, and use a port that got all replies.

const (
	probePkts      = qos.Pkts
	probePass      = qos.PassMin   // more than 25: no freeze; the margin is for loss
	frozenMin      = qos.FrozenMin // classic TSPU freeze stops at 20-25
	earlyFreezeMin = 8             // newer TSPU profiles can freeze after 10-13 replies; <8 is sparse loss/rate-limiting
	probeIv        = 30 * time.Millisecond
	probeWait    = 400 * time.Millisecond
	fakeGap      = 30 * time.Millisecond
	portMin      = 20000
	portRange    = 40000
	limitHoldoff = 15 * time.Minute // no handshake probes after a server capped our replies
	fakeHoldoff  = 30 * time.Minute // without the fake once it proved harmful here
	fakeTrial    = 16               // probe sockets with one fake before judging it
)

// first packet of the Unreal stateless handshake, as sent by the client
var handshake = func() []byte {
	b := []byte{0x47, 0x1a, 0x20, 0x00, 0x00, 0x70, 0x67, 0xb5, 0x5a, 0x05}
	b = append(b, make([]byte, 28)...)
	return append(b, 0x00, 0x90, 0xd6, 0xa2, 0xee, 0x35, 0x36, 0x85, 0x46, 0x10)
}()

type mode int

const (
	modeGame  mode = iota // handshakes to the game port
	modeQoS               // the server's QoS echo
	modeBlind             // untested ports: the fake does the work, remap catches the rest
)

// How this local port became a candidate. Keep this on the individual port:
// a target can switch from game probes to echo probes or untested ports.
type portChoice struct {
	port   int
	source mode
}

func (p portChoice) description(bound int) string {
	if p.port == 0 {
		return "без проверки"
	}
	if bound != p.port {
		return fmt.Sprintf("вместо выбранного %d, фактический порт без проверки", p.port)
	}
	switch p.source {
	case modeGame:
		return "прошел пробу игрового порта"
	case modeQoS:
		return "прошел пробу эхо, игровой порт без проверки"
	default:
		return "без проверки (сервер не отвечал)"
	}
}

type target struct {
	ts            time.Time
	good          []portChoice
	tried         map[int]bool
	silentRounds  int
	pauseUntil    time.Time // respect a server pause even across two assignments
	badRounds     int       // rounds in a row without a good port, with the fake
	sameCountVal  int       // repeated identical frozen count across rounds on this target
	sameCountHits int       // cumulative ports that stopped at sameCountVal
	answered      bool      // the server answered some probe: a silent round is its pause, not refusal
	mode          mode
}

// An empty window is used only for standalone probes with no waiting game
// packets. Admit whole rounds, including the normal receive window, or none.
type probeWindow struct {
	deadline time.Time
	done     <-chan struct{}
}

func (w probeWindow) fits(pause time.Duration) bool {
	select {
	case <-w.done:
		return false
	default:
	}
	// Leave room for the probe fake and the handoff to the game socket.
	const round = probePkts*probeIv + probeWait + 2*fakeGap
	return w.deadline.IsZero() || time.Until(w.deadline) >= round+pause
}

// Only one TTL search can run per cooldown. If the flow needs to be released,
// the next failed round for the same target can continue with the next TTL.
type ttlScan struct {
	target                        *target
	base, fakeIdx, next, answered int
	silent                        bool
}

type prober struct {
	cfg *config
	mu  sync.Mutex // one probe at a time, as on the router: bursts get the address punished

	targets      map[netip.AddrPort]*target
	gameOffUntil time.Time
	budgetWindow time.Time
	budgetUsed   int
	budgetWarned bool

	fmu          sync.Mutex // fake state: read by new flows while a probe holds mu
	fakes        []fakes.File
	fakeIdx      int
	fakeOffUntil time.Time
	fakeTries    int
	fakeGood     int
	ttl          int       // the fake's TTL now: starts at the setting, moves with the DPI
	searchAfter  time.Time // no new TTL search before
	pendingTTL   *ttlScan

	stat *counters
}

func newProber(cfg *config, st *counters) *prober {
	return &prober{cfg: cfg, targets: map[netip.AddrPort]*target{}, fakes: cfg.fakes, stat: st, ttl: cfg.fakeTTL}
}

// fakeTTL: the TTL fakes go out with now
func (p *prober) fakeTTL() int {
	p.fmu.Lock()
	defer p.fmu.Unlock()
	return p.ttl
}

// The DPI's reach moves during an evening (Dom.ru: TTL 4 lifted the freeze by day and killed flows
// at night, then 3 did, then only 2 worked). When no port passes two rounds running, one port
// each is tried at the TTLs around the current one, and the first that passes is taken

// ttlCandidates: the TTLs to try around cur, nearest first, within 1..max
func ttlCandidates(cur, max int) []int {
	var out []int
	for _, d := range []int{-1, 1, -2, 2, -3, -4} {
		if t := cur + d; t >= 1 && t <= max {
			out = append(out, t)
		}
	}
	return out
}

func (p *prober) setTTL(n int, why string) {
	p.fmu.Lock()
	defer p.fmu.Unlock()
	if n != p.ttl {
		logf("TTL фейка %d → %d: %s", p.ttl, n, why)
		p.ttl = n
	}
}

// searchTTL: a port to dst that passed at another TTL, which becomes the fake's TTL. When none
// passes but the current TTL got silence (the fake kills the flow there), the nearest TTL that
// got any answer is taken: a freeze per port is what the port rounds work around, silence is not
// (Telplus: TTL 5 killed every flow, 3 froze some, and the search kept 5). After a search the
// next waits two minutes: it spends the probe budget the port rounds need
func (p *prober) searchTTL(dst netip.AddrPort, t *target, busy func(int) bool, curSilent bool, window probeWindow) (int, bool) {
	cur := p.fakeTTL()
	scan := p.pendingTTL
	if time.Now().Before(p.searchAfter) {
		if scan == nil || scan.target != t || scan.base != cur || scan.fakeIdx != p.fakeIdx {
			return 0, false
		}
	} else {
		if !window.fits(0) {
			return 0, false
		}
		scan = &ttlScan{target: t, base: cur, fakeIdx: p.fakeIdx, silent: curSilent}
		p.searchAfter = time.Now().Add(2 * time.Minute)
	}
	scan.silent = scan.silent && curSilent
	p.pendingTTL = nil
	candidates := ttlCandidates(cur, p.cfg.fakeTTL+2)
	for scan.next < len(candidates) {
		if !window.fits(0) {
			p.pendingTTL = scan
			return 0, false
		}
		c := p.probePorts(t, 1, busy)
		if len(c) == 0 {
			p.pendingTTL = scan
			return 0, false
		}
		ttl := candidates[scan.next]
		scan.next++
		t.tried[c[0]] = true
		r, bound := p.probe(dst, c, false, p.fake(), ttl)[c[0]]
		got := r.got
		if bound {
			p.stat.add(&p.stat.tested, 1)
		}
		if got >= probePass {
			p.stat.add(&p.stat.good, 1)
			p.setTTL(ttl, fmt.Sprintf("с ним порт к %s прошёл, с TTL %d годных не было", dst, cur))
			return c[0], true
		}
		if got >= frozenMin && scan.answered == 0 {
			scan.answered = ttl
		}
	}
	if scan.silent && scan.answered > 0 {
		p.setTTL(scan.answered, fmt.Sprintf("с ним %s хотя бы отвечает, с TTL %d — тишина (фейк убивает соединение)", dst, cur))
		return 0, false
	}
	logf("TTL фейка: ни один из соседних TTL не дал годного порта к %s", dst)
	return 0, false
}

func (p *prober) fakeOn() bool {
	p.fmu.Lock()
	defer p.fmu.Unlock()
	return len(p.fakes) > 0 && time.Now().After(p.fakeOffUntil)
}

// fake: the fake to send before a probe or a flow, nil when off
func (p *prober) fake() []byte {
	p.fmu.Lock()
	defer p.fmu.Unlock()
	if len(p.fakes) == 0 || time.Now().Before(p.fakeOffUntil) {
		return nil
	}
	return p.fakes[p.fakeIdx].Data
}

func (p *prober) fakeNow() []byte { return p.fake() }

func (p *prober) qosBatch() int {
	if p.fakeOn() {
		return 4 // the fake lets about half of the ports pass
	}
	return 12
}

// sendFake: one fake with a whitelisted SNI on this socket's flow, with a short TTL
func sendFake(c *net.UDPConn, fake []byte, dst netip.AddrPort, ttl int) bool {
	if fake == nil {
		return false
	}
	return wnet.SendWithTTL(c, fake, dst, ttl) == nil
}

func freshPorts(t *target, n int, busy func(int) bool) []int {
	var cand []int
	for tries := 0; len(cand) < n && tries < 1000; tries++ {
		p := portMin + mrand.IntN(portRange)
		if t.tried[p] || busy(p) || contains(cand, p) {
			continue
		}
		cand = append(cand, p)
	}
	return cand
}

func contains(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Only numbered echo replies show which requests got through. Handshake
// responses carry no such sequence number and keep their original policy.
type probeReply struct {
	got    int
	echoes qos.Echoes
}

// Prefer candidates that got past the common stop. Without a positive
// control, keep the old pass rule instead of forcing an untested port.
func echoBoundary(res map[int]probeReply) (cutoff, preferBeyond int) {
	round := make(qos.Round, 0, len(res))
	best := 0
	for _, r := range res {
		round = append(round, r.echoes)
		if r.got >= probePass {
			best = max(best, r.echoes.Last())
		}
	}
	cutoff = round.Cutoff()
	if best > cutoff {
		preferBeyond = cutoff
	}
	return cutoff, preferBeyond
}

func (r probeReply) passes(preferBeyond int) bool {
	return r.got >= probePass && (preferBeyond == 0 || r.echoes.Last() > preferBeyond)
}

// probe sends probePkts packets from each source port to dst and counts replies per port.
// Ports that cannot be bound (in use, reserved by Windows) are left out of the result.
func (p *prober) probe(dst netip.AddrPort, ports []int, echo bool, fake []byte, ttl int) map[int]probeReply {
	type sock struct {
		c          *net.UDPConn
		port       int
		tag        [2]byte
		got        int
		replies    qos.Echoes
		incomplete bool
	}
	var socks []*sock
	for _, port := range ports {
		c, err := wnet.ListenUDP(port, true)
		if err != nil {
			continue
		}
		s := &sock{c: c, port: port}
		rand.Read(s.tag[:])
		socks = append(socks, s)
	}
	if len(socks) == 0 {
		return nil // No socket can receive replies. Do not sleep through an empty round.
	}
	faked := false
	for _, s := range socks {
		if sendFake(s.c, fake, dst, ttl) {
			faked = true
		}
	}
	if faked {
		time.Sleep(fakeGap)
	}
	end := time.Now().Add(probePkts*probeIv + probeWait)
	var wg sync.WaitGroup
	for _, s := range socks {
		wg.Add(1)
		go func(s *sock) {
			defer wg.Done()
			buf := make([]byte, 2048)
			for {
				s.c.SetReadDeadline(end)
				n, from, err := s.c.ReadFromUDPAddrPort(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() || time.Now().After(end) {
						return
					}
					continue
				}
				// count only replies from the probed server
				if from.Addr().Unmap() != dst.Addr() || from.Port() != dst.Port() {
					continue
				}
				if echo {
					s.replies.Record(s.tag, buf[:n])
				} else {
					s.got++
				}
			}
		}(s)
	}
	for i := 0; i < probePkts; i++ {
		for _, s := range socks {
			pkt := handshake
			if echo {
				pkt = qos.Packet(s.tag, i)
			}
			if _, err := s.c.WriteToUDPAddrPort(pkt, dst); err != nil {
				s.incomplete = true
			}
		}
		time.Sleep(probeIv)
	}
	wg.Wait()
	res := map[int]probeReply{}
	for _, s := range socks {
		s.c.Close()
		if s.incomplete {
			continue // a socket error is not evidence against this port
		}
		got := s.got
		if echo {
			got = qos.Got(s.replies.Result())
		}
		res[s.port] = probeReply{got: got, echoes: s.replies}
	}
	return res
}

// learn what game-port probes tell about the fake: switch to a spare when it does not work here
func (p *prober) learn(results []int) {
	tried, good, early := 0, 0, 0
	for _, got := range results {
		if got >= probePass {
			tried++
			good++
		} else if got >= frozenMin {
			tried++
		} else if got >= earlyFreezeMin {
			early++
		}
	}
	// Newer TSPU profiles freeze every port at 10-13 replies. Treat a batch where at least
	// two ports all stopped in [earlyFreezeMin, frozenMin) and none passed as freeze evidence.
	if good == 0 && early >= 2 && tried+early == len(results) {
		tried += early
	}
	if tried == 0 {
		return
	}
	p.fakeTries += tried
	p.fakeGood += good
	if p.fakeTries >= fakeTrial && p.fakeGood <= 1 && len(p.fakes) > 1 {
		p.fmu.Lock()
		old := p.fakes[p.fakeIdx].Name
		p.fakeIdx = (p.fakeIdx + 1) % len(p.fakes)
		p.fmu.Unlock()
		logf("фейк %s здесь не работает (%d из %d проб прошли), переключаюсь на %s",
			old, p.fakeGood, p.fakeTries, p.fakes[p.fakeIdx].Name)
		p.stat.add(&p.stat.fakeSwitch, 1)
		p.fakeTries, p.fakeGood = 0, 0
	} else if p.fakeTries >= fakeTrial*4 {
		// judge by recent probes only
		p.fakeTries, p.fakeGood = p.fakeTries/2, p.fakeGood/2
	}
}

// Caller holds p.mu. Reduce the number of sockets to fit the remaining
// budget, never the packet count or the receive window on a socket.
func (p *prober) probePorts(t *target, want int, busy func(int) bool) []int {
	if time.Since(p.budgetWindow) >= time.Minute {
		p.budgetWindow, p.budgetUsed, p.budgetWarned = time.Now(), 0, false
	}
	left := p.cfg.budget - p.budgetUsed
	if left <= 0 {
		if !p.budgetWarned {
			logf("лимит проверок исчерпан (%d в минуту), новые пробы до следующего окна не отправляю", p.cfg.budget)
			p.budgetWarned = true
		}
		return nil
	}
	ports := freshPorts(t, min(want, left), busy)
	p.budgetUsed += len(ports)
	return ports
}

// Lookups for a replacement must neither revive an expired verdict nor
// create an empty target that would suppress the next preProbe.
func (p *prober) cachedTarget(dst netip.AddrPort) *target {
	t := p.targets[dst]
	if t == nil || time.Since(t.ts) > p.cfg.verdictTTL {
		return nil
	}
	return t
}

func (p *prober) target(dst netip.AddrPort) *target {
	t := p.cachedTarget(dst)
	if t == nil {
		m := modeGame
		if time.Now().Before(p.gameOffUntil) {
			m = modeQoS
			if p.fakeOn() {
				m = modeBlind
			}
		}
		t = &target{ts: time.Now(), tried: map[int]bool{}, mode: m}
		p.targets[dst] = t
	}
	return t
}

// refresh makes sure at least `want` good source ports are known for dst; busy tells which
// ports this PC already uses (they cannot be probed)
func (p *prober) refresh(dst netip.AddrPort, want int, busy func(int) bool, window probeWindow) *target {
	t := p.target(dst)
	if len(t.good) >= want {
		return t
	}

	// the server does not answer probes: hand out untested ports. The fake sent before the flow
	// does the work, and a flow that freezes anyway gets remapped.
	if t.mode == modeBlind && !p.fakeOn() {
		t.mode = modeQoS // untested ports only make sense with the fake
	}
	if t.mode == modeBlind {
		cand := freshPorts(t, want-len(t.good), busy)
		for _, c := range cand {
			t.tried[c] = true
			t.good = append(t.good, portChoice{c, modeBlind})
		}
		logf("сервер %s не отвечает на проверки, порты без проверки: %s", dst, joinInts(cand))
		return t
	}

	if pause := time.Until(t.pauseUntil); pause > 0 {
		if !window.fits(pause) {
			return t
		}
		select {
		case <-window.done:
			return t
		case <-time.After(pause):
		}
	}
	if !window.fits(0) {
		return t
	}
	echo := t.mode == modeQoS
	n := p.cfg.batch
	if echo {
		n = p.qosBatch()
	}
	cand := p.probePorts(t, n, busy)
	if len(cand) == 0 {
		return t
	}
	pdst := dst
	if echo {
		pdst = netip.AddrPortFrom(dst.Addr(), p.cfg.qosPort)
	}
	withFake := p.fakeOn()
	t0 := time.Now()
	res := p.probe(pdst, cand, echo, p.fake(), p.fakeTTL())
	if len(res) == 0 {
		// No port was tested. Leave tried unchanged so pickLocked stops here.
		return t
	}
	// Use only this batch, before selecting any of its ports. The next
	// destination or a changed path must not inherit this measurement.
	cutoff, preferBeyond := 0, 0
	if echo {
		cutoff, preferBeyond = echoBoundary(res)
		if cutoff > 0 {
			logf("эхо %s повторно остановилось после №%d, есть годный порт с ответами дальше границы: %t", pdst, cutoff, preferBeyond != 0)
		}
	}
	var fresh, results []int
	frozen, earlyFrozen, limited, silent := 0, 0, 0, 0
	counts := map[int]bool{}
	for _, c := range cand {
		r, ok := res[c]
		if !ok {
			continue // incomplete probe: no verdict
		}
		got := r.got
		t.tried[c] = true
		results = append(results, got)
		counts[got] = true
		switch {
		case r.passes(preferBeyond):
			fresh = append(fresh, c)
		case got == 0:
			silent++
		case echo && qos.IsLossy(r.echoes.Result()):
			limited++ // answered beyond the suspected cutoff, but too few to select
		case got >= frozenMin || cutoff != 0 && got == cutoff && r.echoes.Last() == cutoff:
			frozen++
		default:
			limited++
			if !echo && got >= earlyFreezeMin {
				earlyFrozen++
			}
		}
	}
	for _, c := range fresh {
		t.good = append(t.good, portChoice{c, t.mode})
	}
	batchEarlyFrozen := !echo && len(fresh) == 0 && earlyFrozen >= 2 && frozen+earlyFrozen == len(results)
	if !echo && len(fresh) == 0 && len(results) > 0 && frozen == len(results) && len(counts) == 1 {
		if t.sameCountVal == results[0] {
			t.sameCountHits += len(results)
		} else {
			t.sameCountVal, t.sameCountHits = results[0], len(results)
		}
	} else {
		t.sameCountVal, t.sameCountHits = 0, 0
	}
	// no port passed with the fake two rounds running, frozen (including repeated 8-19 early
	// cutoffs) or silent (a server that answered before and went quiet is its pause, not the TTL):
	// the DPI's reach moved, look around
	if !echo && withFake && len(results) > 0 && len(fresh) == 0 && (frozen > 0 || batchEarlyFrozen || (!t.answered && silent == len(results))) {
		t.badRounds++
		resuming := p.pendingTTL != nil && p.pendingTTL.target == t
		if (t.badRounds >= 2 || resuming) && window.fits(0) {
			t.badRounds = 0
			if port, ok := p.searchTTL(dst, t, busy, frozen == 0 && !batchEarlyFrozen, window); ok {
				t.good = append(t.good, portChoice{port, modeGame})
				t.silentRounds = 0
				t.sameCountVal, t.sameCountHits = 0, 0
			}
		}
	} else if len(fresh) > 0 {
		if p.pendingTTL != nil && p.pendingTTL.target == t {
			p.pendingTTL = nil
		}
		t.badRounds = 0
	}
	via := "игровой порт"
	if echo {
		via = "эхо"
	}
	logf("проверка %s через %s: годных %d, замерзло %d, мало ответов %d, без ответа %d (%d мс)",
		dst, via, len(fresh), frozen, limited, silent, time.Since(t0).Milliseconds())
	p.stat.add(&p.stat.tested, len(results))
	p.stat.add(&p.stat.good, len(fresh))
	if !echo && withFake {
		p.learn(results)
	}
	if silent < len(results) {
		t.answered = true
	}

	// a server that answered before and now keeps quiet caps handshake replies for our address
	// for a while (seen: two silent rounds, then a good port). Try again after a pause rather than
	// handing out untested ports, which then freeze
	if !echo && silent == len(results) && t.answered {
		t.pauseUntil = time.Now().Add(time.Second)
		logf("сервер %s замолчал после ответов: пауза перед следующей проверкой", dst)
		return t
	}

	// no reply at all with the fake: maybe it is the fake that gets the flow killed (some ISPs drop
	// flows once their DPI sees QUIC). One port without it tells this apart from a silent server.
	if !echo && silent == len(results) && withFake && !window.fits(0) {
		return t // no conclusion about the fake without time for the control
	}
	if !echo && silent == len(results) && withFake {
		c := p.probePorts(t, 1, busy)
		if len(c) == 1 {
			t.tried[c[0]] = true
			r, bound := p.probe(dst, c, false, nil, 0)[c[0]]
			got := r.got
			if bound {
				p.stat.add(&p.stat.tested, 1)
			}
			// only a port passing without the fake proves the fake is the problem; a freeze without
			// it says the fake is needed, and the silence with it was the server's pause
			if got >= probePass {
				p.fmu.Lock()
				p.fakeOffUntil = time.Now().Add(fakeHoldoff)
				p.fmu.Unlock()
				logf("фейк ломает соединения в этой сети (%s: с ним нет ответов, без него %d), выключаю на %d мин",
					dst, got, int(fakeHoldoff.Minutes()))
				p.stat.add(&p.stat.fakeOff, 1)
				p.stat.add(&p.stat.good, 1)
				t.good = append(t.good, portChoice{c[0], modeGame})
				return t
			}
		}
	}

	// the server ignores handshakes: fall back to its QoS echo. With the fake a QoS verdict says
	// nothing about the game flow, so retry the game port once, then go blind.
	if !echo && silent == len(results) {
		if !p.fakeOn() {
			t.mode = modeQoS
		} else if t.silentRounds++; t.silentRounds >= 2 {
			t.mode = modeBlind
		}
	} else {
		t.silentRounds = 0
	}

	// every port stopped at the same count across 6+ probes (either in one large batch or across
	// consecutive rounds after any TTL search completed): that is the server capping handshake
	// replies for our address. Stop holding flows on handshake probes for this server; globally
	// hold off when a single batch proved it (or when a real flow succeeds without freezing).
	if !echo && len(fresh) == 0 && t.sameCountHits >= 6 && p.pendingTTL == nil {
		if len(results) >= 6 || !p.fakeOn() {
			p.gameOffUntil = time.Now().Add(limitHoldoff)
		}
		t.mode = modeQoS
		if p.fakeOn() {
			t.mode = modeBlind
		}
		logf("сервер %s ограничивает ответы на рукопожатия (все пробы встали на %d), пропускаю такие проверки", dst, t.sameCountVal)
		t.sameCountVal, t.sameCountHits = 0, 0
		return p.refresh(dst, want, busy, window)
	}
	return t
}

// noteFlowPassed records that a real game flow to dst exchanged plenty of replies without
// freezing. When handshake probes to the same server all stopped at an identical count with
// zero passing ports, this proves handshake probing is capped while real gameplay passes.
func (p *prober) noteFlowPassed(dst netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.cachedTarget(dst)
	if t == nil || t.mode != modeGame || len(t.good) > 0 || t.sameCountHits < 2 {
		return
	}
	p.gameOffUntil = time.Now().Add(limitHoldoff)
	t.mode = modeQoS
	if p.fakeOn() {
		t.mode = modeBlind
	}
	t.sameCountVal, t.sameCountHits = 0, 0
	logf("игра %s идёт без заморозки при нулевых пробах: %d мин без проверок рукопожатием", dst, int(limitHoldoff.Minutes()))
}

// pick finds a good source port for a new flow to dst, probing up to maxRounds rounds;
// 0 when none was found
func (p *prober) pick(dst netip.AddrPort, busy func(int) bool) portChoice {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pickLocked(dst, busy, probeWindow{})
}

// Share the original queue deadline with all rounds and nested TTL checks.
// An admitted probe still completes normally, without a partial verdict.
func (p *prober) pickBefore(dst netip.AddrPort, busy func(int) bool, deadline time.Time, done <-chan struct{}) portChoice {
	if !lockBefore(&p.mu, deadline, done) {
		return portChoice{}
	}
	defer p.mu.Unlock()
	return p.pickLocked(dst, busy, probeWindow{deadline: deadline, done: done})
}

func (p *prober) pickLocked(dst netip.AddrPort, busy func(int) bool, window probeWindow) portChoice {
	for round := 0; round < p.cfg.maxRounds; round++ {
		used := 0
		t := p.target(dst)
		for _, g := range t.good {
			if busy(g.port) {
				used++
			}
		}
		previous := t
		before := len(t.tried)
		t = p.refresh(dst, used+1+round, busy, window)
		if g := t.available(busy); g.port != 0 {
			return g
		}
		if t == previous && len(t.tried) == before {
			break // no probe could start: another round cannot make progress
		}
	}
	return portChoice{}
}

// A target may contain mixed results. Prefer a game-port check, then
// echo, then an untested port. Preserve insertion order within each group.
func (t *target) available(busy func(int) bool) portChoice {
	var best portChoice
	for _, g := range t.good {
		if (best.port == 0 || g.source < best.source) && !busy(g.port) {
			best = g
			if g.source == modeGame {
				break
			}
		}
	}
	return best
}

// drop: a port that froze is no good for dst any more
func (p *prober) drop(dst netip.AddrPort, port int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := p.targets[dst]; t != nil {
		var keep []portChoice
		for _, g := range t.good {
			if g.port != port {
				keep = append(keep, g)
			}
		}
		t.good = keep
		t.tried[port] = true
	}
}

// preProbe: Fortnite pairs the match port with the control port by suffix (15062 -> 9062):
// probe it now so the match connection does not wait for its own probe
func (p *prober) preProbe(dst netip.AddrPort, busy func(int) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cachedTarget(dst) != nil {
		return
	}
	p.refresh(dst, 1, busy, probeWindow{})
}

func joinInts(v []int) string {
	var s []string
	for _, x := range v {
		s = append(s, fmt.Sprint(x))
	}
	return strings.Join(s, " ")
}
