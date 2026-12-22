package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/fakes"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
)

// The engine reads what Windows routes into the adapter. UDP leaves through this program's own
// sockets on the physical interface: game flows from a probed port with the fake first, the
// rest from any port. TCP goes to the TCP relay. Replies go back into the adapter as if they
// came straight from the server.

const (
	mtu               = 1420
	flowWatchInterval = 2 * time.Second
	freezeOut         = 60 // a possible stall, confirmed only after replies stop
	freezeIn          = 26
	maxRemaps         = 4 // attempts to move one frozen flow to a fresh port
	idleAfter         = 3 * time.Minute
	maxProbeQueueWait = 5 * time.Second // queue and admission of complete probe rounds
	maxPending        = 128             // packets held per flow while its port is being probed
)

type config struct {
	captureAll  bool // must match installed routes even if the optional trace fails
	passthrough bool // no probes, no fake: only through the adapter (fnport on the router does the rest)
	gameRanges  [][2]uint16
	pairFrom    [2]uint16
	pairOffset  int
	qosPort     uint16
	batch       int
	maxRounds   int
	budget      int
	verdictTTL  time.Duration
	fakes       []fakes.File
	fakeTTL     int
	routes      []netip.Prefix
}

func (c *config) gamePort(p uint16) bool {
	if c.passthrough {
		return false
	}
	for _, r := range c.gameRanges {
		if p >= r[0] && p <= r[1] {
			return true
		}
	}
	return false
}

type counters struct {
	mu                                       sync.Mutex
	flows, gameFlows, nogood, frozen, remaps int
	tested, good, fakeOff, fakeSwitch        int
}

func (c *counters) add(v *int, n int) {
	c.mu.Lock()
	*v += n
	c.mu.Unlock()
}

type flowKey struct {
	cport uint16
	dst   netip.AddrPort
	srcIP netip.Addr
}

type queuedUDP struct {
	payload []byte
	arrived time.Time
}

type initialQueue struct {
	wait             time.Duration
	packets, dropped int
}

type uflow struct {
	key    flowKey
	game   bool
	match  bool // the match itself (9xxx), not the control connection
	noGood bool // no probed port was found: it went from an untested one

	mu             sync.Mutex
	retryAfter     time.Time
	traceAt        time.Time
	queueMaxNS     atomic.Int64
	writeMaxNS     atomic.Int64
	queueDrops     atomic.Uint64
	reported       bool
	send           chan queuedUDP
	failed         bool         // a selected transport failed: do not retry/log every game packet
	tunnel         net.Conn     // selected process datagrams through WARP or sing-box
	conn           *net.UDPConn // nil while the port is being chosen
	port           int
	pendingDropped int
	initial        initialQueue
	pending        [][]byte
	endLogged      bool
	remaps         int
	remapFailures  int
	frozen         bool // reported, waiting for a remap
	passedNoted    bool // real flow ran cleanly past 60 replies without remaps
	last           time.Time
	started        time.Time
	waitingSince   time.Time // first send since the latest reply on this port
	outAtReply     int64     // out snapshot on the current socket
	frozenAtIn     int64     // cancel a pending remap on any further reply
	frozenConn     *net.UDPConn
	writeFailed    bool // local send error on this socket only
	stops          flowStops

	writeFailures     atomic.Int64
	out, in           atomic.Int64 // since the current port
	totalOut, totalIn atomic.Int64
}

// flowInfo: a game flow for the summary
type flowInfo struct {
	Initial       initialQueue
	Server        netip.AddrPort
	GamePort      uint16 // the game's own source port
	Port          int    // the port the server sees
	Out, In       int64
	Remaps        int
	Frozen        bool
	Match         bool
	NoGood        bool
	Started, Last time.Time
	Active        bool
}

func (f *uflow) info(active bool) flowInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return flowInfo{Initial: f.initial, Server: f.key.dst, GamePort: f.key.cport, Port: f.port, Out: f.totalOut.Load(), In: f.totalIn.Load(),
		Remaps: f.remaps, Frozen: f.frozen, Match: f.match, NoGood: f.noGood, Started: f.started, Last: f.last, Active: active}
}

type engine struct {
	connection *connectionRouter
	dns        *winDNSBroker
	cfg        *config
	dev        wnet.Dev
	clientIP   netip.Addr
	prober     *prober
	tcp        *tcpRelay
	stat       *counters

	// Hold through game port selection, bind and socket installation, including
	// the fake pause. prober.mu alone ends before busy() can see the new port.
	// Never acquire while holding e.mu or a flow mutex.
	portMu sync.Mutex
	mu     sync.Mutex
	flows  map[flowKey]*uflow
	ipID   atomic.Uint32
	done   chan struct{}

	gone func(flowInfo) // a game flow ended (idle), for the summary
}

func newEngine(cfg *config, dev wnet.Dev, clientIP netip.Addr, tcp *tcpRelay) *engine {
	st := &counters{}
	return &engine{cfg: cfg, dev: dev, clientIP: clientIP, prober: newProber(cfg, st), tcp: tcp, stat: st,
		flows: map[flowKey]*uflow{}, done: make(chan struct{})}
}

// busy: source ports this program holds now (flows), so probes do not try to bind them
func (e *engine) busy(port int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, f := range e.flows {
		f.mu.Lock()
		p := f.port
		f.mu.Unlock()
		if p == port {
			return true
		}
	}
	return false
}

func (e *engine) run() {
	go e.watch()
	buf := make([]byte, 65536)
	for {
		n, err := e.dev.ReadPacket(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		switch wnet.IPv4Proto(pkt) {
		case 6:
			if e.tcp != nil {
				e.tcp.inject(pkt)
			}
		case 17:
			p, err := wnet.ParseUDP4(pkt)
			if err != nil || (p.Src.Addr() != e.clientIP && p.Src.Addr() != wnet.PhysAddr) {
				continue // broadcasts and multicast of network discovery
			}
			if p.Src.Addr() == wnet.PhysAddr && wnet.IsOwnUDP(p.Src) {
				continue
			}
			if e.dns != nil && p.Dst == netip.AddrPortFrom(wnet.TunDNSAddr, 53) {
				ctx := context.Background()
				if e.tcp != nil {
					ctx = e.tcp.ctx
				}
				e.dns.handleUDPPacket(ctx, e.dev, p, func() uint16 { return uint16(e.ipID.Add(1)) })
				continue
			}
			if !e.routed(p.Dst.Addr()) {
				continue
			}
			e.udp(p)
		}
	}
}

func (e *engine) routed(a netip.Addr) bool {
	if !a.IsValid() || a.IsMulticast() || a.IsUnspecified() || a == netip.MustParseAddr("255.255.255.255") {
		return false
	}
	if e.cfg.captureAll {
		return true
	}
	for _, r := range e.cfg.routes {
		if r.Contains(a) {
			return true
		}
	}
	// A /32 installed at WARP startup can predate the DNS lease or
	// outlive it. Forward its UDP without promoting it to game traffic.
	if e.dns != nil && e.dns.hasHostRoute(a) {
		return true
	}
	return e.connection != nil && e.connection.serviceOf(a) != ""
}

func (e *engine) udp(p wnet.UDPPacket) {
	key := flowKey{p.Src.Port(), p.Dst, p.Src.Addr()}
	e.mu.Lock()
	f := e.flows[key]
	isNew := f == nil
	if isNew {
		f = &uflow{key: key, game: e.cfg.gamePort(p.Dst.Port()) && inPrefixes(p.Dst.Addr(), e.cfg.routes), last: time.Now(), started: time.Now()}
		f.match = f.game && !(e.cfg.pairOffset != 0 && p.Dst.Port() >= e.cfg.pairFrom[0] && p.Dst.Port() <= e.cfg.pairFrom[1])
		e.flows[key] = f
	}
	e.mu.Unlock()
	if isNew {
		e.stat.add(&e.stat.flows, 1)
		if e.connection != nil {
			e.connection.observe(17, p.Src, p.Dst, "", "")
		}
	}

	f.mu.Lock()
	f.last = time.Now()
	if !f.retryAfter.IsZero() {
		if time.Now().Before(f.retryAfter) {
			f.mu.Unlock()
			return
		}
		selected := f.failed
		f.failed = false
		f.retryAfter = time.Time{}
		f.pending = append(f.pending, append([]byte(nil), p.Payload...))
		f.mu.Unlock()
		if selected {
			go e.assignConnection(f)
		} else {
			go e.assignDirect(f)
		}
		return
	}
	c, tunnel, send := f.conn, f.tunnel, f.send
	if c == nil && tunnel == nil {
		if len(f.pending) < maxPending {
			f.pending = append(f.pending, append([]byte(nil), p.Payload...))
		} else {
			f.pendingDropped++
		}
		f.mu.Unlock()
		if isNew {
			go e.assign(f)
		}
		return
	}
	if tunnel == nil {
		f.noteSend(f.last)
	}
	f.mu.Unlock()
	if tunnel != nil {
		select {
		case send <- e.queued(p.Payload):
		default:
			if e.connection != nil && e.connection.trace != nil {
				f.queueDrops.Add(1)
			}
		}
	} else {
		e.sendDirect(f, c, p.Payload, false)
	}
}

// lockBefore bounds time spent queued behind another flow while preserving
// the lock through selection, binding, the fake and socket installation.
func lockBefore(mu *sync.Mutex, deadline time.Time, done <-chan struct{}) bool {
	for {
		select {
		case <-done:
			return false
		default:
		}
		if !time.Now().Before(deadline) {
			return false
		}
		if mu.TryLock() {
			return true
		}
		wait := time.NewTimer(min(10*time.Millisecond, time.Until(deadline)))
		select {
		case <-done:
			wait.Stop()
			return false
		case <-wait.C:
		}
	}
}

// assign picks the flow's source port (probing for game flows), sends what was held meanwhile
func (e *engine) assign(f *uflow) {
	dst := f.key.dst
	if e.connection != nil && e.connection.selectedUDP(netip.AddrPortFrom(f.key.srcIP, f.key.cport), dst, f.game) {
		e.assignConnection(f)
		return
	}
	if f.game {
		e.stat.add(&e.stat.gameFlows, 1)
	}
	e.assignDirect(f)
}

// A socket opened outside e.mu can finish after stop, expiry or replacement.
// On success the caller owns f.mu, never e.mu, while flushing queued packets.
func (e *engine) lockLiveFlow(f *uflow) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.flows[f.key] != f {
		return false
	}
	select {
	case <-e.done:
		return false
	default:
	}
	f.mu.Lock()
	return true
}

func (e *engine) assignDirect(f *uflow) {
	dst := f.key.dst
	var choice portChoice
	if f.game {
		deadline := f.started.Add(maxProbeQueueWait)
		if lockBefore(&e.portMu, deadline, e.done) {
			defer e.portMu.Unlock()
			choice = e.prober.pickBefore(dst, e.busy, deadline, e.done)
		}
		select {
		case <-e.done:
			return
		default:
		}
	}
	c, port, err := openPort(choice.port, wnet.ListenUDP)
	if err != nil {
		if e.lockLiveFlow(f) {
			report := !f.reported
			f.reported = true
			f.retryAfter = time.Now().Add(time.Second)
			f.pending = nil
			f.mu.Unlock()
			if report {
				logf("соединение %s: нет сокета: %v", dst, err)
			}
		}
		return
	}
	if f.game {
		if fake := e.prober.fakeNow(); fake != nil {
			// refresh the whitelist for this very flow: the probe may have been a while ago
			sendFake(c, fake, dst, e.prober.fakeTTL())
			time.Sleep(fakeGap)
		}
		if choice.port != port || choice.source == modeBlind {
			e.stat.add(&e.stat.nogood, 1)
			f.mu.Lock()
			f.noGood = true
			f.mu.Unlock()
		}
	}
	if !e.lockLiveFlow(f) {
		c.Close()
		return
	}
	f.reported = false
	f.conn, f.port = c, port
	held, dropped := f.pending, f.pendingDropped
	f.pending = nil
	// Keep the flow locked until its initial datagrams have left the socket.
	// Otherwise udp() can send a fresh packet ahead of held packets, especially
	// while the assignment log is waiting for a file/UI reader.
	sentAt := time.Now()
	if f.game && len(held) != 0 && f.initial.packets == 0 && !f.started.IsZero() {
		f.initial = initialQueue{wait: sentAt.Sub(f.started), packets: len(held), dropped: dropped}
	}
	for _, b := range held {
		f.noteSend(sentAt)
		e.sendDirect(f, c, b, true)
	}
	f.mu.Unlock()
	if f.game {
		logf("игра %s (у игры порт %d) -> локальный порт %d, %s; ожидание %d мс, в очереди %d, не поместилось %d",
			dst, f.key.cport, port, choice.description(port), sentAt.Sub(f.started).Milliseconds(), len(held), dropped)
	}
	go e.back(f, c)

	if f.game && e.cfg.pairOffset != 0 && dst.Port() >= e.cfg.pairFrom[0] && dst.Port() <= e.cfg.pairFrom[1] {
		mp := int(dst.Port()) + e.cfg.pairOffset
		if mp > 0 && mp < 65536 {
			mdst := netip.AddrPortFrom(dst.Addr(), uint16(mp))
			go e.prober.preProbe(mdst, e.busy)
		}
	}
}

// back carries the server's replies into the adapter
func (e *engine) back(f *uflow, c *net.UDPConn) {
	buf := make([]byte, 65536)
	client := netip.AddrPortFrom(f.key.srcIP, f.key.cport)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // ICMP errors and the like
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if from != f.key.dst {
			continue
		}
		f.mu.Lock()
		if f.conn != c {
			f.mu.Unlock()
			return // a late reply on a retired port cannot validate the new port
		}
		f.noteReply(time.Now())
		seq := f.totalIn.Add(1)
		f.mu.Unlock()
		writeErr := e.dev.WritePacket(wnet.BuildUDP4(from, client, buf[:n], uint16(e.ipID.Add(1))))
		e.traceGamePacket(f, "rx", seq, n, c.LocalAddr().(*net.UDPAddr).Port, false, writeErr == nil)
		if writeErr != nil {
			return
		}
	}
}

// Account on the same socket selected under f.mu, not its replacement.
func (f *uflow) noteSend(now time.Time) {
	f.out.Add(1)
	if f.waitingSince.IsZero() {
		f.waitingSince = now
	}
}

// Learn from completed remaps of this exact game flow only. Game replies
// are not numbered echoes, so this is a recurring stall count, not the
// sequence number of a lost request. Never pool different servers or modes.
type flowStops struct {
	replies   int64
	port      int
	confirmed bool
	until     time.Time
}

func (f *uflow) noteReply(now time.Time) {
	in := f.in.Add(1)
	f.last = now
	f.waitingSince = time.Time{}
	f.outAtReply = f.out.Load()
	if in > f.stops.replies && f.stops.replies != 0 {
		f.stops = flowStops{} // this port progressed beyond the old count
	}
}

// Called under f.mu only when a replacement socket is ready and the old
// one is still stalled. Failed or cancelled replacements teach us nothing.
func (f *uflow) recordStop(now time.Time, ttl time.Duration) bool {
	n := f.in.Load()
	if n == 0 || n > freezeIn || f.port == 0 || ttl <= 0 || f.writeFailed || f.out.Load()-f.outAtReply < n {
		f.stops = flowStops{}
		return false
	}
	prev := f.stops
	repeated := prev.replies == n && prev.port != f.port && now.Before(prev.until)
	f.stops = flowStops{replies: n, port: f.port, confirmed: repeated, until: now.Add(ttl)}
	return repeated && !prev.confirmed
}

// The normal rule stays in force until two distinct ports stalled at the
// same reply count. On a repeat, require a full probe batch of sends at a
// minimum, at least as many new sends as replies, and ongoing traffic.
func (f *uflow) stalled(now time.Time) bool {
	if f.waitingSince.IsZero() || now.Sub(f.waitingSince) < flowWatchInterval {
		return false
	}
	out, in := f.out.Load(), f.in.Load()
	if out >= freezeOut {
		return in <= freezeIn
	}
	return f.stops.confirmed && now.Before(f.stops.until) && f.port != f.stops.port &&
		in == f.stops.replies && out >= max(int64(probePkts), 2*in) && out-f.outAtReply >= in &&
		!f.writeFailed && f.last.After(f.waitingSince) && now.Sub(f.last) < flowWatchInterval
}

// watch: frozen game flows move to a fresh port, idle flows close
func (e *engine) watch() {
	tick := time.NewTicker(flowWatchInterval)
	defer tick.Stop()
	for {
		select {
		case <-e.done:
			return
		case <-tick.C:
		}
		e.mu.Lock()
		var all []*uflow
		for _, f := range e.flows {
			all = append(all, f)
		}
		e.mu.Unlock()
		for _, f := range all {
			f.mu.Lock()
			now := time.Now()
			idle := now.Sub(f.last) > idleAfter
			tunnel := f.tunnel
			stalled := !idle && f.game && f.conn != nil && tunnel == nil && !f.frozen && f.stalled(now)
			passedNow := !idle && f.game && f.conn != nil && tunnel == nil && !f.frozen && !f.passedNoted && f.remaps == 0 && f.in.Load() >= 60
			if passedNow {
				f.passedNoted = true
			}
			var port, remaps int
			var out, in int64
			var silent time.Duration
			if stalled {
				f.frozen = true
				port, remaps = f.port, f.remaps+f.remapFailures
				out, in = f.out.Load(), f.in.Load()
				f.frozenAtIn, f.frozenConn = in, f.conn
				silent = now.Sub(f.waitingSince)
			}
			traceNow := tunnel != nil && e.connection != nil && e.connection.trace != nil && time.Since(f.traceAt) >= 10*time.Second
			if traceNow {
				f.traceAt = time.Now()
			}
			f.mu.Unlock()
			if passedNow {
				go e.prober.noteFlowPassed(f.key.dst)
			}
			if traceNow {
				e.connection.trace.udpStats(netip.AddrPortFrom(f.key.srcIP, f.key.cport), f.key.dst, networkUDPStats{QueueMaxMS: float64(f.queueMaxNS.Swap(0)) / 1e6, WriteMaxMS: float64(f.writeMaxNS.Swap(0)) / 1e6, QueueDropped: f.queueDrops.Swap(0), Out: f.totalOut.Load(), In: f.totalIn.Load(), Queued: len(f.send)})
			}
			if idle {
				e.expireFlow(f)
				continue
			}
			if !stalled {
				continue
			}
			e.stat.add(&e.stat.frozen, 1)
			e.prober.drop(f.key.dst, port)
			reason := ""
			if out < freezeOut {
				reason = " (повторная остановка на том же числе ответов)"
			}
			logf("соединение %s с порта %d замёрзло (ушло %d, пришло %d), без ответа %d мс%s", f.key.dst, port, out, in, silent.Milliseconds(), reason)
			if remaps < maxRemaps {
				go e.remap(f)
			}
		}
	}
}

// Recheck after the watcher snapshot. A new datagram or socket swap may
// have arrived in the meantime. Detach before closing so a late install fails.
func (e *engine) expireFlow(f *uflow) {
	e.mu.Lock()
	if e.flows[f.key] != f {
		e.mu.Unlock()
		return
	}
	f.mu.Lock()
	if time.Since(f.last) <= idleAfter {
		f.mu.Unlock()
		e.mu.Unlock()
		return
	}
	delete(e.flows, f.key)
	e.mu.Unlock()
	c, tunnel := f.conn, f.tunnel
	if c != nil || tunnel != nil {
		f.logGameEnd()
	}
	f.mu.Unlock()
	if c != nil {
		c.Close()
		if f.game && e.gone != nil {
			e.gone(f.info(false))
		}
	}
	if tunnel != nil {
		tunnel.Close()
	}
}

// remap moves a frozen flow to another port, the fake first. The game keeps its socket; only
// the port the server sees changes. A frozen flow is lost anyway.
func (e *engine) remap(f *uflow) {
	e.portMu.Lock()
	defer e.portMu.Unlock()
	dst := f.key.dst
	var choice portChoice
	e.prober.mu.Lock()
	if t := e.prober.cachedTarget(dst); t != nil {
		choice = t.available(e.busy)
	}
	e.prober.mu.Unlock()
	c, port, err := openPort(choice.port, wnet.ListenUDP)
	if err != nil {
		if e.lockLiveFlow(f) {
			// Let the next watcher tick retry, bounded like successful remaps.
			if f.frozenConn == f.conn && f.frozenAtIn == f.in.Load() {
				f.remapFailures++
			}
			f.frozen, f.frozenConn = false, nil
			f.mu.Unlock()
			logf("перевод %s: нет сокета: %v", dst, err)
		}
		return
	}
	if fake := e.prober.fakeNow(); fake != nil {
		sendFake(c, fake, dst, e.prober.fakeTTL())
		time.Sleep(fakeGap)
	}
	if !e.lockLiveFlow(f) {
		c.Close()
		return
	}
	// Another flow's probe can delay a remap. Keep the old socket if
	// replies resumed while this one waited for a port.
	now := time.Now()
	if f.frozen && (f.conn != f.frozenConn || f.in.Load() != f.frozenAtIn || !f.stalled(now)) {
		f.frozen, f.frozenConn = false, nil
		f.mu.Unlock()
		c.Close()
		return
	}
	learned := f.frozen && f.recordStop(now, e.cfg.verdictTTL)
	stopAt := f.stops.replies
	old := f.conn
	f.conn, f.port = c, port
	f.remaps++
	n := f.remaps
	f.frozen, f.frozenConn = false, nil
	f.writeFailed = false
	f.out.Store(0)
	f.in.Store(0)
	f.outAtReply, f.frozenAtIn = 0, 0
	f.waitingSince = time.Time{}
	f.mu.Unlock()
	old.Close()
	go e.back(f, c)
	e.stat.add(&e.stat.remaps, 1)
	if learned {
		logf("игра %s на двух портах перестала отвечать после %d ответов. При повторе проверю тишину раньше", dst, stopAt)
	}
	logf("соединение %s переведено на локальный порт %d (%s, попытка %d)", dst, port, choice.description(port), n)
}

// gameFlows: the game flows now
func (e *engine) gameFlows() []flowInfo {
	e.mu.Lock()
	var fs []*uflow
	for _, f := range e.flows {
		f.mu.Lock()
		game := f.game && f.tunnel == nil
		f.mu.Unlock()
		if game {
			fs = append(fs, f)
		}
	}
	e.mu.Unlock()
	out := make([]flowInfo, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.info(true))
	}
	return out
}

type statSnapshot struct {
	Flows, GameFlows, NoGood, Frozen, Remaps, Tested, Good, FakeOff, FakeSwitch int
}

func (c *counters) snapshot() statSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return statSnapshot{c.flows, c.gameFlows, c.nogood, c.frozen, c.remaps, c.tested, c.good, c.fakeOff, c.fakeSwitch}
}

func (e *engine) close() {
	close(e.done)
	e.dev.Close()
	e.mu.Lock()
	for _, f := range e.flows {
		f.mu.Lock()
		f.logGameEnd()
		if f.conn != nil {
			f.conn.Close()
		}
		if f.tunnel != nil {
			f.tunnel.Close()
		}
		f.mu.Unlock()
	}
	e.mu.Unlock()
}

// Called with f.mu held when a game flow leaves the engine. Keep the final
// port separate from totals so a successful remap is visible in a dev log.
func (f *uflow) logGameEnd() {
	if devTrace != "on" || !f.game || f.endLogged {
		return
	}
	f.endLogged = true
	logf("закрыто игровое соединение %s (у игры порт %d): локальный порт %d, отправлено %d, получено %d; за все порты %d/%d, переводов %d",
		f.key.dst, f.key.cport, f.port, f.out.Load(), f.in.Load(), f.totalOut.Load(), f.totalIn.Load(), f.remaps)
}

func (e *engine) summary() string {
	s := e.stat
	s.mu.Lock()
	defer s.mu.Unlock()
	e.mu.Lock()
	active := len(e.flows)
	e.mu.Unlock()
	tcpActive, tcpTotal := int64(0), int64(0)
	if e.tcp != nil {
		tcpActive, tcpTotal = e.tcp.active.Load(), e.tcp.total.Load()
	}
	return fmt.Sprintf("UDP: сейчас %d, всего %d (игра %d, без годного порта %d, замёрзло %d, переводов %d); проверено портов %d, годных %d; TCP: сейчас %d, всего %d",
		active, s.flows, s.gameFlows, s.nogood, s.frozen, s.remaps, s.tested, s.good, tcpActive, tcpTotal)
}

func (e *engine) sendDirect(f *uflow, c *net.UDPConn, payload []byte, initial bool) {
	seq := f.totalOut.Add(1)
	n, err := c.WriteToUDPAddrPort(payload, f.key.dst)
	ok := err == nil && n == len(payload)
	if !ok {
		f.writeFailures.Add(1)
		// The initial queue drains under f.mu. A later write may finish
		// on a retired socket and must not taint its replacement.
		if !initial {
			f.mu.Lock()
		}
		if f.conn == c {
			f.writeFailed = true
		}
		if !initial {
			f.mu.Unlock()
		}
	}
	e.traceGamePacket(f, "tx", seq, len(payload), c.LocalAddr().(*net.UDPAddr).Port, initial, ok)
}
