package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// TCP to the routed networks (Epic's HTTPS and whatever else lives on those AWS addresses) is
// not touched: a TCP stack in this program (gVisor, as in WireGuard and tun2socks) accepts the
// connection on the server's behalf and joins it to an ordinary connection of this PC.

type tcpRelay struct {
	fortniteRoutes *fortniteRoutes

	connection *connectionRouter
	dns        *winDNSBroker
	captureAll bool
	stack      *stack.Stack
	ep         *channel.Endpoint
	ctx        context.Context
	cancel     context.CancelFunc
	active     atomic.Int64
	total      atomic.Int64
	failed     atomic.Int64

	// WARP for Epic's services: nil until (unless) the tunnel is up
	warp       atomic.Pointer[warpTunnel]
	epicIPs    atomic.Pointer[map[netip.Addr]bool]
	names      atomic.Pointer[[]string] // the names that go through WARP
	seen       sync.Map                 // names already logged as going through WARP
	blocked    sync.Map                 // name -> when it did not answer directly
	warpBad    sync.Map                 // name -> when it failed through WARP while the tunnel worked
	always     atomic.Bool              // every listed name through WARP, not trying directly
	warpWait   atomic.Bool              // the tunnel is being brought up: listed names wait for it
	remembered atomic.Bool              // this network is written down as one that freezes Epic
	warpStall  chan struct{}            // a connection through WARP stood still inside a record
	state      atomic.Value             // string: how WARP is doing, for the window and the report

	statsMu sync.Mutex
	stats   map[string]*nameStat // Epic's names since the last summary in the log
}

// allowLoopback: tests only; the routes never send 127.0.0.0/8 into the adapter
var allowLoopback bool

func newTCPRelay(dev wnet.Dev) (*tcpRelay, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocolWithOptions(ipv4.Options{AllowExternalLoopbackTraffic: allowLoopback})},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	ep := channel.New(1024, mtu, "")
	if err := s.CreateNIC(1, ep); err != nil {
		return nil, errorf("TCP: %v", err)
	}
	// take connections to any address, answer from any address
	s.SetPromiscuousMode(1, true)
	s.SetSpoofing(1, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	ctx, cancel := context.WithCancel(context.Background())
	t := &tcpRelay{stack: s, ep: ep, ctx: ctx, cancel: cancel, warpStall: make(chan struct{}, 1)}
	fwd := tcp.NewForwarder(s, 0, 512, t.accept)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	go func() {
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			dev.WritePacket(v.AsSlice())
			v.Release()
		}
	}()
	return t, nil
}

// inject: a TCP packet Windows routed into the adapter
func (t *tcpRelay) inject(b []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
	t.ep.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

// accept runs in its own goroutine: connect out first, so a refused connection is refused
// here too, then complete the handshake with the PC
func (t *tcpRelay) accept(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
	if t.dns != nil && dst == netip.AddrPortFrom(wnet.TunDNSAddr, 53) {
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		if terr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		src := netip.AddrPortFrom(netip.AddrFrom4(id.RemoteAddress.As4()), id.RemotePort)
		t.dns.serveTCPConn(t.ctx, gonet.NewTCPConn(&wq, ep), src, dst)
		return
	}

	if t.connection != nil && (t.connection.settings.Enabled || t.connection.trace != nil) {
		svc := t.connection.serviceOf(dst.Addr())
		if dst.Port() == 443 || svc != "" || t.epicIP(dst.Addr()) || t.connection.trace != nil {
			t.acceptSplit(r, dst)
			return
		}
		if t.captureAll {
			src := netip.AddrPortFrom(netip.AddrFrom4(id.RemoteAddress.As4()), id.RemotePort)
			owner := t.connection.owner(6, src, dst)
			if t.connection.settings.selects(owner, "") {
				t.acceptSplit(r, dst)
				return
			}
		}
	} else if (t.warp.Load() != nil || t.warpWait.Load()) && (dst.Port() == 443 || t.epicIP(dst.Addr())) {
		t.acceptSplit(r, dst)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, err := wnet.DialTCP(ctx, dst)
	cancel()
	if err != nil {
		t.failed.Add(1)
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		out.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	t.total.Add(1)
	t.active.Add(1)
	defer t.active.Add(-1)
	splice(in, out)
}

func (t *tcpRelay) warpName(h string) bool {
	n := t.names.Load()
	return n != nil && matchDomain(h, *n)
}

func (t *tcpRelay) epicIP(a netip.Addr) bool {
	m := t.epicIPs.Load()
	return m != nil && (*m)[a]
}

type epicRoute uint8

const (
	epicAuto epicRoute = iota
	epicDirect
	epicTunnel
)

// Island content keeps its existing tunnel preference. Shared MCP gateways
// must honor the per-name cooldown even in the "always" mode.
func (t *tcpRelay) epicRouteFor(name string, island, mcp bool) epicRoute {
	if island {
		return epicTunnel
	}
	if t.warpBadRecently(name) {
		return epicDirect
	}
	if mcp || t.always.Load() || t.blockedRecently(name) {
		return epicTunnel
	}
	return epicAuto
}

// Silence after a complete TLS response may be ordinary matchmaking.
// Only cut an incomplete TLS record, or an MCP connection which has
// received no bytes at all since sending the ClientHello.
func (c *countConn) tunnelStall(mcp bool) (cut, waiting bool) {
	d, inRecord := c.stalled()
	if d <= 6*time.Second {
		return false, false
	}
	if inRecord || (mcp && c.n.Load() == 0) {
		return true, false
	}
	return false, true
}

// acceptSplit: with WARP up, the handshake with the PC comes first, then the name it asks for
// decides. A listed name goes out directly first: when the server does not answer the
// ClientHello within seconds (blocked by name or address), the connection is made again through
// WARP, and the name goes through WARP for the next 10 minutes. Directly is the program's
// behaviour without WARP, so what works directly keeps working (WARP's addresses are not liked
// everywhere: Fortnite's content keys failed through it at home). While the tunnel is being
// brought up, a name that has to go through WARP waits for it: directly it would freeze (at
// start the search for an endpoint took a minute, and the game, started meanwhile, failed to
// load its content keys and timed out logging in)
func (t *tcpRelay) acceptSplit(r *tcp.ForwarderRequest, dst netip.AddrPort) {
	flowStarted := time.Now()
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	var hello []byte
	name := ""
	if dst.Port() == 443 {
		hello = readHello(in)
		name = sniOf(hello)
	}

	src := netip.AddrPortFrom(netip.AddrFrom4(id.RemoteAddress.As4()), id.RemotePort)
	var owner wnet.ProcessOwner
	isEpicConn, preferIsland, preferMCP := false, false, false
	useNonWarpTunnel := false

	if t.connection != nil && (t.connection.settings.Enabled || t.connection.trace != nil) {
		t.connection.observe(6, src, dst, name, "tls_sni")
		cs := t.connection.settings
		if t.captureAll || t.connection.ownerLookup != nil || t.connection.trace != nil {
			owner = t.connection.owner(6, src, dst)
		}
		if cs.Enabled {
			svc := t.connection.serviceOf(dst.Addr())
			isDiscord := cs.Discord && (vpn.MatchDomain(name, vpn.DiscordDomains) || (name == "" && svc == "discord") ||
				selectedProcess(owner.Name, []string{"Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"}))
			isExtra := vpn.MatchDomain(name, t.connection.domainNames()) || (name == "" && svc == "extra")
			isProc := selectedProcess(owner.Name, cs.Processes)
			preferIsland = cs.preferIslandTunnel(name)
			preferMCP = cs.preferMCPWarp(name)
			if preferMCP {
				name = strings.ToLower(strings.TrimSuffix(name, "."))
			}
			isEpicConn = preferIsland || preferMCP || (cs.Epic && (vpn.MatchEpic(name, nil) || (name == "" && (svc == "epic" || t.epicIP(dst.Addr())))))

			if (isDiscord || isExtra || isProc) && !isEpicConn {
				ctx, cancel := connectionContext(t.ctx)
				out, err := t.connection.dial(ctx, dst, false)
				cancel()
				if err != nil {
					t.failed.Add(1)
					in.Close()
					t.connection.reportFailure(false, err)
					return
				}
				t.fortniteRoutes.open(name, cs.Protocol, flowStarted)
				if t.connection.trace != nil {
					var finish func()
					out, finish = t.connection.trace.tcpConn(out, src, dst, name, cs.Protocol, flowStarted, 0)
					defer finish()
				}
				if len(hello) > 0 {
					if _, err := out.Write(hello); err != nil {
						in.Close()
						out.Close()
						return
					}
				}
				t.total.Add(1)
				t.active.Add(1)
				defer t.active.Add(-1)
				splice(in, out)
				return
			}
			if isEpicConn && cs.Protocol != "warp" {
				useNonWarpTunnel = true
			}
		}
	}

	shown := name
	if shown == "" {
		shown = dst.String()
	}
	var out net.Conn
	var first []byte
	sent := false
	var counted *countConn
	var w *warpTunnel
	listed := isEpicConn || t.warpName(name) || (name == "" && t.epicIP(dst.Addr()))
	epic := listed
	viaTunnel := false
	tunnelLabel := t.epicTunnelLabel()
	var cut atomic.Bool
	if listed {
		path := t.epicRouteFor(shown, preferIsland, preferMCP)
		listed, viaTunnel = path != epicDirect, path == epicTunnel
	}
	if listed {
		if !viaTunnel {
			if out, first = tryDirect(dst, hello); out != nil {
				sent = len(hello) > 0
				counted = &countConn{Conn: out, tls: len(hello) > 0}
				counted.feed(first)
				out = counted
			} else {
				viaTunnel = true
				t.markBlocked(shown, "напрямую не отвечает — через "+tunnelLabel)
			}
		}
		if viaTunnel && useNonWarpTunnel {
			ctx, cancel := connectionContext(t.ctx)
			c, err := t.connection.dial(ctx, dst, false)
			cancel()
			if err != nil {
				t.connection.reportFailure(false, err)
				if _, dup := t.seen.LoadOrStore("fail "+shown, true); !dup {
					logf("Подключения (%s): %s не открылось (%v), пошло напрямую", tunnelLabel, maskAddresses(shown), err)
				}
			} else {
				counted = &countConn{Conn: c, tls: len(hello) > 0}
				out = counted
				if _, dup := t.seen.LoadOrStore(shown, true); !dup {
					logf("Подключения (%s): %s", tunnelLabel, maskAddresses(shown))
				}
			}
		} else if viaTunnel {
			w = t.waitWarp(nil, warpHold)
			if w == nil {
				if _, dup := t.seen.LoadOrStore("nowarp "+shown, true); !dup {
					logf("WARP: %s — туннель ещё не готов, пошло напрямую", maskAddresses(shown))
				}
			} else {
				c, err := w.dial(dst)
				if err != nil && t.always.Load() && !w.works() {
					w.fails.Add(1)
					select {
					case t.warpStall <- struct{}{}:
					default:
					}
					if nw := t.waitWarp(w, warpHold); nw != nil {
						w = nw
						c, err = w.dial(dst)
					}
				}
				if err != nil {
					w.fails.Add(1)
					if _, dup := t.seen.LoadOrStore("fail "+shown, true); !dup {
						logf("WARP: %s не открылось через WARP (%v), пошло напрямую", maskAddresses(shown), err)
					}
				} else {
					counted = &countConn{Conn: c, tls: len(hello) > 0}
					out = counted
					w.conns.Add(1)
					if _, dup := t.seen.LoadOrStore(shown, true); !dup {
						logf("WARP: %s", maskAddresses(shown))
					}
				}
			}
		}
	}
	// A WARP handle can survive a failed dial. Only a connection opened
	// before the direct fallback actually used the selected tunnel.
	tunnelActive := viaTunnel && out != nil
	if out == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c, err := wnet.DialTCP(ctx, dst)
		cancel()
		if err != nil {
			t.failed.Add(1)
			in.Close()
			return
		}
		out = c
		if preferMCP {
			counted = &countConn{Conn: c, tls: len(hello) > 0}
			out = counted
		}
	}
	route := "direct"
	if tunnelActive {
		if useNonWarpTunnel {
			route = t.connection.settings.Protocol
		} else {
			route = "warp"
		}
	}
	serviceConn := t.fortniteRoutes.open(name, route, flowStarted)
	if t.connection != nil && t.connection.trace != nil {
		var finish func()
		out, finish = t.connection.trace.tcpConn(out, src, dst, name, route, flowStarted, len(first))
		defer finish()
	}
	if len(hello) > 0 && !sent {
		if _, err := out.Write(hello); err != nil {
			if preferMCP && tunnelActive {
				t.markWarpBad(shown, "не удалось отправить начало соединения")
			}
			in.Close()
			out.Close()
			return
		}
	}
	if len(first) > 0 {
		if _, err := in.Write(first); err != nil {
			in.Close()
			out.Close()
			return
		}
	}
	t.total.Add(1)
	t.active.Add(1)
	defer t.active.Add(-1)
	if listed && tunnelActive && counted != nil && counted.tls {
		done := make(chan struct{})
		defer close(done)
		go func() {
			tk := time.NewTicker(time.Second)
			defer tk.Stop()
			warnedHung := false
			for {
				select {
				case <-done:
					return
				case <-tk.C:
					stuck, waiting := counted.tunnelStall(preferMCP)
					if stuck {
						cut.Store(true)
						if preferMCP {
							t.markWarpBad(shown, "передача остановилась")
						}
						in.Close()
						out.Close()
						healthy := false
						if useNonWarpTunnel {
							healthy = t.connection.works()
						} else if w != nil {
							healthy = w.works()
						}
						if healthy && !preferIsland && !preferMCP {
							t.markWarpBad(shown, "встало посреди ответа")
						} else if !healthy && !useNonWarpTunnel {
							select {
							case t.warpStall <- struct{}{}:
							default:
							}
						}
						return
					}
					if waiting && !warnedHung {
						warnedHung = true
						if _, dup := t.seen.LoadOrStore("hung "+shown, true); !dup {
							logf("%s: запрос к %s ждёт ответа дольше 10 с", tunnelLabel, maskAddresses(shown))
						}
					}
				}
			}
		}()
	}
	if listed && !viaTunnel && counted != nil && counted.tls {
		done := make(chan struct{})
		defer close(done)
		go func() {
			tk := time.NewTicker(time.Second)
			defer tk.Stop()
			warnedHung := false
			for {
				select {
				case <-done:
					return
				case <-tk.C:
					d, inRecord := counted.stalled()
					if inRecord && d > 6*time.Second {
						cut.Store(true)
						t.markBlocked(shown, fmt.Sprintf("напрямую замёрзло (получено %d КБ) — дальше через %s",
							counted.n.Load()>>10, tunnelLabel))
						in.Close()
						out.Close()
						return
					}
					if !inRecord && d > 6*time.Second && !warnedHung {
						warnedHung = true
						if _, dup := t.seen.LoadOrStore("hung-direct "+shown, true); !dup {
							logf("Epic напрямую: запрос к %s ждёт ответа дольше 10 с", maskAddresses(shown))
						}
					}
				}
			}
		}()
	}
	splice(in, out)
	if epic {
		var got int64 = -1
		if counted != nil {
			got = counted.n.Load()
		}
		t.note(shown, tunnelActive, got, cut.Load())
		if got >= 0 {
			// tryDirect read the first TLS bytes before wrapping the socket.
			t.fortniteRoutes.finish(serviceConn, got+int64(len(first)), cut.Load())
		}
	}
	if listed && !viaTunnel {
		return
	}
	if counted != nil && counted.n.Load() == 0 && tunnelActive {
		if w != nil {
			w.fails.Add(1)
		}
		if !preferIsland && !cut.Load() {
			t.markWarpBad(shown, "ничего не вернул")
		}
	}
}

// nameStat: how one of Epic's names went since the last summary
type nameStat struct {
	warp, direct, empty, cut int
	bytes                    int64
}

func (t *tcpRelay) note(name string, viaWarp bool, got int64, cut bool) {
	t.statsMu.Lock()
	defer t.statsMu.Unlock()
	if t.stats == nil {
		t.stats = map[string]*nameStat{}
	}
	st := t.stats[name]
	if st == nil {
		st = &nameStat{}
		t.stats[name] = st
	}
	if viaWarp {
		st.warp++
	} else {
		st.direct++
	}
	if got == 0 {
		st.empty++
	}
	if got > 0 {
		st.bytes += got
	}
	if cut {
		st.cut++
	}
}

func (t *tcpRelay) epicTunnelLabel() string {
	if t.connection != nil && t.connection.settings.Enabled && t.connection.settings.Protocol != "" {
		return vpn.ProtocolLabel(t.connection.settings.Protocol)
	}
	return "WARP"
}

// statsSummary: one line on how Epic's names went since the last call, busiest first; "" when
// none came. In the log every 2 minutes: at an error in the game it shows whether the site went
// through WARP or directly, and whether it got anything
func (t *tcpRelay) statsSummary() string {
	t.statsMu.Lock()
	m := t.stats
	t.stats = nil
	t.statsMu.Unlock()
	if len(m) == 0 {
		return ""
	}
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := m[names[i]], m[names[j]]
		if a.warp+a.direct != b.warp+b.direct {
			return a.warp+a.direct > b.warp+b.direct
		}
		return names[i] < names[j]
	})
	tunnelLabel := t.epicTunnelLabel()
	var parts []string
	for _, n := range names {
		st := m[n]
		var p []string
		if st.warp > 0 {
			p = append(p, fmt.Sprintf("%s %d", tunnelLabel, st.warp))
		}
		if st.direct > 0 {
			p = append(p, fmt.Sprintf("напрямую %d", st.direct))
		}
		if st.empty > 0 {
			p = append(p, fmt.Sprintf("пустых %d", st.empty))
		}
		if st.cut > 0 {
			p = append(p, fmt.Sprintf("оборвано %d", st.cut))
		}
		if st.bytes > 0 {
			p = append(p, fmt.Sprintf("%d КБ", (st.bytes+1023)>>10))
		}
		parts = append(parts, maskAddresses(n)+": "+strings.Join(p, ", "))
	}
	return strings.Join(parts, "; ")
}

// markWarpBad: the name goes directly for the next 10 minutes. Epic does not take every
// request from WARP's addresses (Fortnite's content keys failed through it at home)
func (t *tcpRelay) markWarpBad(name, why string) {
	if _, dup := t.warpBad.Swap(name, time.Now()); !dup {
		logf("%s: %s %s. Для этого адреса 10 минут напрямую", t.epicTunnelLabel(), maskAddresses(name), why)
	}
}

func (t *tcpRelay) warpBadRecently(name string) bool {
	v, ok := t.warpBad.Load(name)
	return ok && time.Since(v.(time.Time)) < 10*time.Minute
}

// markBlocked: the site through WARP from now on, and the network is taken for one that freezes
// Epic: everything listed goes through WARP. One site is enough for this run (at home, learning
// them one by one left the content keys to freeze before their turn came); the network is
// remembered for 3 days only after two sites, so one false alarm does not keep everything in
// WARP for days
func (t *tcpRelay) markBlocked(name, why string) {
	if _, dup := t.blocked.Load(name); !dup {
		logf("%s: %s %s", t.epicTunnelLabel(), maskAddresses(name), why)
	}
	t.blocked.Store(name, time.Now())
	n := 0
	t.blocked.Range(func(_, _ any) bool { n++; return true })
	if !t.always.Swap(true) {
		if t.connection != nil {
			t.connection.always.Store(true)
		}
		logf("Сервисы Epic напрямую замерзают. Сначала пробую %s", t.epicTunnelLabel())
	}
	if n >= 2 && !t.remembered.Swap(true) {
		logf("%s: число зависших напрямую сайтов Epic — %d. Сеть запомнена на 3 дня", t.epicTunnelLabel(), n)
		rememberNetworkFreezes()
	}
}

// warpHold: how long a connection that has to go through WARP waits for the tunnel
const warpHold = 25 * time.Second

// waitWarp: the tunnel, other than old, waiting up to d while one is being brought up; nil when
// there is none (WARP gave up for now, fnport went off, or the time ran out)
func (t *tcpRelay) waitWarp(old *warpTunnel, d time.Duration) *warpTunnel {
	return t.waitWarpContext(t.ctx, old, d)
}

func (t *tcpRelay) waitWarpContext(ctx context.Context, old *warpTunnel, d time.Duration) *warpTunnel {
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if ctx.Err() != nil || t.ctx.Err() != nil {
			return nil
		}
		if w := t.warp.Load(); w != nil && w != old {
			return w
		}
		if !t.warpWait.Load() {
			return nil
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			return nil
		case <-ctx.Done():
			return nil
		case <-t.ctx.Done():
			return nil
		}
	}
}

func (t *tcpRelay) blockedRecently(name string) bool {
	v, ok := t.blocked.Load(name)
	return ok && time.Since(v.(time.Time)) < 10*time.Minute
}

// tryDirect: a direct connection that answered the ClientHello, with the answer's first bytes;
// nil when it did not connect or kept silent. Without a ClientHello (not HTTPS) only connecting
// counts
func tryDirect(dst netip.AddrPort, hello []byte) (net.Conn, []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	c, err := wnet.DialTCP(ctx, dst)
	cancel()
	if err != nil {
		return nil, nil
	}
	if len(hello) == 0 {
		return c, nil
	}
	if _, err := c.Write(hello); err != nil {
		c.Close()
		return nil, nil
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16<<10)
	n, err := c.Read(buf)
	c.SetReadDeadline(time.Time{})
	if n == 0 || err != nil && n == 0 {
		c.Close()
		return nil, nil
	}
	return c, buf[:n]
}

// countConn counts what came back and, for TLS, follows the records: whether the data stopped
// inside one, and since when
type countConn struct {
	net.Conn
	n   atomic.Int64
	tls bool

	mu    sync.Mutex
	hdr   []byte // a record header read in part
	left  int    // bytes of the current record still to come
	last  time.Time
	wrote time.Time // the client's last write through it
}

// requestMin: a client's write smaller than this is not taken for a request waiting on an answer:
// HTTP/2's window updates, pings and acknowledgements (35–70 bytes in TLS) get none
const requestMin = 100

func (c *countConn) Write(b []byte) (int, error) {
	if len(b) >= requestMin {
		c.mu.Lock()
		c.wrote = time.Now()
		c.mu.Unlock()
	}
	return c.Conn.Write(b)
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n.Add(int64(n))
	if c.tls && n > 0 {
		c.feed(b[:n])
	}
	return n, err
}

func (c *countConn) feed(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last = time.Now()
	for len(b) > 0 {
		if c.left > 0 {
			k := min(c.left, len(b))
			c.left -= k
			b = b[k:]
			continue
		}
		k := min(5-len(c.hdr), len(b))
		c.hdr = append(c.hdr, b[:k]...)
		b = b[k:]
		if len(c.hdr) == 5 {
			c.left = int(c.hdr[3])<<8 | int(c.hdr[4])
			c.hdr = c.hdr[:0]
		}
	}
}

// stalled: how long the data has stood still inside a record (inRecord), or a request has gone
// unanswered (counted from its 10th second, so a slow answer is not one); 0 otherwise
func (c *countConn) stalled() (d time.Duration, inRecord bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if (c.left > 0 || len(c.hdr) > 0) && !c.last.IsZero() {
		return time.Since(c.last), true
	}
	if !c.wrote.IsZero() && c.wrote.After(c.last) {
		if d := time.Since(c.wrote) - 4*time.Second; d > 0 {
			return d, false
		}
	}
	return 0, false
}

func (c *countConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// splice copies both ways; when one side ends, the other gets the end too
func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			// a reset or a broken side: end both
			a.Close()
			b.Close()
			return
		}
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

func (t *tcpRelay) close() {
	if t.connection != nil {
		if t.connection.cancel != nil {
			t.connection.cancel()
		}
		if w := t.connection.watch; w != nil {
			<-w.done
			if w.draining != nil {
				w.draining.close()
			}
		}
		if t.connection.trace != nil {
			t.connection.trace.close()
		}
		if t.connection.native != nil {
			t.connection.native.close()
		}
		if tr := t.connection.transport.Load(); tr != nil {
			tr.close()
		}
	}
	t.cancel()
	if w := t.warp.Swap(nil); w != nil {
		w.close()
	}
	t.stack.Close()
}
