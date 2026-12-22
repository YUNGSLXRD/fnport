package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
)

const dnsTypeHTTPS = dnsmessage.Type(65)

type winDNSBroker struct {
	router      *connectionRouter
	physical    func(context.Context, []byte, dnsmessage.Header, dnsmessage.Question) ([]byte, error)
	leases      *vpn.LeaseCache
	routed      []netip.Prefix
	addRoute    func(netip.Prefix) error
	dohPrimary  *vpn.DoHClient
	dohFallback *vpn.DoHClient
	sem         chan struct{}

	domainMu    sync.Mutex // publication and commits of extra DNS leases
	routeMu     sync.RWMutex
	addedRoutes map[netip.Addr]bool // installed host routes, independent of DNS lease lifetimes
	retryRoutes bool
}

func newWinDNSBroker(router *connectionRouter, dev wnet.Dev, routed []netip.Prefix) *winDNSBroker {
	var addRoute func(netip.Prefix) error
	if adder, ok := dev.(interface{ AddRoute(netip.Prefix) error }); ok {
		addRoute = adder.AddRoute
	}
	dialTunnel := func(ctx context.Context, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		return router.dial(ctx, ap, false)
	}
	b := &winDNSBroker{
		router: router,
		physical: func(ctx context.Context, wire []byte, h dnsmessage.Header, q dnsmessage.Question) ([]byte, error) {
			return forwardPhysicalDNS(ctx, wire, h, q, wnet.PhysicalDNS(), exchangePhysicalDNS)
		},
		leases:      &vpn.LeaseCache{},
		routed:      append([]netip.Prefix(nil), routed...),
		addRoute:    addRoute,
		dohPrimary:  vpn.NewDoHClient("https", "cloudflare", dialTunnel),
		dohFallback: vpn.NewDoHClient("https", "google", dialTunnel),
		sem:         make(chan struct{}, 64),
		addedRoutes: make(map[netip.Addr]bool),
	}
	router.leases = b.leases
	router.extra.Store(&domainRules{names: router.settings.Domains, leases: &vpn.LeaseCache{}, retryWindowsDNS: router.settings.RetryWindowsDNS})
	return b
}

func (b *winDNSBroker) closeIdle() {
	if b == nil {
		return
	}
	b.dohPrimary.CloseIdle()
	b.dohFallback.CloseIdle()
}

func (b *winDNSBroker) service(host string) string {
	if b == nil || b.router == nil || !b.router.settings.Enabled {
		return ""
	}
	s := b.router.settings
	if s.preferIslandTunnel(host) || s.preferMCPWarp(host) || (s.Epic && vpn.MatchEpic(host, nil)) {
		return "epic"
	}
	if s.Discord && vpn.MatchDomain(host, vpn.DiscordDomains) {
		return "discord"
	}
	if vpn.MatchDomain(host, b.router.domainNames()) {
		return "extra"
	}
	return ""
}

// WARP startup and DNS answers share the same adapter. Publish each /32
// as soon as Windows accepts it, even while the other lookups are pending.
func (b *winDNSBroker) ensureRoute(ip netip.Addr) (added, ready bool) {
	ip = ip.Unmap()
	if !vpn.IsRoutableIPv4(ip) {
		return false, false
	}
	if inPrefixes(ip, b.routed) {
		return false, true
	}
	b.routeMu.Lock()
	defer b.routeMu.Unlock()
	if b.addedRoutes[ip] {
		return false, true
	}
	if b.addRoute == nil {
		return false, false
	}
	if err := b.addRoute(netip.PrefixFrom(ip, 32)); err != nil {
		if !b.retryRoutes {
			logf("Подключения: Windows не добавила маршрут к сервису. Повторю при обновлении адресов")
		}
		b.retryRoutes = true
		return false, false
	}
	b.addedRoutes[ip] = true
	return true, true
}

func (b *winDNSBroker) hasHostRoute(ip netip.Addr) bool {
	b.routeMu.RLock()
	defer b.routeMu.RUnlock()
	return b.addedRoutes[ip.Unmap()]
}

func (b *winDNSBroker) installIPs(ips []netip.Addr) int {
	installed := 0
	for _, ip := range ips {
		if added, _ := b.ensureRoute(ip); added {
			installed++
		}
	}
	return installed
}

// Learn returns only new addresses. A refreshed lease alone would never
// retry a failed AddRoute. Retry still-live leases on the existing timer.
func (b *winDNSBroker) retryHostRoutes(ctx context.Context) {
	b.routeMu.Lock()
	retry := b.retryRoutes
	b.retryRoutes = false
	b.routeMu.Unlock()
	if !retry {
		return
	}
	now := time.Now()
	active, _ := b.leases.Snapshot(now)
	if rules := b.router.extra.Load(); rules != nil {
		extra, _ := rules.leases.Snapshot(now)
		active = append(active, extra...)
	}
	for _, l := range active {
		if ctx.Err() != nil {
			return
		}
		b.ensureRoute(l.IP)
	}
}

type dnsCaller uint8

const (
	dnsOrdinary dnsCaller = iota
	dnsSelected
	dnsWindows
)

// Windows DNS Client can own the socket for several unrelated applications.
// Never treat the service itself as proof that a selected app made the query.
func (b *winDNSBroker) dnsCaller(proto uint8, src, dst netip.AddrPort) dnsCaller {
	processes := b.router.settings.Processes
	if len(processes) != 0 {
		name := b.router.owner(proto, src, dst).Name
		if strings.EqualFold(name, "svchost.exe") {
			return dnsWindows
		}
		if selectedProcess(name, processes) {
			return dnsSelected
		}
	}
	return dnsOrdinary
}

func (b *winDNSBroker) answer(parent context.Context, wire []byte, caller dnsCaller) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(wire)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil
	}
	q, err := p.AllQuestions()
	if err != nil || len(q) != 1 {
		return vpn.DNSFailure(wire, dnsmessage.RCodeFormatError)
	}
	host := q[0].Name.String()
	svc := b.service(host)
	tunnelDNS := svc != "" || caller == dnsSelected
	if tunnelDNS && (q[0].Type == dnsmessage.TypeAAAA || q[0].Type == dnsTypeHTTPS) {
		return vpn.DNSFailure(wire, dnsmessage.RCodeSuccess)
	}

	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()

	var reply []byte
	if tunnelDNS {
		directEpic := caller != dnsSelected && svc == "epic"
		reply, err = b.tunnelQuery(ctx, wire, h, q[0], directEpic)
		if err != nil && directEpic && !b.router.always.Load() && ctx.Err() == nil {
			reply, err = b.physical(ctx, wire, h, q[0])
		}
	} else if caller == dnsWindows && b.router.extra.Load().retryWindowsDNS && publicAQuestion(q[0]) {
		// Leave half the existing deadline for a second opinion. Never create
		// a routing rule or a /32 from an unidentified application's lookup.
		deadline, _ := ctx.Deadline()
		first, stop := context.WithTimeout(ctx, time.Until(deadline)/2)
		reply, err = b.physical(first, wire, h, q[0])
		stop()
		if (err != nil || nameNotFound(reply)) && ctx.Err() == nil && b.router.extra.Load().retryWindowsDNS {
			if alt := b.retryWindowsQuery(ctx, h.ID, q[0]); alt != nil {
				return alt
			}
		}
	} else {
		reply, err = b.physical(ctx, wire, h, q[0])
	}
	if err != nil {
		return vpn.DNSFailure(wire, dnsmessage.RCodeServerFailure)
	}

	if svc == "extra" {
		b.learnDomain(host, reply)
	} else if svc != "" {
		b.installIPs(b.leases.Learn(svc, reply, time.Now()))
	}
	return reply
}

func (b *winDNSBroker) tunnelQuery(ctx context.Context, wire []byte, h dnsmessage.Header, q dnsmessage.Question, directEpic bool) ([]byte, error) {
	deadline, _ := ctx.Deadline()
	resolvers := [...]*vpn.DoHClient{b.dohPrimary, b.dohFallback}
	var reply []byte
	var err error
	for i, resolver := range resolvers {
		remaining := len(resolvers) - i
		if directEpic && !b.router.always.Load() {
			remaining++
		}
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(remaining))
		reply, err = resolver.Exchange(attempt, wire)
		stop()
		if err == nil {
			err = checkDNSReply(reply, h, q)
		}
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	return reply, err
}

func publicAQuestion(q dnsmessage.Question) bool {
	if q.Class != dnsmessage.ClassINET || q.Type != dnsmessage.TypeA {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	if vpn.CleanDomain(host) != host || host == "" || strings.HasSuffix(host, ".arpa") {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	return icann && host != suffix
}

func nameNotFound(reply []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	return err == nil && h.RCode == dnsmessage.RCodeNameError
}

// Send just the question, without local EDNS options. Only a usable public
// IPv4 answer can replace the original failure or NXDOMAIN.
func (b *winDNSBroker) retryWindowsQuery(ctx context.Context, id uint16, q dnsmessage.Question) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	wire, err := m.Pack()
	if err != nil {
		return nil
	}
	reply, err := b.tunnelQuery(ctx, wire, m.Header, q, false)
	if err != nil || m.Unpack(reply) != nil || m.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	found := false
	for _, a := range m.Answers {
		if v, ok := a.Body.(*dnsmessage.AResource); ok {
			if !vpn.IsRoutableIPv4(netip.AddrFrom4(v.A)) || v.A[0] == 0 || v.A[0] >= 224 || (v.A[0] == 100 && v.A[1] >= 64 && v.A[1] < 128) {
				return nil
			}
			found = true
		}
	}
	if !found {
		return nil
	}
	return reply
}

func (b *winDNSBroker) handleUDPPacket(ctx context.Context, dev wnet.Dev, p wnet.UDPPacket, nextIPID func() uint16) {
	select {
	case b.sem <- struct{}{}:
	default:
		return
	}
	payload := append([]byte(nil), p.Payload...)
	src, dst := p.Src, p.Dst
	go func() {
		defer func() { <-b.sem }()
		reply := b.answer(ctx, payload, b.dnsCaller(17, src, dst))
		if len(reply) > 0 {
			_ = dev.WritePacket(wnet.BuildUDP4(dst, src, reply, nextIPID()))
		}
	}()
}

func (b *winDNSBroker) serveTCPConn(ctx context.Context, c net.Conn, src, dst netip.AddrPort) {
	defer c.Close()
	caller := b.dnsCaller(6, src, dst)
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	for {
		wire, err := vpn.ReadTCPDNS(c)
		if err != nil {
			return
		}
		reply := b.answer(ctx, wire, caller)
		if len(reply) == 0 {
			return
		}
		if err := vpn.WriteTCPDNS(c, reply); err != nil {
			return
		}
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	}
}

// refreshServiceRoutes pre-resolves configured service domains at startup and periodically
// so already-running Epic Launcher / Discord clients with cached DNS still enter the tunnel.
func (b *winDNSBroker) refreshServiceRoutes(ctx context.Context, tunnelReady bool) {
	if b == nil || b.router == nil || !b.router.settings.Enabled {
		return
	}
	b.retryHostRoutes(ctx)
	s := b.router.settings
	resolveGroup := func(svc string, domains []string, useTunnelDoH bool) int {
		addedCount := 0
		for _, host := range domains {
			if ctx.Err() != nil {
				return addedCount
			}
			var ips []netip.Addr
			if useTunnelDoH && tunnelReady {
				ips = append(ips, b.dohPrimary.LookupA(ctx, host)...)
			}
			// Always merge local/public DNS answers too: GeoDNS CDNs (cooked-content, qstv,
			// matchmaking) return different edge IPs inside the tunnel vs what Windows/Fortnite
			// may already have cached before enabling Connections.
			ips = append(ips, lookupAllContext(ctx, host)...)
			newIPs := b.leases.AddStatic(svc, ips, 15*time.Minute)
			addedCount += b.installIPs(newIPs)
		}
		return addedCount
	}

	if s.EpicIslands && tunnelReady {
		// Prime cached launcher names independent of the general Epic setting.
		// Other matchmaking regions are learned from the client's DNS queries.
		resolveGroup("epic", s.islandWarmup(), true)
	}
	if s.Epic {
		if n := resolveGroup("epic", vpn.EpicDomains, false); n > 0 && tunnelReady {
			logf("Подключения: у сервисов Epic %d новых адресов направлены в адаптер", n)
		}
	}
	if s.Discord {
		discordList := append(append([]string(nil), vpn.DiscordPreResolveDomains...), vpn.DiscordDomains...)
		resolveGroup("discord", discordList, true)
	}
	if tunnelReady {
		b.refreshDomains(ctx, b.router.domainNames())
	}
}

var errDNSReplyTruncated = errors.New("dns_reply_truncated")

func checkDNSReply(reply []byte, query dnsmessage.Header, question dnsmessage.Question) error {
	var p dnsmessage.Parser
	h, err := p.Start(reply)
	if err != nil || !h.Response || h.ID != query.ID || h.OpCode != query.OpCode {
		return errors.New("dns_reply_header")
	}
	q, err := p.AllQuestions()
	if err != nil || len(q) != 1 || q[0].Type != question.Type || q[0].Class != question.Class ||
		!strings.EqualFold(q[0].Name.String(), question.Name.String()) {
		return errors.New("dns_reply_question")
	}
	if h.RCode == dnsmessage.RCodeServerFailure || h.RCode == dnsmessage.RCodeRefused {
		return errors.New("dns_resolver_failed")
	}
	if h.Truncated {
		return errDNSReplyTruncated
	}
	if _, err := p.AllAnswers(); err != nil {
		return err
	}
	if _, err := p.AllAuthorities(); err != nil {
		return err
	}
	_, err = p.AllAdditionals()
	return err
}

func forwardPhysicalDNS(ctx context.Context, wire []byte, query dnsmessage.Header, question dnsmessage.Question, servers []netip.Addr,
	exchange func(context.Context, netip.AddrPort, []byte, bool) ([]byte, error)) ([]byte, error) {
	var lastErr error
	for _, srv := range servers {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		dst := netip.AddrPortFrom(srv, 53)
		reply, err := exchange(ctx, dst, wire, false)
		if err == nil {
			err = checkDNSReply(reply, query, question)
		}
		if err == errDNSReplyTruncated {
			reply, err = exchange(ctx, dst, wire, true)
			if err == nil {
				err = checkDNSReply(reply, query, question)
			}
		}
		if err == nil {
			return reply, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("physical_dns_unavailable")
	}
	return nil, lastErr
}

func exchangePhysicalDNS(parent context.Context, dst netip.AddrPort, wire []byte, tcp bool) ([]byte, error) {
	timeout, dial := 2500*time.Millisecond, wnet.DialUDP
	if tcp {
		timeout, dial = 4*time.Second, wnet.DialTCP
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	c, err := dial(ctx, dst)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if tcp {
		if err := vpn.WriteTCPDNS(c, wire); err != nil {
			return nil, err
		}
		return vpn.ReadTCPDNS(c)
	}
	if _, err := c.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
