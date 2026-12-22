package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/qos"
	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
)

var devTrace = "off"

var discordDomains = vpn.DiscordDomains

func selectedProcess(name string, names []string) bool {
	name = strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(name), `\`, "/")))
	if name == "" {
		return false
	}
	for _, want := range names {
		if strings.EqualFold(name, strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

func (s connectionSettings) selects(owner wnet.ProcessOwner, domain string) bool {
	if !s.Enabled {
		return false
	}
	if s.preferIslandTunnel(domain) || s.preferMCPWarp(domain) || (s.Epic && vpn.MatchEpic(domain, nil)) {
		return true
	}
	if s.Discord && (selectedProcess(owner.Name, []string{"Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"}) || vpn.MatchDomain(domain, vpn.DiscordDomains)) {
		return true
	}
	if vpn.MatchDomain(domain, s.Domains) {
		return true
	}
	return selectedProcess(owner.Name, s.Processes)
}

type connectionRouter struct {
	failuresMu  sync.Mutex
	failures    [2]connectionFailureWindow
	cancel      context.CancelFunc
	settings    connectionSettings
	transport   atomic.Pointer[connectionTransport]
	watch       *connectionWatch
	native      *warpTunnel
	tcp         *tcpRelay
	leases      *vpn.LeaseCache
	extra       atomic.Pointer[domainRules]
	trace       *networkTrace
	always      atomic.Bool
	conns       atomic.Int64
	fails       atomic.Int64
	probing     atomic.Bool
	exitReport  atomic.Pointer[vpn.ExitReport]
	ownerLookup func(uint8, netip.AddrPort, netip.AddrPort) (wnet.ProcessOwner, error)
}

func (r *connectionRouter) dial(ctx context.Context, dst netip.AddrPort, udp bool) (net.Conn, error) {
	if r.native != nil {
		var c net.Conn
		var err error
		if udp {
			c, err = r.native.net.DialUDP(dst)
		} else {
			c, err = r.native.net.DialTCP(ctx, dst)
		}
		if err != nil {
			r.fails.Add(1)
			r.native.fails.Add(1)
			return nil, err
		}
		r.conns.Add(1)
		r.native.conns.Add(1)
		return c, nil
	}
	if r.settings.Protocol == "warp" {
		w := r.tcp.waitWarpContext(ctx, nil, warpHold)
		if w == nil {
			return nil, connectionFailure("warp_wait", ctx.Err())
		}
		var c net.Conn
		var err error
		if udp {
			c, err = w.net.DialUDP(dst)
		} else {
			c, err = w.net.DialTCP(ctx, dst)
		}
		if err != nil {
			r.fails.Add(1)
			w.fails.Add(1)
			return nil, err
		}
		r.conns.Add(1)
		w.conns.Add(1)
		return c, nil
	}
	transport := r.transport.Load()
	if transport == nil {
		return nil, fmt.Errorf("подключение недоступно")
	}
	var c net.Conn
	var err error
	for {
		if udp {
			c, err = transport.udp(ctx, dst)
		} else {
			c, err = transport.dial(ctx, dst)
		}
		// A replacement can win while a SOCKS handshake is in flight. No
		// application bytes have been sent yet, so retry on that verified core.
		latest := r.transport.Load()
		if err == nil || latest == nil || latest == transport || ctx.Err() != nil {
			break
		}
		transport = latest
	}
	if err != nil {
		if ctx.Err() == nil {
			r.requestCheck(false)
		}
		r.fails.Add(1)
		return nil, err
	}
	r.conns.Add(1)
	return c, nil
}

// A SOCKS CONNECT alone does not prove that the VPN can transfer data.
func (r *connectionRouter) works() bool {
	if r == nil {
		return false
	}
	if r.settings.Protocol == "warp" {
		if r.tcp != nil {
			if w := r.tcp.warp.Load(); w != nil {
				return w.works()
			}
		}
		return false
	}
	if r.native != nil {
		return r.native.works()
	}
	if tr := r.transport.Load(); tr != nil {
		ctx, cancel := context.WithTimeout(tr.ctx, 5*time.Second)
		defer cancel()
		_, err := vpn.TraceExit(ctx, func(ctx context.Context, _ string) (net.Conn, error) {
			return tr.dial(ctx, netip.MustParseAddrPort("1.1.1.1:443"))
		})
		if err != nil {
			r.requestCheck(false)
		}
		return err == nil
	}
	return false
}

var measureProfilePingFunc = measureProfilePing

func measureProfilePing(ctx context.Context, protocol string, raw json.RawMessage, final string) (time.Duration, error) {
	host, port, udpOnly, ok := vpn.ExtractServerEndpoint(protocol, raw, final)
	if !ok {
		return 0, errors.New("no_endpoint")
	}
	var ip netip.Addr
	if parsed, err := netip.ParseAddr(host); err == nil && parsed.Is4() {
		ip = parsed
	} else {
		var ips []netip.Addr
		if protocol == "amneziawg" || protocol == "custom" {
			ips = lookupAllContext(ctx, host)
		} else {
			ips = lookupVPNNode(ctx, host)
		}
		if len(ips) == 0 {
			return 0, errors.New("dns_failed")
		}
		ip = ips[0]
	}
	return vpn.PingEndpoint(
		ctx,
		netip.AddrPortFrom(ip, port),
		udpOnly,
		wnet.DialTCP,
		func(cctx context.Context, ap netip.AddrPort) (net.Conn, error) {
			return wnet.DialUDP(cctx, ap)
		},
	)
}

func (r *connectionRouter) owner(proto uint8, src, dst netip.AddrPort) wnet.ProcessOwner {
	lookup := r.ownerLookup
	if lookup == nil {
		lookup = wnet.ConnectionOwner
	}
	for attempt := 0; ; attempt++ {
		o, err := lookup(proto, src, dst)
		if err == nil {
			return o
		}
		if !errors.Is(err, wnet.ErrOwnerNotFound) || attempt >= 2 {
			return wnet.ProcessOwner{}
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *connectionRouter) observe(proto uint8, src, dst netip.AddrPort, domain, source string) {
	if r != nil && r.trace != nil {
		r.trace.observe(proto, src, dst, domain, source)
	}
}

// selectedUDP decides whether a UDP flow enters the connection tunnel while keeping
// Fortnite match/control UDP direct through fnport's port prober unless the user
// explicitly opted into routing game UDP through their own VPN / AmneziaWG.
func (r *connectionRouter) selectedUDP(src, dst netip.AddrPort, game bool) bool {
	if r == nil || !r.settings.Enabled {
		return false
	}
	matchPort := (dst.Port() >= 9000 && dst.Port() <= 9999) || (dst.Port() >= 15000 && dst.Port() <= 15999)
	if (game || matchPort) && r.settings.gameUDPEnabled() {
		return true
	}
	if (game || matchPort) && len(r.settings.Processes) == 0 && r.ownerLookup == nil {
		return false
	}
	if !game && !matchPort {
		if r.settings.Discord && dst.Port() >= 50000 && dst.Port() <= 65535 && inPrefixes(dst.Addr(), vpn.DiscordVoicePrefixes) {
			return true
		}
		if svc := r.serviceOf(dst.Addr()); (svc == "discord" || svc == "extra") &&
			(dst.Port() == 443 || (dst.Port() >= 50000 && dst.Port() <= 65535)) {
			return true
		}
	}
	if len(r.settings.Processes) == 0 && r.ownerLookup == nil && !r.settings.Discord {
		return false
	}
	o := r.owner(17, src, dst)
	if (game || matchPort || dst.Port() == qos.EchoPort) && strings.HasPrefix(strings.ToLower(o.Name), "fortnite") {
		return false
	}
	return r.settings.selects(o, "")
}

func connectionContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 12*time.Second)
}

const (
	statusCoreExited    = "ядро завершилось, ожидается повторный запуск"
	statusVPNChecking   = "проверяю доступ через VPN…"
	statusVPNOnline     = "доступ через VPN подтверждён"
	statusVPNUnverified = "доступ через VPN не подтверждён"
)

func (c *controller) connectionStatus() string {
	c.mu.Lock()
	t := c.tcp
	ext := c.extExit
	c.mu.Unlock()
	if t == nil || t.connection == nil {
		if ext != nil {
			return "готово к работе"
		}
		return "Подключение выключено."
	}
	r := t.connection
	if r.settings.Protocol == "warp" {
		if st := t.warpStatus(false); st != "" {
			return st
		}
		return "ищет выход…"
	}
	if coreExited(r.transport.Load()) {
		return statusCoreExited
	}
	if r.exitReport.Load() != nil {
		return statusVPNOnline
	}
	if r.probing.Load() {
		return statusVPNChecking
	}
	return statusVPNUnverified
}

func (c *controller) connectionExit() *vpn.ExitReport {
	c.mu.Lock()
	t := c.tcp
	ext := c.extExit
	c.mu.Unlock()
	if ext != nil {
		return ext
	}
	if t == nil || t.connection == nil {
		return nil
	}
	if t.connection.settings.Protocol == "warp" {
		if w := t.warp.Load(); w != nil {
			colo, loc, ip := w.exitParts()
			if colo != "" {
				country := vpn.ColoCountry[colo]
				if country == "" {
					country = loc
				}
				return &vpn.ExitReport{
					Colo:    colo,
					Country: country,
					Address: ip,
					RTT:     time.Duration(w.lastRTT.Load()),
				}
			}
		}
		return nil
	}
	if coreExited(t.connection.transport.Load()) {
		return nil
	}
	return t.connection.exitReport.Load()
}

func (c *controller) connectionProbing() bool {
	c.mu.Lock()
	t := c.tcp
	c.mu.Unlock()
	if t == nil || t.connection == nil {
		return false
	}
	if t.connection.settings.Protocol == "warp" {
		if w := t.warp.Load(); w != nil {
			return w.probing.Load()
		}
		return false
	}
	return t.connection.probing.Load()
}

func (c *controller) probeConnectionNow() {
	c.mu.Lock()
	t := c.tcp
	c.mu.Unlock()
	if t == nil || t.connection == nil {
		return
	}
	r := t.connection
	if r.settings.Protocol == "warp" {
		w := t.warp.Load()
		if w == nil || !w.probing.CompareAndSwap(false, true) {
			return
		}
		changes.Add(1)
		go func() {
			defer func() {
				w.probing.Store(false)
				changes.Add(1)
			}()
			ctx, cancel := context.WithTimeout(t.ctx, 6*time.Second)
			defer cancel()
			t0 := time.Now()
			if conn, err := w.dialContext(ctx, netip.MustParseAddrPort("1.1.1.1:443")); err == nil {
				w.lastRTT.Store(int64(time.Since(t0)))
				_ = conn.Close()
			}
			_ = w.exitContext(ctx)
		}()
		return
	}
	r.requestCheck(true)
}

func (c *controller) nativeAWGActive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tcp != nil && c.tcp.connection != nil && c.tcp.connection.native != nil
}
