package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
)

// One worker owns checks and replacement. Never restart Wintun, change profiles,
// or carry a failed request over the direct route to test connectivity.
type connectionWatch struct {
	manual, trouble, done chan struct{}
	start                 func(context.Context) (*connectionTransport, error)
	probe                 func(context.Context, *connectionTransport) (vpn.ExitReport, error)
	ping                  func(context.Context) time.Duration

	failures       int
	nextStart      time.Time
	draining       *connectionTransport
	lastServerPing time.Duration
}

func (r *connectionRouter) startWatch(ctx context.Context, start func(context.Context) (*connectionTransport, error)) {
	w := &connectionWatch{
		manual: make(chan struct{}, 1), trouble: make(chan struct{}, 1), done: make(chan struct{}),
		start: start, probe: r.checkExit, ping: r.measureServerPing,
	}
	r.watch = w
	go w.run(ctx, r)
}

func (r *connectionRouter) measureServerPing(ctx context.Context) time.Duration {
	if r == nil || r.settings.Protocol == "" || r.settings.Protocol == "warp" || len(r.settings.Config) == 0 {
		return 0
	}
	pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	d, err := measureProfilePingFunc(pctx, r.settings.Protocol, r.settings.Config, r.settings.Final)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

func (r *connectionRouter) checkExit(ctx context.Context, core *connectionTransport) (vpn.ExitReport, error) {
	return vpn.ProbeVPNExit(ctx, func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		ip, err := netip.ParseAddr(host)
		if err != nil {
			// Reserve most of this attempt for the actual proxied HTTPS exchange.
			lookup, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
			ips := lookupVPNNode(lookup, host)
			stop()
			if len(ips) == 0 {
				return nil, &net.DNSError{Err: "exit_dns_failed"}
			}
			ip = ips[0]
		}
		dst := netip.AddrPortFrom(ip, port)
		if core != nil {
			return core.dial(ctx, dst)
		}
		if r.native != nil {
			return r.native.net.DialTCP(ctx, dst)
		}
		return nil, net.ErrClosed
	})
}

func (r *connectionRouter) requestCheck(manual bool) {
	if r.watch == nil || r.probing.Load() {
		return
	}
	ch := r.watch.trouble
	if manual {
		ch = r.watch.manual
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

func coreExited(c *connectionTransport) bool {
	if c == nil {
		return false
	}
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (w *connectionWatch) run(ctx context.Context, r *connectionRouter) {
	defer close(w.done)
	measurePing := true
	for ctx.Err() == nil {
		w.checkWithPing(ctx, r, measurePing)
		measurePing = false
		if ctx.Err() != nil {
			return
		}
		wait := 2 * time.Minute
		if w.failures > 0 {
			wait = 15 * time.Second << min(w.failures-1, 3)
		}
		var exited <-chan struct{}
		if c := r.transport.Load(); c != nil && (w.failures == 0 || !coreExited(c)) {
			exited = c.done
		}
		// A burst of failed flows gets one check, at most once every 15s.
		// Manual checks and process exit bypass the debounce interval.
		timer := time.NewTimer(wait)
		cooldown := time.Now().Add(15 * time.Second)
	waiting:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-exited:
				break waiting
			case <-w.manual:
				measurePing = true
				break waiting
			case <-timer.C:
				break waiting
			case <-w.trouble:
				if w.failures == 0 {
					timer.Reset(time.Until(cooldown))
				}
			}
		}
		timer.Stop()
	}
}

func (w *connectionWatch) check(ctx context.Context, r *connectionRouter) {
	w.checkWithPing(ctx, r, false)
}

func (w *connectionWatch) checkWithPing(ctx context.Context, r *connectionRouter, measurePing bool) {
	r.probing.Store(true)
	changes.Add(1)
	defer func() { r.probing.Store(false); changes.Add(1) }()
	current := r.transport.Load()
	var pingCh chan time.Duration
	if measurePing && w.ping != nil {
		pingCh = make(chan time.Duration, 1)
		go func() { pingCh <- w.ping(ctx) }()
	}
	applyPing := func(rep *vpn.ExitReport) {
		if pingCh != nil {
			if d := <-pingCh; d > 0 {
				w.lastServerPing = d
			}
			pingCh = nil
		}
		if rep.ServerPing <= 0 && w.lastServerPing > 0 {
			rep.ServerPing = w.lastServerPing
		}
	}
	defer func() {
		if pingCh != nil {
			if d := <-pingCh; d > 0 {
				w.lastServerPing = d
			}
		}
	}()
	probe := func(c *connectionTransport) (vpn.ExitReport, error) {
		attempt, stop := context.WithTimeout(ctx, 12*time.Second)
		defer stop()
		if coreExited(c) {
			return vpn.ExitReport{}, &connectionSetupError{stage: "core_exited"}
		}
		return w.probe(attempt, c)
	}
	report, err := probe(current)
	if ctx.Err() != nil {
		return
	}
	if err == nil && coreExited(current) {
		err = &connectionSetupError{stage: "core_exited"}
	}
	if err == nil {
		if w.failures > 0 {
			logf("Подключения: доступ через VPN восстановлен")
		}
		w.failures = 0
		applyPing(&report)
		r.exitReport.Store(&report)
		return
	}
	r.exitReport.Store(nil)
	w.failures++
	logf("Подключения: проверка HTTPS через VPN не прошла (этап %s)", exitFailureStage(err))
	if w.start == nil || current == nil || (w.failures < 2 && !coreExited(current)) || time.Now().Before(w.nextStart) {
		return
	}
	// Keep the number of child processes bounded even with long-lived flows.
	if w.draining != nil && !coreExited(w.draining) && !coreExited(current) {
		return
	}
	w.nextStart = time.Now().Add(time.Minute)
	next, err := w.start(ctx)
	if err != nil {
		if ctx.Err() == nil {
			logf("Подключения: не удалось повторно запустить ядро VPN")
		}
		return
	}
	report, err = probe(next)
	if err != nil || ctx.Err() != nil || coreExited(next) {
		next.close()
		if err != nil && ctx.Err() == nil {
			logf("Подключения: новый сеанс VPN не прошёл проверку HTTPS (этап %s)", exitFailureStage(err))
		}
		return
	}
	r.transport.Store(next)
	if !coreExited(current) {
		w.draining = current
		current.retire()
	}
	if r.tcp != nil && r.tcp.dns != nil {
		r.tcp.dns.closeIdle()
	}
	w.failures = 0
	applyPing(&report)
	r.exitReport.Store(&report)
	logf("Подключения: проверка HTTPS прошла, новые соединения идут через перезапущенное ядро VPN")
}

func exitFailureStage(err error) string {
	var e *vpn.ExitProbeError
	if errors.As(err, &e) {
		switch e.Stage {
		case vpn.ExitProbeDNS, vpn.ExitProbeTLS, vpn.ExitProbeHTTP, vpn.ExitProbeResponse:
			return e.Stage
		case vpn.ExitProbeTCP:
			var setup *connectionSetupError
			if errors.As(e, &setup) {
				return setup.stage
			}
			return vpn.ExitProbeTCP
		}
	}
	var setup *connectionSetupError
	if errors.As(err, &setup) {
		return setup.stage
	}
	return "unknown"
}
