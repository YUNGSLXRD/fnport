package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/geo"
	"github.com/YUNGSLXRD/fnport/windows/internal/qos"
	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
)

// A log entry names a destination, not necessarily a datagram sent by the game.
// Restrict both the UE category and the field. Never search URLs, ticket bodies
// or arbitrary IP:port strings for candidates.
var fortniteRemote = regexp.MustCompile(`(?i)(?:^|[\s,;(\[])(?:RemoteAddr(?:ess)?|ServerAddr(?:ess)?|HostAddr(?:ess)?|Browse|Connecting to|Remote endpoint)\b\s*[:=]?\s*(?:unreal://)?([0-9]{1,3}(?:\.[0-9]{1,3}){3}:[0-9]{1,5})\b`)

const fortnitePeerLimit = 8

// The first non-empty row contains the total duration. A failed stage's
// duration alone cannot give the start of the attempt.
func (a *fortniteAttempt) setInterval(row []byte, previous time.Time) {
	i := bytes.LastIndex(row, []byte(" - "))
	if i < 0 || len(row)-i > 48 {
		return
	}
	d, err := time.ParseDuration(strings.ReplaceAll(string(row[i+3:]), " ", ""))
	if err != nil || d <= 0 || d > time.Hour || !previous.Before(a.at) {
		return
	}
	a.from = a.at.Add(-d)
	if !previous.Before(a.from) {
		a.from = previous.Add(time.Millisecond)
	}
}

func (a *fortniteAttempt) observePeers(body []byte) {
	for _, m := range fortniteRemote.FindAllSubmatch(body, fortnitePeerLimit+1) {
		dst, err := netip.ParseAddrPort(string(m[1]))
		ip := dst.Addr()
		if err != nil || dst.Port() == 0 || dst.Port() == qos.EchoPort || !vpn.IsRoutableIPv4(ip) ||
			ip.As4()[0] == 0 || ip.As4()[0] >= 224 || slices.Contains(a.peers, dst) {
			continue
		}
		if len(a.peers) == fortnitePeerLimit {
			a.morePeers = true
			break
		}
		a.peers = append(a.peers, dst)
	}
}

// A local snapshot for a single report. No additional packet capture.
// Never print source addresses, destination IPs or the original log text.
type fortniteSnapshot struct {
	routes []fortniteTCP
	cfg    *config
	since  time.Time
	flows  map[netip.AddrPort][]fortniteObservation
}

type fortniteObservation struct {
	first, last time.Time
	game        bool
}

func (c *controller) fortniteSnapshot() fortniteSnapshot {
	s := fortniteSnapshot{routes: c.fortniteRoutes.snapshot(), flows: make(map[netip.AddrPort][]fortniteObservation)}
	c.mu.Lock()
	e := c.eng
	if c.st == stateOn && e != nil {
		s.cfg, s.since = c.cfg, c.since
	}
	c.mu.Unlock()
	if e != nil {
		e.mu.Lock()
		for k, f := range e.flows {
			f.mu.Lock()
			v := fortniteObservation{f.started, f.last, f.game && f.tunnel == nil}
			f.mu.Unlock()
			s.flows[k.dst] = append(s.flows[k.dst], v)
		}
		e.mu.Unlock()
	}
	// An idle game flow moves from the engine into history. Read history
	// last so a move between snapshots is seen on at least one side.
	c.mu.Lock()
	for _, f := range c.history {
		s.flows[f.Server] = append(s.flows[f.Server], fortniteObservation{f.Started, f.Last, true})
	}
	c.mu.Unlock()
	return s
}

func (s fortniteSnapshot) compare(a fortniteAttempt, dst netip.AddrPort) string {
	// UE timestamps are truncated to milliseconds. Do not count an idle
	// connection spanning the entire attempt as proven activity within it.
	end := a.at.Add(time.Millisecond)
	var other, overlap bool
	for _, f := range s.flows[dst] {
		if !f.first.Before(end) || f.last.Before(a.from) {
			continue
		}
		if f.first.Before(a.from) && !f.last.Before(end) {
			overlap = true
			continue
		}
		if f.game {
			return "IP и порт совпали, fnport отнёс UDP к игре"
		}
		other = true
	}
	if !other && overlap {
		return "пара есть в fnport, активность во время входа не подтверждена"
	}
	result := "в доступных записях fnport совпадения нет"
	if other {
		result = "fnport видел UDP без игровой обработки"
	}
	switch {
	case s.cfg == nil || s.since.IsZero() || s.since.After(a.from):
		return result + ", работа fnport всю попытку не подтверждена"
	case s.cfg.passthrough:
		return result + ", включён пропуск через адаптер"
	}
	var reasons []string
	if !s.cfg.gamePort(dst.Port()) {
		reasons = append(reasons, "порт вне игровых диапазонов")
	}
	if !inPrefixes(dst.Addr(), s.cfg.routes) {
		reasons = append(reasons, "адрес вне сетей игровой обработки")
	}
	if len(reasons) == 0 {
		if s.cfg.captureAll {
			reasons = append(reasons, "порт входит в игровые диапазоны, включён перехват для выбранных приложений")
		} else {
			reasons = append(reasons, "адрес и порт подходят под игровые правила")
		}
	}
	return result + ", " + strings.Join(reasons, ", ")
}

func (s fortniteSnapshot) writeComparison(b *strings.Builder, a fortniteAttempt) {
	switch {
	case a.from.IsZero():
		b.WriteString("Сверка с fnport невозможна. Неизвестно время начала попытки.\n")
	case len(a.peers) == 0:
		b.WriteString("В журнале игры за эту попытку нет распознанной пары IP и порта сервера.\n")
	default:
		for i, dst := range a.peers {
			fmt.Fprintf(b, "- Сервер %d, порт %d — %s. %s.\n", i+1, dst.Port(), s.compare(a, dst), geo.CloudOf(dst.Addr()).Label())
		}
		if a.morePeers {
			fmt.Fprintf(b, "- Показаны первые %d адресов с портами.\n", fortnitePeerLimit)
		}
	}
}
