package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Keep only fixed service and path labels, never SNI, addresses or sockets.
// Use the client flow start for timing, but record only the successful outbound
// path after any fallback. No per-packet logging or disk writes.
type fortniteRoutes struct {
	mu     sync.Mutex
	recent [512]*fortniteTCP
	next   int
}

type fortniteTCP struct {
	opened        time.Time
	service, path string
	received      int64 // -1 until the relay has a final byte count
	cut           bool
}

const (
	fortniteCDN     = "CDN контента"
	fortniteContent = "Content Service"
)

var fortniteMatchmakingHost = regexp.MustCompile(`^fortnite-matchmaking-public-service-live-[a-z0-9]+(?:-[a-z0-9]+)*\.ol\.epicgames\.com$`)

// The same exact names drive the report, DNS warmup and the optional
// tunnel preference. Shared MCP gateways are observation-only.
var islandServices = [...]struct{ host, label string }{
	{"cooked-content-live-cdn.epicgames.com", fortniteCDN},
	{"content-service.bfda.live.use1a.on.epicgames.com", fortniteContent},
	{"links-public-service-live.ol.epicgames.com", "Links"},
	{"fn-service-discovery-live-public.ogs.live.on.epicgames.com", "Discovery"},
}

func islandService(name string) string {
	h := strings.ToLower(strings.TrimSuffix(name, "."))
	for _, svc := range islandServices {
		if h == svc.host {
			return svc.label
		}
	}
	if fortniteMatchmakingHost.MatchString(h) {
		return "служба подбора"
	}
	return ""
}

func (s connectionSettings) preferIslandTunnel(name string) bool {
	return s.Enabled && s.EpicIslands && islandService(name) != ""
}

func fortniteService(name string) string {
	switch strings.ToLower(strings.TrimSuffix(name, ".")) {
	case "fngw-mcp-gc-livefn.ol.epicgames.com", "mcp-gc.live.fngw.ol.epicgames.com":
		return "общий шлюз MCP"
	}
	return islandService(name)
}

func (h *fortniteRoutes) open(name, protocol string, at time.Time) *fortniteTCP {
	if h == nil || name == "" {
		return nil
	}
	service := fortniteService(name)
	if service == "" {
		return nil
	}
	path := "другой туннель"
	switch protocol {
	case "direct":
		path = "напрямую"
	case "warp":
		path = "WARP"
	}
	v := &fortniteTCP{opened: at, service: service, path: path, received: -1}
	h.mu.Lock()
	h.recent[h.next] = v
	h.next = (h.next + 1) % len(h.recent)
	h.mu.Unlock()
	return v
}

// A very late completion may update an evicted entry, never its replacement.
func (h *fortniteRoutes) finish(v *fortniteTCP, received int64, cut bool) {
	if v == nil {
		return
	}
	h.mu.Lock()
	v.received, v.cut = received, cut
	h.mu.Unlock()
}

func (h *fortniteRoutes) snapshot() []fortniteTCP {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []fortniteTCP
	for _, v := range h.recent {
		if v != nil {
			out = append(out, *v)
		}
	}
	return out
}

func (s fortniteSnapshot) writeRoutes(b *strings.Builder, a fortniteAttempt) bool {
	if a.from.IsZero() {
		return false
	}
	type totals struct {
		opened, measured, empty, cut int
		bytes                        int64
	}
	groups := make(map[string]*totals)
	end := a.at.Add(time.Millisecond)
	for _, v := range s.routes {
		from := a.from
		if v.service == fortniteCDN || v.service == fortniteContent {
			from = a.contentFrom()
		}
		if v.opened.Before(from) || !v.opened.Before(end) {
			continue
		}
		label := v.service + " — " + v.path
		n := groups[label]
		if n == nil {
			n = &totals{}
			groups[label] = n
		}
		n.opened++
		if v.received >= 0 {
			n.measured++
			n.bytes += v.received
			if v.received == 0 {
				n.empty++
			}
		}
		if v.cut {
			n.cut++
		}
	}
	if len(groups) == 0 {
		b.WriteString("Новых TCP-соединений с отслеживаемыми сервисами Epic за этот интервал в истории fnport нет. Маршрут неизвестен.\n")
		return false
	}
	var lines []string
	for label, n := range groups {
		line := fmt.Sprintf("- %s, открыто %d", label, n.opened)
		if n.measured > 0 {
			line += fmt.Sprintf(", получено %d КБ", (n.bytes+1023)>>10)
			if n.measured < n.opened {
				line += fmt.Sprintf(" (по %d из %d)", n.measured, n.opened)
			}
		}
		if n.empty > 0 {
			line += fmt.Sprintf(", без ответа %d", n.empty)
		}
		if n.cut > 0 {
			line += fmt.Sprintf(", прервано при зависании %d", n.cut)
		}
		lines = append(lines, line+".\n")
	}
	sort.Strings(lines)
	b.WriteString("\n**Соединения с Epic за время входа и предзагрузки**\n\n")
	b.WriteString(strings.Join(lines, ""))
	b.WriteByte('\n')
	return true
}
