package main

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
)

func TestFortniteCopyWithoutProviderCheck(t *testing.T) {
	s := defaultSettings()
	s.Connection.Enabled, s.Connection.Protocol = true, "warp"
	c := newController(s)
	rep := c.report(nil)
	for _, want := range []string{"нет завершённой проверки", "Подключение при копировании (WARP)", "fnport при копировании отчёта", "За этот запуск"} {
		if !strings.Contains(rep, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"Роутер сохраняет порт", "Без фейка (ответов из 30)", "Настройки при проверке"} {
		if strings.Contains(rep, bad) {
			t.Errorf("invented check result %s", bad)
		}
	}
	old := s
	old.Connection.Protocol = "vless"
	rep = c.report(&checkResult{Settings: old, Adapter: "prior adapter", Freeze: "no"})
	if !strings.Contains(rep, "prior adapter") || !strings.Contains(rep, "Подключение при копировании (WARP)") || strings.Contains(rep, "при копировании (VLESS)") {
		t.Fatal("current connection mixed up with settings at check time")
	}
}

func TestFortniteTCPPathsAndSnapshot(t *testing.T) {
	end := time.Date(2026, 12, 7, 0, 0, 5, 0, time.FixedZone("MSK", 10800))
	a := fortniteAttempt{from: end.Add(-10 * time.Second), at: end, failed: "подбор игроков", joinSkipped: true}
	c := newController(defaultSettings())
	h := &c.fortniteRoutes
	const cdn = "cooked-content-live-cdn.epicgames.com"
	h.finish(h.open(cdn, "direct", a.from.UTC()), 2740*1024, false)
	h.finish(h.open(cdn, "warp", end), 3732*1024, false)
	h.finish(h.open("Links-Public-Service-Live.OL.EpicGames.com.", "warp", end), 0, true)
	h.open("content-service.bfda.live.use1a.on.epicgames.com", "vless", end)
	h.open("fn-service-discovery-live-public.ogs.live.on.epicgames.com", "direct", end)
	h.open("fortnite-matchmaking-public-service-live-na-east.ol.epicgames.com", "warp", end.Add(time.Microsecond))
	live := h.open("mcp-gc.live.fngw.ol.epicgames.com", "direct", end)
	h.open(cdn, "warp", a.from.Add(-time.Millisecond))
	h.open(cdn, "direct", end.Add(time.Millisecond))
	for _, name := range []string{"", cdn + ".other.net", "secret." + cdn, "fortnite-matchmaking-public-service-live-private.id.ol.epicgames.com", "192.0.2.1", "secret.test"} {
		if h.open(name, "warp", end) != nil {
			t.Errorf("unexpected service %s", name)
		}
	}
	snap := c.fortniteSnapshot()
	h.finish(live, 1234, false)
	rep := snap.withFortniteAttempts("base", []fortniteAttempt{a})
	for _, want := range []string{"CDN контента — напрямую, открыто 1, получено 2740 КБ", "CDN контента — WARP, открыто 1, получено 3732 КБ", "Links — WARP, открыто 1, получено 0 КБ, без ответа 1, прервано при зависании 1", "Content Service — другой туннель", "Discovery — напрямую", "общий шлюз MCP — напрямую, открыто 1.", "служба подбора — WARP"} {
		if !strings.Contains(rep, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"открыто 2", "secret", "epicgames.com", "192.0.2.1", "vless"} {
		if strings.Contains(rep, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
	rep = c.fortniteSnapshot().withFortniteAttempts("", []fortniteAttempt{a})
	if !strings.Contains(rep, "общий шлюз MCP — напрямую, открыто 1, получено 2 КБ") {
		t.Fatal("snapshot reset live counters")
	}
	a.from, a.at = end.Add(time.Minute), end.Add(2*time.Minute)
	if got := snap.withFortniteAttempts("", []fortniteAttempt{a}); !strings.Contains(got, "Маршрут неизвестен") || strings.Contains(got, "CDN контента") {
		t.Fatal("incorrect time window")
	}
}

func TestFortniteRouteBoundedHistory(t *testing.T) {
	var h fortniteRoutes
	now := time.Now()
	first := h.open("links-public-service-live.ol.epicgames.com", "warp", now)
	for i := 0; i < len(h.recent); i++ {
		h.open("cooked-content-live-cdn.epicgames.com", "direct", now)
	}
	h.finish(first, 1024, true)
	got := h.snapshot()
	if len(got) != len(h.recent) {
		t.Fatal("history not bounded")
	}
	for _, v := range got {
		if v.received != -1 || v.cut || v.service != fortniteCDN {
			t.Fatal("bad completion after rollover")
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				c := h.open("fngw-mcp-gc-livefn.ol.epicgames.com", "warp", now)
				h.snapshot()
				h.finish(c, 12, false)
			}
		}()
	}
	wg.Wait()
}

func TestFortniteNonWarpSummary(t *testing.T) {
	tcp := &tcpRelay{connection: &connectionRouter{settings: connectionSettings{Enabled: true, Protocol: "vless"}}}
	tcp.note("links-public-service-live.ol.epicgames.com", true, 2048, false)
	s := tcp.statsSummary()
	if strings.Contains(s, "WARP") || !strings.Contains(s, "VLESS 1") {
		t.Fatal("wrong route in recent events")
	}
}

func TestFortniteEntryAndRouteReport(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	const island = "1111-2222-3333"
	log := entryLogLine("01:000", entryIslandDownload+island+" started") +
		entryLogLine("09:950", entryIslandDownload+island+" completed successfully") +
		entryLogLine("11:000", entryMatchmaking+entryTicketRequest) +
		entryLogLine("12:000", entryMatchmaking+entryTicketResponse+"200 Response: hidden-token") +
		entryLogLine("13:000", entryMatchmaking+entryQueuedMessage) +
		entryLogLine("19:999", entryMatchmaking+"HandleError - match.matchmaking_time_limit_exceeded.405") +
		entrySummary("20:000", island)
	c := newController(defaultSettings())
	prior := now.Add(-55 * time.Second)
	c.fortniteRoutes.open("cooked-content-live-cdn.epicgames.com", "warp", prior)
	c.fortniteRoutes.open("links-public-service-live.ol.epicgames.com", "direct", prior)
	c.fortniteRoutes.open("fortnite-matchmaking-public-service-live-eu.ol.epicgames.com", "direct", prior.Add(8*time.Second))
	rep := c.fortniteSnapshot().withFortniteAttempts(c.report(nil), parseFortniteAttempts([]byte(log), now))
	_, entry, ok := strings.Cut(rep, "**Fortnite, 21:00:20**")
	if !ok {
		t.Fatal("no recent attempt in report")
	}
	for _, s := range []string{"подтвердил предварительную загрузку", "HTTP 200", "(Queued) — 1", "Истекло время подбора", "CDN контента — WARP", "служба подбора — напрямую", "Подключение к сессии не начиналось"} {
		if !strings.Contains(entry, s) {
			t.Errorf("missing %q", s)
		}
	}
	for _, s := range []string{"Links —", island, "private-", "hidden-token", "https://", "epicgames.com"} {
		if strings.Contains(entry, s) {
			t.Errorf("unexpected %q", s)
		}
	}
}

func TestFortniteIslandMode(t *testing.T) {
	s := defaultSettings()
	s.Connection.Enabled = true
	s.Connection.Epic = false
	var cv connectionView
	cv.load(s)
	if cv.epicRouting.Value != "auto" || cv.islands.Value {
		t.Fatal("new installations must keep automatic routing")
	}
	cv.islands.Value = true
	c, _, err := cv.draft()
	if err != nil || !c.EpicIslands || c.EpicAlways || c.Epic {
		t.Fatal("island mode not saved")
	}
	s.Connection = c
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var reloaded settings
	if err = json.Unmarshal(encoded, &reloaded); err != nil {
		t.Fatal(err)
	}
	cv.load(reloaded)
	if !cv.islands.Value || cv.epic.Value || !strings.Contains(newController(reloaded).report(nil), "острова и подбор сначала через подключение") {
		t.Fatal("island mode not restored or reported")
	}
	router := &connectionRouter{settings: c}
	broker := newWinDNSBroker(router, nil, nil)
	for _, name := range []string{
		"COOKED-content-live-cdn.epicgames.com.",
		"content-service.bfda.live.use1a.on.epicgames.com",
		"links-public-service-live.ol.epicgames.com",
		"fn-service-discovery-live-public.ogs.live.on.epicgames.com",
		"cosmo.fdeb.live.use1a.on.epicgames.com",
		"data-asset-directory-public-service-prod.ol.epicgames.com",
		"fortnite-storage-live.s3.amazonaws.com",
		"cdn-0001.qstv.on.epicgames.com",
		"cdn-0002.qstv.on.epicgames.com",
		"fortnite-matchmaking-public-service-live-eu.ol.epicgames.com",
		"fortnite-matchmaking-public-service-live-na-east.ol.epicgames.com",
	} {
		if !c.preferIslandTunnel(name) || broker.service(name) != "epic" || !vpn.MatchEpic(name, nil) {
			t.Errorf("missed %s", name)
		}
		for _, disable := range []func(*connectionSettings){
			func(x *connectionSettings) { x.Enabled = false },
			func(x *connectionSettings) { x.EpicIslands = false },
		} {
			off := c
			disable(&off)
			if off.preferIslandTunnel(name) {
				t.Fatal("disabled option selected a service")
			}
		}
	}
	for _, name := range []string{
		"",
		"192.0.2.3",
		"modules-cdn.eac-prod.on.epicgames.com",
		"accounts.epicgames.com",
		"ping-eu.ds.on.epicgames.com",
		"cooked-content-live-cdn.epicgames.com.invalid",
		"other.cooked-content-live-cdn.epicgames.com",
		"fortnite-matchmaking-public-service-live-eu.invalid.ol.epicgames.com",
	} {
		if c.preferIslandTunnel(name) || broker.service(name) != "" {
			t.Errorf("overbroad match %s", name)
		}
	}
	ip := netip.MustParseAddr("192.0.2.14")
	broker.leases.AddStatic("epic", []netip.Addr{ip}, time.Minute)
	for _, port := range []uint16{9001, 15032, 443} {
		if router.selectedUDP(netip.AddrPort{}, netip.AddrPortFrom(ip, port), port != 443) {
			t.Errorf("changed UDP policy on port %d", port)
		}
	}
	cv.epic.Value = true
	both, _, err := cv.draft()
	if err != nil || !both.Epic || both.EpicAlways || !both.preferIslandTunnel(vpn.IslandCDN) || both.preferIslandTunnel("accounts.epicgames.com") {
		t.Fatal("island preference coupled to automatic routing for other services")
	}
	cv.epicRouting.Value = "always"
	cv.islands.Value = false
	all, _, err := cv.draft()
	if err != nil || !all.EpicAlways || all.EpicIslands {
		t.Fatal("disabling the islands switch changed general Epic routing")
	}
}

func TestFortniteCreativeServiceLabelsAndNoWarpBadDrop(t *testing.T) {
	for host, want := range map[string]string{
		"cdn-0001.qstv.on.epicgames.com":                            fortniteCDN,
		"fortnite-storage-live.s3.amazonaws.com":                    fortniteCDN,
		"cosmo.fdeb.live.use1a.on.epicgames.com":                    fortniteContent,
		"data-asset-directory-public-service-prod.ol.epicgames.com": fortniteContent,
	} {
		if got := fortniteService(host); got != want {
			t.Fatalf("fortniteService(%q) = %q, want %q", host, got, want)
		}
	}
	cs := connectionSettings{Enabled: true, Protocol: "warp", EpicIslands: true}
	if !cs.preferIslandTunnel(vpn.IslandContent) {
		t.Fatal("preferIslandTunnel did not match IslandContent")
	}
	tr := &tcpRelay{connection: &connectionRouter{settings: cs}}
	tr.markWarpBad(vpn.IslandContent, "test")
	if !tr.warpBadRecently(vpn.IslandContent) {
		t.Fatal("markWarpBad did not record entry")
	}
	if tr.epicRouteFor(vpn.IslandContent, cs.preferIslandTunnel(vpn.IslandContent), false) != epicTunnel {
		t.Fatal("island host dropped by cooldown despite island preference")
	}
}

func TestFortniteMCPPolicy(t *testing.T) {
	cs := connectionSettings{Enabled: true, EpicIslands: true, Protocol: "warp"}
	for _, host := range []string{"mcp-gc.live.fngw.ol.epicgames.com", "fngw-mcp-gc-livefn.ol.epicgames.com"} {
		for _, general := range []bool{false, true} {
			cs.Epic = general
			b := newWinDNSBroker(&connectionRouter{settings: cs}, nil, nil)
			if !cs.preferMCPWarp(strings.ToUpper(host)+".") || cs.preferIslandTunnel(host) || b.service(host) != "epic" || !slices.Contains(cs.islandWarmup(), host) || fortniteService(host) != "общий шлюз MCP" {
				t.Errorf("wrong gateway preference for %s (general Epic %v)", host, general)
			}
		}
		for _, off := range []connectionSettings{
			{Enabled: true, EpicIslands: false, Protocol: "warp"},
			{Enabled: false, EpicIslands: true, Protocol: "warp"},
			{Enabled: true, EpicIslands: true, Protocol: "vless"},
			{Enabled: true, EpicIslands: true, Protocol: "wireguard"},
		} {
			b := newWinDNSBroker(&connectionRouter{settings: off}, nil, nil)
			if off.preferMCPWarp(host) || b.service(host) != "" || slices.Contains(off.islandWarmup(), host) {
				t.Errorf("unexpected preference for %s", host)
			}
		}
		for _, other := range []string{"", "x." + host, host + ".invalid", "accounts.epicgames.com", "ping-eu.ds.on.epicgames.com", vpn.IslandContent} {
			if cs.preferMCPWarp(other) {
				t.Errorf("overbroad MCP rule for %s", other)
			}
		}
	}
}
func TestFortniteMCPFallback(t *testing.T) {
	for i, host := range fortniteMCPHosts {
		tr := &tcpRelay{}
		if tr.epicRouteFor(host, false, false) != epicAuto || tr.epicRouteFor(host, false, true) != epicTunnel {
			t.Fatal("MCP preference changed the general default")
		}
		tr.markWarpBad(host, "test")
		for _, always := range []bool{false, true} {
			tr.always.Store(always)
			if tr.epicRouteFor(host, false, true) != epicDirect || tr.epicRouteFor(fortniteMCPHosts[1-i], false, true) != epicTunnel {
				t.Fatal("cooldown must affect only this name")
			}
		}
		tr.always.Store(false)
		tr.warpBad.Store(host, time.Now().Add(-10*time.Minute))
		if tr.epicRouteFor(host, false, true) != epicTunnel {
			t.Fatal("the gateway did not return to WARP")
		}
	}
}
func TestFortniteMCPStall(t *testing.T) {
	old := time.Now().Add(-12 * time.Second)
	c := &countConn{wrote: old}
	if cut, _ := c.tunnelStall(true); !cut {
		t.Fatal("no reply to MCP handshake")
	}
	if cut, _ := c.tunnelStall(false); cut {
		t.Fatal("changed policy for unrelated service")
	}
	c.n.Store(6)
	c.last = old.Add(-time.Second)
	if cut, waiting := c.tunnelStall(true); cut || !waiting {
		t.Fatal("healthy connection waiting for a later response must stay open")
	}
	c.left = 2
	if cut, _ := c.tunnelStall(true); !cut {
		t.Fatal("incomplete TLS record was missed")
	}
	c.last = time.Now()
	if cut, _ := c.tunnelStall(true); cut {
		t.Fatal("active record was interrupted")
	}
}
