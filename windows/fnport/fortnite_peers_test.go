package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFortnitePeerIntervals(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 1, 0, 0, time.FixedZone("MSK", 3*60*60))
	log := "\ufeff[2026.12.06-20.59.29:999][111]LogNet: Browse: 192.0.2.1:9099\r\n" +
		"[2026.12.06-20.59.30:000][111]LogNet: Browse: unreal://192.0.2.1:9055?token=PrivateValue\r\n" +
		"[2026.12.06-20.59.44:000][111]LogNet: RemoteAddr: 192.0.2.1:9055\r\n" +
		gameSummary("2026.12.06-20.59.50:000", "Test - Arena - 20s\nJoin Session - 6s - Success:\nTravel To Session - 1ms - Success:") +
		"[2026.12.06-21.00.01:000][  1]LogNet: RemoteAddr: 192.0.2.2:7701, ServerAddress=192.0.2.2:15055, LocalAddr: 192.0.2.2:7777\r\n" +
		gameSummary("2026.12.06-21.00.05:000", "Second - 1m 5s\nJoin Session - 1s - Failed:") +
		"[2026.12.06-21.00.05:001][215]LogNet: RemoteAddr: 192.0.2.3:9004\n"
	got := parseFortniteAttempts([]byte(log), now)
	if len(got) != 2 || !got[0].from.Equal(got[0].at.Add(-20*time.Second)) ||
		!got[1].from.Equal(got[0].at.Add(time.Millisecond)) || got[1].at.Hour() != 0 {
		t.Fatal("bad attempt boundaries or timezone")
	}
	if !slices.Equal(got[0].peers, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:9055")}) ||
		!slices.Equal(got[1].peers, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:7701"), netip.MustParseAddrPort("192.0.2.2:15055")}) {
		t.Fatal("endpoints mixed across attempts or fields")
	}
}

func TestFortnitePeerFiltering(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	const stamp = "[2026.12.06-21.00.01:000][222]"
	var b strings.Builder
	for _, line := range []string{
		"LogHttp: RemoteAddr: 192.0.2.3:9011",
		"LogOnlineSession: GET https://example.test/?RemoteAddr=192.0.2.5:9055",
		"LogNet: LocalAddr: 192.0.2.3:9012, https://192.0.2.3:9013/",
		"LogNet: RemoteAddr: 127.0.0.1:9054, HostAddress=192.168.2.3:9043",
		"LogNet: ServerAddr: 192.0.2.1:22222, RemoteAddr: 192.0.2.1:65536",
		"LogNet: RemoteAddr: 192.0.2.1:0, RemoteAddr: 999.1.1.1:9001",
		"LogNet: RemoteAddr: 198.18.0.1:9011, RemoteAddr: 169.254.1.1:9011",
	} {
		b.WriteString(stamp + line + "\n")
	}
	summary := gameSummary("2026.12.06-21.00.05:000", "Test - 10s\nJoin Session - 1s - Failed:")
	got := parseFortniteAttempts([]byte(b.String()+summary), now)
	if len(got) != 1 || len(got[0].peers) != 0 || !strings.Contains(fortniteSnapshot{}.withFortniteAttempts("", got), "нет распознанной пары") {
		t.Fatal("unrelated address or heartbeat treated as game server")
	}
	for i := 0; i < fortnitePeerLimit+1; i++ {
		fmt.Fprintf(&b, "%sLogBeacon: Connecting to 192.0.2.3:%d\n", stamp, 9000+i)
	}
	got = parseFortniteAttempts([]byte(b.String()+summary), now)
	if len(got) != 1 || len(got[0].peers) != fortnitePeerLimit || !got[0].morePeers {
		t.Fatal("endpoint limit not enforced")
	}
	got = parseFortniteAttempts([]byte(b.String()+gameSummary("2026.12.06-21.00.05:000", "Join Session - 9s - Failed:")), now)
	if len(got) != 1 || !got[0].from.IsZero() || len(got[0].peers) > 0 {
		t.Fatal("stage duration mistaken for whole attempt")
	}
}

func TestFortniteUDPComparison(t *testing.T) {
	at := time.Date(2026, 12, 6, 21, 0, 5, 0, time.UTC)
	a := fortniteAttempt{from: at.Add(-time.Minute), at: at, failed: "подключение к сессии"}
	game := netip.MustParseAddrPort("192.0.2.1:9055")
	other := netip.MustParseAddrPort("192.0.2.1:7701")
	diffIP := netip.MustParseAddrPort("192.0.2.2:9055")
	diffPort := netip.MustParseAddrPort("192.0.2.1:9056")
	outside := netip.MustParseAddrPort("203.0.113.3:7701")
	a.peers = []netip.AddrPort{game, other, diffIP, diffPort, outside}
	cfg := &config{routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, gameRanges: [][2]uint16{{9055, 9123}}}
	c := newController(defaultSettings())
	c.st, c.since, c.cfg = stateOn, a.from, cfg
	c.eng = &engine{cfg: cfg, flows: make(map[flowKey]*uflow)}
	c.history = []flowInfo{
		{Server: game, Started: a.from, Last: a.at, GamePort: 9056, Port: 7701},
		{Server: diffIP, Started: a.from.Add(-time.Minute), Last: a.from.Add(-time.Millisecond)},
		{Server: diffPort, Started: a.at.Add(time.Millisecond), Last: a.at.Add(time.Second)},
	}
	key := flowKey{dst: other, cport: 9055}
	c.eng.flows[key] = &uflow{key: key, started: a.from, last: a.at}
	snap := c.fortniteSnapshot()
	delete(c.eng.flows, key)
	c.history = nil
	c.st = stateOff
	report := snap.withFortniteAttempts("base\n", []fortniteAttempt{a})
	for _, want := range []string{"порт 9055 — IP и порт совпали", "порт 7701 — fnport видел UDP без игровой обработки, порт вне игровых диапазонов", "порт 9055 — в доступных записях fnport совпадения нет", "порт 9056 — в доступных записях fnport совпадения нет", "порт вне игровых диапазонов, адрес вне сетей игровой обработки"} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(report, "192.0.") || strings.Contains(report, "203.0.") || strings.Count(report, "fnport отнёс UDP к игре") != 1 {
		t.Fatal("IP exposed or false match from local port, other address or previous attempt")
	}
}

func TestFortniteComparisonUncertain(t *testing.T) {
	at := time.Date(2026, 12, 6, 21, 0, 5, 0, time.UTC)
	a := fortniteAttempt{from: at.Add(-time.Minute), at: at}
	dst := netip.MustParseAddrPort("192.0.2.1:9055")
	s := fortniteSnapshot{cfg: &config{}, since: a.from.Add(time.Second)}
	if got := s.compare(a, dst); !strings.Contains(got, "не подтверждена") || strings.Contains(got, "вне") {
		t.Fatal(got)
	}
	s.since = a.from
	s.cfg.passthrough = true
	if got := s.compare(a, dst); !strings.Contains(got, "пропуск через адаптер") {
		t.Fatal(got)
	}
	s.flows = map[netip.AddrPort][]fortniteObservation{dst: {{a.from.Add(-time.Second), a.at.Add(time.Second), true}}}
	if got := s.compare(a, dst); !strings.Contains(got, "активность во время входа не подтверждена") {
		t.Fatal(got)
	}
	s.flows[dst] = append(s.flows[dst], fortniteObservation{at.Add(500 * time.Microsecond), at.Add(time.Second), true})
	if got := s.compare(a, dst); !strings.Contains(got, "совпали") {
		t.Fatal(got)
	}
}
