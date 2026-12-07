package main

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/fakes"
	"github.com/YUNGSLXRD/fnport/windows/internal/geo"
	"github.com/YUNGSLXRD/fnport/windows/internal/qos"
	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
)

// The ISP check, as the router's fnport-check: does the home router keep the source port (STUN),
// does the ISP freeze game UDP after 25 packets (Epic's beacons in three cities), and if so,
// does the fake lift the freeze from this PC, with which TTL, which fake. About 15-40 probe
// sockets spaced out by 2 s: probing a lot gets the address punished.

const (
	checkGap      = 2 * time.Second
	checkCooldown = 3 * time.Minute
	checkMaxTTL   = 9 // from the PC: one hop more than from the router
)

type cityReplies struct {
	City  string
	Round qos.Round
	Fast  qos.Round // first round when a slower comparison was needed
}

// Compare only trials to this beacon. Keep conflicting rounds inconclusive.
func (c cityReplies) cutoff() int {
	n := c.Round.Cutoff()
	if len(c.Fast) > 0 && c.Fast.Cutoff() != n {
		return 0
	}
	return n
}

type ttlReplies struct {
	TTL     int
	Replies []int
}

type fakeScan struct {
	Fake        string
	Steps       []ttlReplies
	KillControl []int
}

type checkResult struct {
	// raw results, for the report
	Control        []cityReplies
	Scans          []fakeScan
	FakeControl    []int       // replies from the exact same beacon without the fake
	FakeCheck      *ttlReplies // no freeze: the fake at the current TTL
	FakeCity       string      // where the TTL was scanned
	WorksFrom      int
	Settings       settings // what the check ran with
	Adapter        string   // adapter selected at check time, not when copying the report
	AdapterWarning string
	Epic           []epicResult // Epic's HTTPS services without fnport's WARP
	EpicWarp       []epicResult // the same through WARP; nil when there was no tunnel
	Loss           int          // % of packets the line lost to the beacons without a freeze; 0 = none seen

	PortKept  string // "yes", "no", "unknown"
	Freeze    string // "yes", "no", "no_reply", "unclear"
	Fake      string // "works", "partial", "kills", "fails", "harmless", "unclear", "lower", ""
	TTL       int    // recommended
	FakeFile  string // recommended fake
	Summary   []string
	Recommend *settings // what "Apply" sets; nil = nothing to change
}

type checker struct {
	beacons  sync.Mutex // exclude the dashboard ping while measuring the same beacons
	mu       sync.Mutex
	running  bool
	lines    []string
	result   *checkResult
	finished time.Time
	tunnel   func() *warpTunnel // the running WARP tunnel, nil when there is none
	own      *warpTunnel        // one brought up for the check
}

func (k *checker) state() (bool, []string, *checkResult, time.Duration) {
	k.mu.Lock()
	defer k.mu.Unlock()
	wait := time.Duration(0)
	if !k.finished.IsZero() {
		wait = checkCooldown - time.Since(k.finished)
	}
	return k.running, append([]string(nil), k.lines...), k.result, wait
}

func (k *checker) say(format string, a ...any) {
	s := fmt.Sprintf(format, a...)
	k.mu.Lock()
	k.lines = append(k.lines, s)
	k.mu.Unlock()
	logf("проверка провайдера: %s", strings.TrimSpace(s))
}

// start runs a check in the background; false while one runs or right after one
func (k *checker) start(cur settings) bool {
	k.mu.Lock()
	if k.running || (!k.finished.IsZero() && time.Since(k.finished) < checkCooldown) {
		k.mu.Unlock()
		return false
	}
	k.running, k.lines, k.result = true, nil, nil
	k.mu.Unlock()
	changes.Add(1)
	go func() {
		r := k.run(cur)
		k.mu.Lock()
		k.running, k.result, k.finished = false, r, time.Now()
		k.mu.Unlock()
		changes.Add(1)
	}()
	return true
}

// Show whether a small count means the first N replies or gaps through a
// later request. Neither pattern identifies the device dropping packets.
func replyPattern(e qos.Echoes) string {
	got, last := qos.Got(e.Result()), e.Last()
	switch {
	case got == 0 || got == qos.Pkts:
		return ""
	case got == last:
		return fmt.Sprintf("только первые %d", got)
	default:
		return fmt.Sprintf("до №%d с пропусками", last)
	}
}

func fmtReplies(rs qos.Round) string {
	if len(rs) == 0 {
		return "нет измерения"
	}
	var p []string
	for i, r := range rs.Results() {
		e := rs[i]
		s := map[string]string{"pass": "проходит", "frozen": "заморозка", "limited": "мало ответов", "silent": "нет ответа"}[qos.Verdict(r)]
		if qos.IsShortTail(r) {
			s = "одинаковый обрыв"
		} else if qos.IsLossy(r) {
			s = "ответы с пропусками"
		}
		if pattern := replyPattern(e); pattern != "" {
			s += " (" + pattern + ")"
		}
		p = append(p, fmt.Sprintf("%d/%d %s", qos.Got(r), qos.Pkts, s))
	}
	return strings.Join(p, ", ")
}

func bothBeaconProbesPassed(rs []int) bool {
	return len(rs) == 2 && qos.Passed(rs[0]) && qos.Passed(rs[1])
}

// Compare two sockets in each condition on the same beacon. Few or mixed
// replies can also be a rate limit. They cannot justify changing the fake.
func beaconFakeVerdict(control, withFake []int) string {
	if !bothBeaconProbesPassed(control) || len(withFake) != 2 {
		return "unclear"
	}
	if qos.Count(withFake, "silent") == len(withFake) {
		return "kills"
	}
	if bothBeaconProbesPassed(withFake) {
		return "harmless"
	}
	return "unclear"
}

// An ambiguous baseline (e.g. 12 and 25) also needs the slow repeat.
// Keep the existing fake/TTL scan budget and never retry a retry.
func retryBeacon(rs []int, baseline bool) bool {
	if len(rs) != 2 {
		return false
	}
	if qos.IsShortTail(rs[0]) || qos.IsShortTail(rs[1]) {
		return baseline
	}
	decisive := qos.Count(rs, "pass") + qos.Count(rs, "frozen")
	return decisive == 0 || baseline && decisive == 1 && qos.Count(rs, "frozen") == 1
}

// Do not declare a clean path if an apparent cutoff disappeared on fresh
// ports, or if an answering beacon went silent during the slower round.
func baselineUnclear(rs, fast []int) bool {
	if len(rs) != 2 || qos.Count(rs, "limited") > 0 {
		return true
	}
	switch qos.Count(rs, "silent") {
	case 1:
		return true
	case 2:
		return qos.Count(fast, "silent") < len(fast)
	}
	return qos.Count(fast, "frozen") > 0 && qos.Count(rs, "frozen") == 0
}

// A lone apparent cutoff paired with silence or a low count is insufficient
// evidence to start a TTL scan. A different beacon may still be conclusive.
func baselineFreezes(rs []int) int {
	if len(rs) != 2 || qos.Count(rs, "limited")+qos.Count(rs, "silent") != 0 {
		return 0
	}
	return qos.Count(rs, "frozen")
}

// A freeze can be measured in one city. A clean verdict needs replies
// from every tested city, otherwise a single working beacon could change
// the recommended TTL for a destination that never answered.
func beaconBaseline(controls []cityReplies) (string, int) {
	best, worst, frozen := -1, -1, 0
	unclear, silent := false, false
	for i, c := range controls {
		rs := c.Round.Results()
		if f := baselineFreezes(rs); f > frozen {
			frozen, worst = f, i
		}
		if baselineUnclear(rs, c.Fast.Results()) || c.Fast.Cutoff() >= qos.PassMin {
			unclear = true
		}
		if len(rs) == 2 && qos.Count(rs, "silent") == 2 {
			silent = true
			continue
		}
		if best < 0 || (!bothBeaconProbesPassed(controls[best].Round.Results()) && bothBeaconProbesPassed(rs)) {
			best = i
		}
	}
	switch {
	case frozen > 0:
		return "yes", worst
	case best < 0 && !unclear:
		return "no_reply", -1
	case unclear || silent:
		return "unclear", -1
	default:
		return "no", best
	}
}

// Return the round used for decisions and, on a retry, the original round.
func (k *checker) probe(host netip.Addr, fake []byte, ttl int) (qos.Round, qos.Round) {
	var fast qos.Round
	time.Sleep(checkGap)
	rs, err := qos.Probe(host, 2, fake, ttl)
	if err == nil && retryBeacon(rs.Results(), fake == nil) {
		k.say("  %s (%s, повторяю медленнее)", geo.CityRU(host), fmtReplies(rs))
		time.Sleep(checkGap)
		fast = rs
		rs, err = qos.ProbeSlow(host, 2, fake, ttl)
	}
	if err != nil {
		k.say("  ошибка сокета: %s", maskAddresses(err.Error()))
		return nil, fast
	}
	changes.Add(1)
	return rs, fast
}

// warpForCheck: the tunnel fnport runs, or, with WARP set up and fnport off, one brought up for
// the check (closed when the check ends); nil without WARP
func (k *checker) warpForCheck(cur settings) *warpTunnel {
	warpConfigured := (cur.Connection.Enabled && cur.Connection.Protocol == "warp") || cur.Warp.Enabled
	if !warpConfigured || !cur.Warp.ready() {
		return nil
	}
	if k.tunnel != nil {
		if w := k.tunnel(); w != nil {
			return w
		}
	}
	k.say("WARP: поднимаю туннель для проверки…")
	w, err := startWarp(cur.Warp.withFake(cur))
	if err != nil {
		k.say("  WARP не подключился: %v", err)
		return nil
	}
	k.mu.Lock()
	k.own = w
	k.mu.Unlock()
	return w
}

func (k *checker) run(cur settings) *checkResult {
	defer func() {
		k.mu.Lock()
		w := k.own
		k.own = nil
		k.mu.Unlock()
		if w != nil {
			w.close()
		}
	}()
	r := &checkResult{PortKept: "unknown", Settings: cur}
	info, err := usePhysical(cur.Adapter)
	if err != nil {
		r.AdapterWarning = "Не удалось определить адаптер для проверки. Маршрут до Epic неизвестен."
	} else {
		r.Adapter = maskAddresses(info.Alias)
		if info.Tunnel {
			r.AdapterWarning = "Выбранный адаптер похож на VPN. Проверка не показывает, как Epic работает без него."
		}
	}
	if r.AdapterWarning != "" {
		k.say("%s", r.AdapterWarning)
	}

	k.say("Сохраняет ли роутер исходящий порт…")
	r.PortKept = checkPortKept(k)
	r.Epic, r.EpicWarp = checkEpic(k, k.warpForCheck(cur), r.epicPath())

	k.beacons.Lock()
	defer k.beacons.Unlock()
	bs := resolveBeacons()
	if len(bs) == 0 {
		r.Freeze = "no_reply"
		return finish(r, cur)
	}
	k.say("Проверка маяков Epic. По две пробы без фейка для каждого города")
	for _, b := range bs {
		round, fast := k.probe(b, nil, 0)
		k.say("  %s: %s", geo.CityRU(b), fmtReplies(round))
		control := cityReplies{City: geo.CityRU(b), Round: round, Fast: fast}
		r.Control = append(r.Control, control)
		rs := round.Results()
		for _, x := range rs {
			if qos.IsLossy(x) {
				r.Loss = max(r.Loss, (qos.Pkts-qos.Got(x))*100/qos.Pkts)
			}
		}
	}
	verdict, beacon := beaconBaseline(r.Control)
	r.Freeze = verdict
	if beacon < 0 {
		return finish(r, cur)
	}
	host := bs[beacon]
	all := availableFakes(fakesDir(), cur.Fake)
	fakeData := func(name string) []byte {
		for _, f := range all {
			if f.Name == name {
				return f.Data
			}
		}
		return nil
	}
	if r.Freeze == "no" {
		// nothing freezes on the beacons: only make sure the fake at the current TTL does not kill
		// flows. With the fake off, the default one: game servers may freeze all the same, and
		// a fake that does no harm is better on
		name := cur.Fake
		if fakeData(name) == nil {
			name = fakes.Default()
		}
		if d := fakeData(name); d != nil {
			r.FakeFile = name
			k.say("Заморозки нет. Не ломает ли фейк %s соединения (TTL %d):", fakes.Label(name), cur.FakeTTL)
			r.FakeControl = r.Control[beacon].Round.Results()
			r.FakeCity = r.Control[beacon].City
			round, _ := k.probe(host, d, cur.FakeTTL)
			k.say("  %s: %s", r.FakeCity, fmtReplies(round))
			rs := round.Results()
			r.FakeCheck = &ttlReplies{cur.FakeTTL, rs}
			r.Fake = beaconFakeVerdict(r.FakeControl, rs)
			if r.Fake == "kills" {
				// the fake reaches the DPI and kills the flow there: lower, it may still pass the
				// point that lifts the freeze of game servers (seen at Dom.ru: TTL 4 by day, then
				// 4 killing at night while 3 had worked)
				scan := fakeScan{Fake: name}
				for t := cur.FakeTTL - 1; t >= 1; t-- {
					k.say("  ниже, TTL %d:", t)
					round, _ := k.probe(host, d, t)
					k.say("  %s: %s", r.FakeCity, fmtReplies(round))
					rs := round.Results()
					scan.Steps = append(scan.Steps, ttlReplies{t, rs})
					switch beaconFakeVerdict(r.FakeControl, rs) {
					case "harmless":
						more, _ := k.probe(host, d, t)
						k.say("  подтверждение TTL %d: %s", t, fmtReplies(more))
						all := append(append([]int(nil), rs...), more.Results()...)
						scan.Steps[len(scan.Steps)-1].Replies = all
						if fullCheckTTL(all) {
							r.Fake, r.TTL = "lower", t
						} else {
							r.Fake = "unclear"
						}
					case "unclear":
						r.Fake = "unclear"
					}
					if r.Fake == "lower" {
						break
					}
				}
				r.Scans = append(r.Scans, scan)
			}
		}
		return finish(r, cur)
	}
	r.FakeCity = r.Control[beacon].City

	// the fake in use first (or the default), then up to two spares on a shorter TTL range
	order := []string{cur.Fake}
	if cur.Fake == "" || fakeData(cur.Fake) == nil {
		order = []string{fakes.Default()}
	}
	for _, f := range all {
		if f.Name != order[0] && len(order) < 3 {
			order = append(order, f.Name)
		}
	}
	// every fake gets its turn: a name the DPI kills a flow for may be one it lets another pass with
	first := ""
	for i, name := range order {
		d := fakeData(name)
		if d == nil {
			continue
		}
		lo, hi := 2, checkMaxTTL
		if i > 0 {
			hi = 6
		}
		k.say("Фейк %s: подбор TTL %d–%d на маяке %s", fakes.Label(name), lo, hi, geo.CityRU(host))
		scan := fakeScan{Fake: name}
		verdict, works, rec := k.scanTTL(host, d, lo, hi, cur.FakeTTL, name == cur.Fake, &scan)
		r.Scans = append(r.Scans, scan)
		if verdict == "works" {
			r.Fake, r.FakeFile, r.WorksFrom, r.TTL = verdict, name, works, rec
			k.say("  две полные серии прошли при TTL %d; рекомендуемый TTL %d. Настройки изменятся только после применения", works, rec)
			break
		}
		k.say("  %s", map[string]string{"kills": "ответы с фейком пропали, контрольные пробы отвечают", "fails": "проходящих проб не найдено", "partial": "часть проб прошла; менять TTL по смешанным ответам не предлагаю", "unclear": "недостаточно данных для вывода"}[verdict])
		// none works: what the fake in use does decides (one that kills flows is to be switched off)
		if first == "" {
			first = verdict
			r.Fake, r.FakeFile = verdict, name
		}
		if verdict == "partial" && name == cur.Fake {
			break
		}
	}
	return finish(r, cur)
}

// Each change is based on two complete rounds. The current active TTL is
// tested first and retained on mixed passing/frozen replies.
func (k *checker) scanTTL(host netip.Addr, fake []byte, lo, hi, current int, preserve bool, scan *fakeScan) (string, int, int) {
	return selectCheckTTL(lo, hi, current, preserve, scan, func(ttl int) []int {
		if ttl == 0 {
			rs, _ := k.probe(host, nil, 0)
			k.say("  контроль без фейка после тишины: %s", fmtReplies(rs))
			return rs.Results()
		}
		rs, _ := k.probe(host, fake, ttl)
		k.say("  TTL %d: %s", ttl, fmtReplies(rs))
		return rs.Results()
	})
}

// checkPortKept: two random ports ask STUN servers which port the outside sees. A server whose
// name resolves to a fakeip goes through the router's VPN and does not count.
func checkPortKept(k *checker) string {
	servers := []struct {
		label, name string
		port        uint16
	}{{"sipnet.ru", "stun.sipnet.ru", 3478}, {"Google", "stun.l.google.com", 19302},
		{"Google 2", "stun1.l.google.com", 19302}, {"Cloudflare", "stun.cloudflare.com", 3478}}
	kept, changed := 0, 0
	var ext netip.Addr
	for _, sv := range servers {
		if kept+changed >= 4 {
			break // enough answers; the rest of the list is for when some do not reply
		}
		ips := resolveName(sv.name)
		if len(ips) == 0 || geo.IsFakeIP(ips[0]) {
			continue
		}
		for i := 0; i < 2; i++ {
			c, err := wnet.ListenUDP(20000+rand.IntN(40000), true)
			if err != nil {
				continue
			}
			local := c.LocalAddr().(*net.UDPAddr).Port
			m, err := qos.STUNQuery(c, netip.AddrPortFrom(ips[0], sv.port))
			c.Close()
			if err != nil {
				break
			}
			// the first answer's address is the direct one; others may come through a VPN
			if !ext.IsValid() {
				ext = m.Addr()
			}
			if m.Addr() != ext {
				continue
			}
			if int(m.Port()) == local {
				kept++
			} else {
				changed++
			}
		}
	}
	switch {
	case kept > 0 && changed == 0:
		k.say("  да, порт сохраняется")
		return "yes"
	case changed > 0:
		k.say("  нет: роутер меняет порт (%d из %d)", changed, kept+changed)
		return "no"
	}
	k.say("  не удалось узнать: STUN-серверы не ответили")
	return "unknown"
}

func (r *checkResult) epicPath() string {
	if r.AdapterWarning != "" {
		return "без встроенного WARP"
	}
	return "напрямую"
}

// finish writes the summary and what "Apply" would set. A changed port alone decides nothing:
// the fake goes out of the same socket as the game, so it still lifts the freeze if the check saw
// it do so from this PC, through every router and the ISP's NAT on the way
func finish(r *checkResult, cur settings) *checkResult {
	add := func(s string) { r.Summary = append(r.Summary, s) }
	rec := cur
	defer func() {
		if r.AdapterWarning != "" {
			add(r.AdapterWarning)
		}
		if blocked := epicBlocked(r.Epic); len(blocked) > 0 {
			add(fmt.Sprintf("Сервисы Epic %s не открываются (%s). Это может мешать входу или загрузке обновления.", r.epicPath(), strings.Join(blocked, ", ")))
		} else if len(r.Epic) > 0 {
			add("Сервисы Epic " + r.epicPath() + " открываются.")
		}
		if r.AdapterWarning == "" {
			if v := warpVerdict(r.Epic, r.EpicWarp); v != "" {
				add(v)
			}
		} else if len(r.EpicWarp) > 0 {
			if blocked := epicBlocked(r.EpicWarp); len(blocked) > 0 {
				add("Через встроенный WARP не открываются " + strings.Join(blocked, ", ") + ".")
			} else {
				add("Через встроенный WARP сервисы Epic открываются.")
			}
		}
		if rec.Fake != cur.Fake || rec.FakeTTL != cur.FakeTTL {
			r.Recommend = &rec
		} else if helpless := r.PortKept == "no" && r.Freeze == "yes" && (r.Fake == "fails" || r.Fake == "kills"); !helpless &&
			(r.Freeze == "yes" || r.Freeze == "no") {
			// users looked for "Apply" when there was nothing to apply
			add("Проверка не предложила менять фейк и TTL. Следующий шаг: включите fnport и попробуйте найти матч.")
		}
	}()
	for _, c := range r.Control {
		if r.Freeze == "unclear" && len(c.Round) == 2 && c.Round[0] == 0 && c.Round[1] == 0 {
			add(fmt.Sprintf("Маяк %s не ответил ни на одну из двух итоговых проб.", c.City))
		}
		if n := c.cutoff(); n != 0 {
			add(fmt.Sprintf("Маяк %s в нескольких пробах ответил только на первые %d пакетов из %d.", c.City, n, qos.Pkts))
		}
	}
	if r.Loss > 0 {
		// seen at SkyNet over Wi-Fi: 23 of 30 everywhere, with and without the fake, at any TTL
		add(fmt.Sprintf("В пробах маяка пропущено до %d%% ответов, в том числе были ответы после 25-го пакета. "+
			"Если ПК на Wi-Fi, попробуйте кабель.", r.Loss))
	}
	port := func() {
		switch {
		case r.PortKept == "yes":
			add("Роутер сохраняет порт: fnport на ПК подбирает порты сам.")
		case r.PortKept != "no":
		case r.Freeze == "no":
			add("Роутер или провайдер меняет порт, но заморозки на маяках нет — пока это не мешает.")
		case r.Freeze == "yes" && r.Fake == "works":
			add("Роутер или провайдер меняет порт. В проверенных пробах с фейком ответы проходят, но вход в матч нужно проверить отдельно.")
		case r.Freeze == "yes" && r.Fake == "partial":
			add("Роутер или провайдер меняет порт. Смешанных ответов маяка недостаточно, чтобы подтвердить обход с ПК без подбора портов.")
		case r.Freeze == "yes":
			add("Роутер или провайдер меняет порт, а фейк не помогает: с ПК fnport мало что сделает. Если порт меняет " +
				"ваш роутер — fnport на роутере с OpenWrt; если провайдер («серый» IP) — белый IP, но это обычно платная услуга.")
		default:
			add("Роутер или провайдер меняет порт: поможет ли fnport на ПК, покажет проверка заморозки.")
		}
	}
	switch r.Freeze {
	case "no_reply":
		add("Маяки Epic не ответили: проверить заморозку не удалось.")
	case "unclear":
		add("Ответов маяков недостаточно для вывода. Настройки остаются прежними. Повторите проверку позже.")
	case "no":
		// seen in a club: beacons 30/30, a game server in the same city froze two ports of four
		add("На маяках Epic заморозки сейчас нет. Подключение к игровому серверу проверяется при входе в матч.")
		if r.FakeCheck != nil {
			add(fmt.Sprintf("%s, ответы из 30: без фейка %s; с %s при TTL %d: %s.", r.FakeCity,
				joinReplies(r.FakeControl), fakes.Label(r.FakeFile), r.FakeCheck.TTL, joinReplies(r.FakeCheck.Replies)))
		}
		switch {
		case r.Fake == "lower":
			add(fmt.Sprintf("Фейк %s с TTL %d убивает соединения, с TTL %d — нет: «Применить» поставит TTL %d.",
				fakes.Label(r.FakeFile), cur.FakeTTL, r.TTL, r.TTL))
			rec.Fake, rec.FakeTTL = r.FakeFile, r.TTL
		case r.Fake == "unclear":
			add("Сравнение фейка на этом маяке не дало уверенного результата.")
		case r.Fake == "kills" && cur.Fake != "":
			add("Фейк здесь убивает соединения при любом TTL — лучше его выключить.")
			rec.Fake = ""
		case r.Fake == "harmless" && cur.Fake == "":
			add(fmt.Sprintf("Фейк выключен, а соединения он не ломает: «Применить» включит %s.", fakes.Label(r.FakeFile)))
			rec.Fake = r.FakeFile
		}
	case "yes":
		add("В пробах маяка Epic ответы прекращались. По этой проверке нельзя установить, где именно.")
		switch r.Fake {
		case "works":
			add(fmt.Sprintf("При TTL %d с фейком %s прошли две полные серии проб. Это рекомендация для маяка, не гарантия входа в матч.", r.TTL, fakes.Label(r.FakeFile)))
			rec.Fake, rec.FakeTTL = r.FakeFile, r.TTL
		case "partial":
			add("С фейком часть проб прошла, но ответы смешанные. Это не подтверждает надежное снятие заморозки. Фейк и текущий TTL сохраняются, во время игры fnport продолжит подбирать порты.")
		case "unclear":
			add("Данных недостаточно для рекомендации другого фейка или TTL. Текущие настройки сохраняются.")
		case "kills":
			add("С проверенным фейком ответы пропали, а контрольные пробы отвечают. Можно применить отключение фейка и оставить подбор портов.")
			rec.Fake = ""
		default:
			add("Подтвержденной рекомендации другого фейка или TTL нет. Текущие настройки сохраняются, подбор портов продолжит работать.")
		}
	}
	port()
	return r
}
