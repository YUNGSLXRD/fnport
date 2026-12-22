package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/fakes"
	"github.com/YUNGSLXRD/fnport/windows/internal/geo"
	"github.com/YUNGSLXRD/fnport/windows/internal/qos"
	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
)

// The report for a GitHub issue, as the router's ISP check makes it: the check's results, the
// settings and the counters, and the recent log with addresses masked.

const issueURL = "https://github.com/YUNGSLXRD/fnport/issues/new?template=provider-report.yml&setup=%D0%9F%D1%80%D0%BE%D0%B3%D1%80%D0%B0%D0%BC%D0%BC%D0%B0%20fnport%20%D0%B4%D0%BB%D1%8F%20Windows"

// winVersion: "Windows 10.0.22631" (set by main_windows.go)
var winVersion = func() string { return "" }

var ipRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)

var ipv6Candidate = regexp.MustCompile(`[0-9A-Fa-f:.]+(?:%[0-9A-Za-z_.-]+)?`)

func maskAddresses(line string) string {
	line = ipv6Candidate.ReplaceAllStringFunc(line, func(s string) string {
		if !strings.Contains(s, ":") {
			return s
		}
		candidate := strings.TrimRight(s, ".")
		if a, err := netip.ParseAddr(candidate); err == nil && a.Is6() {
			return "x:x" + s[len(candidate):]
		}
		return s
	})
	return ipRe.ReplaceAllStringFunc(line, func(s string) string {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return "x.x.x.x"
		}
		if r := geo.CloudOf(a); r.Provider != "" {
			return "[" + r.Label() + "]"
		}
		return "x.x.x.x"
	})
}

func joinReplies(rs []int) string {
	if len(rs) == 0 {
		return "нет измерения"
	}
	var p []string
	for _, r := range rs {
		s := fmt.Sprint(qos.Got(r))
		if qos.IsShortTail(r) {
			s += " (одинаковый обрыв)"
		} else if qos.IsLossy(r) {
			s += " (потери)"
		}
		p = append(p, s)
	}
	return strings.Join(p, ", ")
}

func reportRound(round qos.Round) string {
	out := joinReplies(round.Results())
	var patterns []string
	for i, e := range round {
		if pat := replyPattern(e); pat != "" {
			patterns = append(patterns, fmt.Sprintf("проба %d — %s", i+1, pat))
		}
	}
	if len(patterns) > 0 {
		out += " (" + strings.Join(patterns, ", ") + ")"
	}
	return out
}

func (c *controller) report(r *checkResult) string {
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "**%s**: %s\n", k, v) }
	head := "**fnport для Windows** " + version
	if v := winVersion(); v != "" {
		head += ", " + v
	}
	b.WriteString(head + "\n")
	line("Провайдер, город, тип подключения", "<впишите>")
	s := c.settings()
	if r != nil {
		r.writeChecks(line)
	} else {
		line("Проверка провайдера", "нет завершённой проверки")
	}
	if s.Connection.Enabled || s.Warp.Enabled {
		proto := s.Connection.Protocol
		if !s.Connection.Enabled {
			proto = "warp"
		}
		if proto == "warp" {
			st := maskAddresses(c.warpStatus(true))
			if st == "" {
				st = "включён в настройках, fnport сейчас выключен"
			}
			line("Подключение при копировании (WARP)", st)
		} else {
			st := maskAddresses(c.connectionStatus())
			if st == "" || st == "Подключение выключено." {
				st = "включено в настройках, fnport сейчас выключен"
			}
			line("Подключение при копировании ("+vpn.ProtocolLabel(proto)+")", st)
		}
	}
	if s.Connection.Enabled && s.Connection.Epic {
		mode := "автоматически"
		if s.Connection.EpicAlways {
			mode = "все сервисы через подключение"
		}
		line("Режим сервисов Epic при копировании", mode)
	}
	if s.Connection.Enabled && s.Connection.EpicIslands {
		line("Творческие карты", "острова и подбор сначала через подключение")
	}
	if s.Connection.gameUDPEnabled() {
		line("Игровой трафик через VPN", "включён ("+vpn.ProtocolLabel(s.Connection.Protocol)+")")
	}
	phase, status := "в настройках", "выключен"
	st, why := c.state()
	switch {
	case st == stateOn:
		phase, status = "в работе", "включён"
	case st == stateStarting:
		status = "включается"
	case why != "":
		status = "не удалось включить"
	}
	line("fnport при копировании отчёта", status)
	line("Фейк и TTL сейчас ("+phase+")", c.fakeLabel())
	c.writeGameTraffic(&b)

	var recent []string
	for _, l := range logLines() {
		if !strings.Contains(l, "проверка провайдера:") {
			recent = append(recent, maskAddresses(l))
		}
	}
	if len(recent) > 40 {
		recent = recent[len(recent)-40:]
	}
	b.WriteString("\n<details><summary>Последние события (адреса скрыты)</summary>\n\n```\n")
	b.WriteString(strings.Join(recent, "\n"))
	b.WriteString("\n```\n</details>\n")
	return b.String()
}

// Uses typed counters, remote ports and cloud labels. Keep raw log lines out of this section.
func (c *controller) writeGameTraffic(b *strings.Builder) {
	line := func(k, v string) { fmt.Fprintf(b, "**%s** — %s\n", k, v) }
	t := c.totals()
	line("За этот запуск", fmt.Sprintf("игровых соединений %d, без годного порта %d, замёрзло %d, переведено на новый порт %d, "+
		"%d из %d проверенных портов прошли", t.GameFlows, t.NoGood, t.Frozen, t.Remaps, t.Good, t.Tested))

	// Unlike the probe totals, these are actual game flows. Show both
	// directions across remaps without including the player's IP or port.
	flows := c.flows()
	if len(flows) == 0 && t.GameFlows == 0 {
		line("Игровой трафик", "fnport пока не увидел игровых соединений.")
	} else if len(flows) > 0 {
		b.WriteString("\n<details><summary>Последние игровые соединения (пакеты за все смены порта)</summary>\n\n```\n")
		for _, f := range flows[:min(8, len(flows))] {
			kind := "управление"
			if f.Match {
				kind = "матч"
			}
			fmt.Fprintf(b, "%s %s, порт сервера %d, отправок %d, ответов %d, смен порта %d · %s\n",
				f.Started.Format("15:04:05"), kind, f.Server.Port(), f.Out, f.In, f.Remaps, geo.CloudOf(f.Server.Addr()).Label())
			if q := f.Initial; q.packets > 0 {
				fmt.Fprintf(b, "  До первой отправки %d мс, в очереди %d, не поместилось %d\n", q.wait.Milliseconds(), q.packets, q.dropped)
			}
		}
		b.WriteString("```\n</details>\n")
	}
}

func (r *checkResult) writeChecks(line func(string, string)) {
	s := r.Settings
	if r.Adapter != "" {
		line("Сетевой адаптер при проверке", r.Adapter)
	}
	if r.AdapterWarning != "" {
		line("Маршрут проверки", r.AdapterWarning)
	}
	line("Роутер сохраняет порт", map[string]string{"yes": "да", "no": "нет, меняет", "unknown": "не удалось узнать"}[r.PortKept])
	if len(r.Epic) > 0 {
		var ep []string
		for _, e := range r.Epic {
			ep = append(ep, e.Label+": "+epicStateRU(e))
		}
		line("Сервисы Epic "+r.epicPath(), strings.Join(ep, "; "))
	}
	if len(r.EpicWarp) > 0 {
		var ep []string
		for _, e := range r.EpicWarp {
			ep = append(ep, e.Label+": "+epicStateRU(e))
		}
		line("Сервисы Epic через WARP", strings.Join(ep, "; "))
	}
	var ctl []string
	for _, c := range r.Control {
		detail := reportRound(c.Round)
		if len(c.Fast) > 0 {
			detail = reportRound(c.Fast) + " → медленный повтор " + detail
		}
		if n := c.cutoff(); n != 0 {
			detail += fmt.Sprintf(" (повторная остановка после №%d)", n)
		}
		ctl = append(ctl, c.City+" "+detail)
	}
	line("Без фейка (ответов из 30)", strings.Join(ctl, "; "))
	for i, sc := range r.Scans {
		var st []string
		for _, t := range sc.Steps {
			st = append(st, fmt.Sprintf("TTL %d: %s", t.TTL, joinReplies(t.Replies)))
		}
		k := "С фейком " + fakes.Label(sc.Fake)
		if i > 0 {
			k = "Запасной фейк " + fakes.Label(sc.Fake)
		}
		line(k+" ("+r.FakeCity+")", strings.Join(st, "; "))
		if len(sc.KillControl) > 0 {
			line("Контроль после тишины с фейком", joinReplies(sc.KillControl))
		}
	}
	if r.FakeCheck != nil {
		line("Сравнение на одном маяке", fmt.Sprintf("%s: без фейка %s; с %s при TTL %d: %s (ответов из 30)", r.FakeCity, joinReplies(r.FakeControl), fakes.Label(r.FakeFile), r.FakeCheck.TTL, joinReplies(r.FakeCheck.Replies)))
	}
	res := map[string]string{"yes": "в пробах маяка ответы прекращались", "no": "на маяках заморозки нет", "no_reply": "маяки не ответили", "unclear": "неясно"}[r.Freeze]
	if f := map[string]string{"works": "две полные серии с фейком прошли", "kills": "фейк убивает соединения", "fails": "фейк не помогает",
		"partial": "смешанные ответы с фейком, без рекомендации менять TTL", "unclear": "влияние фейка на маяк неясно", "harmless": "маяк отвечает с фейком", "lower": "при текущем TTL ответы пропали, меньший прошел две серии"}[r.Fake]; f != "" {
		res += ", " + f
	}
	switch {
	case r.Fake == "works":
		res += fmt.Sprintf(", TTL %d (две полные серии)", r.TTL)
	case r.Fake == "lower":
		res += fmt.Sprintf(" %d", r.TTL)
	}
	line("Итог", res)
	set := fmt.Sprintf("TTL %d, ", s.FakeTTL)
	if s.Fake == "" {
		set += "фейк выключен"
	} else {
		set += "фейк " + fakes.Label(s.Fake)
	}
	if s.Passthrough {
		set += ", только пропуск"
	}
	line("Настройки при проверке", set)
	line("Применение проверки", "сама проверка не меняет фейк и TTL; рекомендация применяется только по кнопке")
}

func (s fortniteSnapshot) withRecentFortniteLog(report string, now time.Time) string {
	attempts, note := recentFortniteLog(now)
	if note != "" {
		report += "\n**FortniteGame.log** — " + note + "\n"
	}
	return s.withFortniteAttempts(report, attempts)
}

// Append the game summary to the fnport snapshot taken at the time of the click.
func (s fortniteSnapshot) withFortniteAttempts(report string, attempts []fortniteAttempt) string {
	if len(attempts) == 0 {
		return report
	}
	var b strings.Builder
	b.WriteString(report)
	b.WriteString("\nВремя событий Fortnite указано по местным часам.\n")
	hasPeers, hasRoutes := false, false
	for _, a := range attempts {
		fmt.Fprintf(&b, "\n**Fortnite, %s**: %s\n", a.at.Format("15:04:05"), a.description())
		if a.lastEvent != "" {
			// Don't repeat the status or download result if that was the last event.
			if a.entry.queued > 0 || a.failed != "" && a.entry.ticketHTTP != 0 {
				a.writeEntry(&b)
			}
			continue
		}
		a.writeEntry(&b)
		if a.findSkipped {
			b.WriteString("Поиск сессии не начинался.\n")
		} else if a.findOK {
			b.WriteString("Игра нашла сессию.\n")
		}
		if s.writeRoutes(&b, a) {
			hasRoutes = true
		}
		s.writeComparison(&b, a)
		hasPeers = hasPeers || len(a.peers) != 0
	}
	if hasRoutes {
		b.WriteString("\nПоказаны новые TCP-соединения, которые увидел fnport. «Напрямую» означает без туннеля fnport. Сервисы могут обслуживать и другие запросы. Объём указан за всё время завершённых соединений со счётчиком.\n")
	}
	if hasPeers {
		b.WriteString("\nАдрес в журнале игры сам по себе не подтверждает отправку UDP. Из закрытых UDP-соединений fnport хранит только игровые.\n")
	}
	return b.String()
}
