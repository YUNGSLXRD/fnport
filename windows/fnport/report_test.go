package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/YUNGSLXRD/fnport/windows/internal/qos"
)

func TestReportHidesAddresses(t *testing.T) {
	if got := maskAddresses("игра 18.157.38.117:15036 (у игры порт 60325) с 192.168.1.137 и 5.6.7.8, [fd00::7%eth0]:443"); got !=
		"игра [AWS · eu-central-1]:15036 (у игры порт 60325) с x.x.x.x и x.x.x.x, [x:x]:443" {
		t.Fatal(got)
	}
	logf("соединение 13.41.10.112:9082 с порта 44270 замёрзло (ушло 64, пришло 25), ПК 192.168.1.137")
	c := newController(defaultSettings())
	r := finish(&checkResult{PortKept: "yes", Freeze: "yes", Fake: "works", TTL: 4, WorksFrom: 3, FakeFile: "quic_initial_vk_com.bin",
		FakeCity: "Франкфурт", Control: []cityReplies{
			{City: "Франкфурт", Round: qos.Round{1<<25 - 1, 1<<25 - 1}},
			{City: "Лондон", Fast: qos.Round{1<<12 - 1, 1<<25 - 1}, Round: qos.Round{1<<30 - 1, 1<<30 - 1}},
			{City: "Париж", Fast: qos.Round{1<<12 - 1, 1<<12 - 1}},
		},
		Scans: []fakeScan{{Fake: "quic_initial_vk_com.bin", Steps: []ttlReplies{{3, []int{30, 25, 25, 30}}}}}, Settings: defaultSettings()}, defaultSettings())
	rep := c.report(r)
	for _, want := range []string{"**Роутер сохраняет порт**: да", "Франкфурт 25, 25", "проба 1 — только первые 25", "Лондон 12, 25", "медленный повтор 30, 30", "медленный повтор нет измерения", "TTL 3: 30, 25, 25, 30", "TTL 4 (две полные серии)",
		"[AWS · eu-west-2]:9082", "ПК x.x.x.x"} {
		if !strings.Contains(rep, want) {
			t.Errorf("no %q in\n%s", want, rep)
		}
	}
	if strings.Contains(rep, "192.168.") || strings.Contains(rep, "13.41.10.112") {
		t.Errorf("an address leaked:\n%s", rep)
	}
}

func TestReportKeepsSystemTunnelAtCheckTime(t *testing.T) {
	ok := []epicResult{{"вход", "ok", 1024}}
	r := finish(&checkResult{
		Adapter: "happ-tun", AdapterWarning: "Выбранный адаптер похож на VPN.",
		Epic: ok, EpicWarp: ok, Freeze: "unclear",
	}, defaultSettings())
	rep := newController(defaultSettings()).report(r)
	header, _, _ := strings.Cut(rep, "<details>")
	for _, s := range []string{header, strings.Join(r.Summary, " ")} {
		if !strings.Contains(s, "без встроенного WARP") || !strings.Contains(s, "похож на VPN") ||
			strings.Contains(s, "Сервисы Epic напрямую") || strings.Contains(s, "WARP не нужен") {
			t.Fatal("system tunnel reported as a direct connection", s)
		}
	}
	if !strings.Contains(header, "happ-tun") {
		t.Fatal("report lost the original adapter")
	}
}

func TestReportSeparatesGameFlowsFromChecks(t *testing.T) {
	c := newController(defaultSettings())
	r := &checkResult{Settings: defaultSettings(), Freeze: "no"}
	c.err = "private detail"
	c.stats.Tested, c.stats.Good = 4, 4
	rep := c.report(r)
	if !strings.Contains(rep, "не удалось включить") || !strings.Contains(rep, "пока не увидел игровых соединений") || strings.Contains(rep, c.err) {
		t.Fatal("probes presented as a match or private error exposed")
	}
	c.history = []flowInfo{
		{Server: netip.MustParseAddrPort("192.0.2.12:15038"), Out: 68, Remaps: 2},
		{Server: netip.MustParseAddrPort("192.0.2.12:9038"), Match: true, GamePort: 51322, Out: 71, In: 2},
	}
	c.stats.GameFlows = 2
	rep = c.report(r)
	if !strings.Contains(rep, "управление, порт сервера 15038, отправок 68, ответов 0, смен порта 2") ||
		!strings.Contains(rep, "матч, порт сервера 9038, отправок 71, ответов 2") ||
		!strings.Contains(rep, "Регион неизвестен") || strings.Contains(rep, "192.0.2.12") || strings.Contains(rep, "пока не увидел игровых соединений") {
		t.Fatal("missing or unmasked game flows")
	}
}
