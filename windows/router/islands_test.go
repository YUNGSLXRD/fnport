package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"golang.org/x/net/dns/dnsmessage"
)

func TestIslandDNSAndClientScope(t *testing.T) {
	c := routerTestConfig()
	c.Epic = false
	if c.validate() == nil {
		t.Fatal("empty selection accepted")
	}
	if err := json.Unmarshal([]byte(`{"epic_islands":true}`), &c); err != nil {
		t.Fatal(err)
	}
	rules, err := firewallRules(c, nil)
	if err != nil || !strings.Contains(rules, "tcp dport 443 ip daddr @islands4") || strings.Contains(rules, "udp dport 443") || !strings.Contains(rules, "ip saddr @clients4 jump service") || !strings.Contains(rules, "tcp dport 10899 drop") {
		t.Fatal("island firewall scope", err)
	}
	cache := &serviceAddresses{}
	b := newDNSBroker(c, vpn.EpicDomains, nil, cache, nil)
	calls := 0
	b.resolve = func(_ context.Context, q []byte, selected bool) ([]byte, error) {
		if !selected {
			t.Fatal("island query escaped to LAN DNS")
		}
		calls++
		return dnsAnswer(t, q, [4]byte{198, 51, 100, byte(calls)}, 60), nil
	}
	for _, host := range append(vpn.IslandWarmup(), "FORTNITE-MATCHMAKING-PUBLIC-SERVICE-LIVE-NA-EAST.OL.EPICGAMES.COM") {
		if b.answer(t.Context(), dnsQuery(t, host, dnsmessage.TypeA)) == nil {
			t.Fatal(host)
		}
	}
	wantCount := len(vpn.IslandWarmup()) + 1
	rows, _ := cache.snapshot(time.Now())
	if len(rows) != wantCount {
		t.Fatal("missing DNS leases", len(rows), "want", wantCount)
	}
	for _, r := range rows {
		if r.Service != "islands" {
			t.Fatal("broad rule for island lease")
		}
	}
	for _, host := range []string{"epicgames.com", "fngw-mcp-gc-livefn.ol.epicgames.com", "account.epicgames.com", "sub." + vpn.IslandCDN, vpn.IslandCDN + ".example", "cdn-bad.qstv.on.epicgames.com", "fortnite-matchmaking-public-service-live-.ol.epicgames.com", "fortnite-matchmaking-public-service-live-eu.ol.epicgames.com.example", "ping-eu.ds.on.epicgames.com", "qosping-eu.ol.epicgames.com"} {
		if b.service(host) != "" {
			t.Fatal("overbroad service", host)
		}
	}
	b.cfg.Epic = true
	b.extra = []string{"epicgames.com"}
	if b.service(vpn.IslandCDN) != "epic" || b.service("ping-eu.ds.on.epicgames.com") != "" {
		t.Fatal("Epic priority or beacon exclusion failed")
	}
	b.cfg.Epic, b.cfg.EpicIslands, b.extra = false, false, nil
	if b.service(vpn.IslandCDN) != "" {
		t.Fatal("islands still enabled")
	}
}
