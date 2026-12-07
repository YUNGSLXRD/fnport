package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestApplyDomainsKeepsMatch(t *testing.T) {
	s := defaultSettings()
	s.Fake = ""
	s.Warp.PrivateKey, s.Warp.PeerKey, s.Warp.Address = "test", "test", "test"
	s.Connection.Enabled = true
	r := &connectionRouter{settings: s.Connection}
	b := newWinDNSBroker(r, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no background network in this test
	tcp := &tcpRelay{ctx: ctx, dns: b, connection: r}
	dst := netip.MustParseAddrPort("192.0.2.1:9055")
	key := flowKey{dst: dst, cport: 50123}
	socket := new(net.UDPConn)
	f := &uflow{key: key, game: true, match: true, conn: socket}
	e := &engine{flows: map[flowKey]*uflow{key: f}, tcp: tcp, dns: b, connection: r}
	c := newController(s)
	c.st, c.tcp, c.eng = stateOn, tcp, e
	var saved settings
	c.persist = func(s settings) error { saved = s; return nil }
	var cv connectionView
	cv.load(s)
	cv.domains.SetText("https://example.org/video")
	cv.retryWindowsDNS.Value = true
	next, trace, err := cv.draft()
	if err != nil {
		t.Fatal(err)
	}
	err = c.update(func(s *settings) error { s.Connection, s.Trace = next, trace; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if c.st != stateOn || c.eng != e || c.tcp != tcp || e.flows[key] != f || f.conn != socket {
		t.Fatal("domain-only save replaced a running match")
	}
	if !saved.Connection.RetryWindowsDNS || !r.extra.Load().retryWindowsDNS || !slices.Equal(saved.Connection.Domains, []string{"example.org"}) || b.service("cdn.example.org.") != "extra" || b.service("notexample.org.") != "" {
		t.Fatal("saved and running rules differ")
	}
	c.persist = func(settings) error { return errors.New("test save failure") }
	if err := c.apply(s); err == nil || b.service("example.org") != "extra" || !slices.Equal(c.settings().Connection.Domains, saved.Connection.Domains) {
		t.Fatal("failed save changed running policy")
	}
}

func TestLiveDomainsKeepOtherServicesAndRejectLateDNS(t *testing.T) {
	r := &connectionRouter{settings: connectionSettings{Enabled: true, Domains: []string{"old.example", "keep.example"}}}
	b := newWinDNSBroker(r, nil, nil)
	b.addRoute = func(netip.Prefix) error { return nil }
	old := netip.MustParseAddr("192.0.2.11")
	shared := netip.MustParseAddr("192.0.2.12")
	epic := netip.MustParseAddr("192.0.2.13")
	b.leases.AddStatic("epic", []netip.Addr{epic}, time.Minute)
	answer := func(host string, ip netip.Addr) {
		t.Helper()
		name := dnsmessage.MustNewName(host + ".")
		m := dnsmessage.Message{Header: dnsmessage.Header{Response: true},
			Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			Answers:   []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 90}, Body: &dnsmessage.AResource{A: ip.As4()}}}}
		wire, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		b.learnDomain(host, wire)
	}
	answer("cdn.old.example", old)
	answer("cdn.old.example", shared)
	answer("cdn.keep.example", shared)
	answer("cdn.old.example", epic)
	if r.serviceOf(old) != "extra" || r.serviceOf(epic) != "epic" {
		t.Fatal("bad initial DNS labels")
	}
	b.replaceDomains(context.Background(), []string{"keep.example"}, false)
	answer("cdn.old.example", old)
	if r.serviceOf(old) != "" || !b.hasHostRoute(old) || b.service("cdn.old.example") != "" || r.serviceOf(shared) != "extra" || r.serviceOf(epic) != "epic" {
		t.Fatal("removed domain survived late reply or an unrelated service was reset")
	}
	if r.selectedUDP(netip.AddrPort{}, netip.AddrPortFrom(old, 443), false) || !r.selectedUDP(netip.AddrPort{}, netip.AddrPortFrom(shared, 443), false) {
		t.Fatal("new UDP flows used old rules")
	}
	b.replaceDomains(context.Background(), nil, false)
	if r.serviceOf(shared) != "" || r.serviceOf(epic) != "epic" || len(r.domainNames()) != 0 {
		t.Fatal("clearing user domains broke service policy")
	}
}

func TestLiveDomainChangeDoesNotHideOtherChanges(t *testing.T) {
	old := defaultSettings()
	old.Connection.Protocol = "vless"
	old.Connection.Enabled = true
	old.Connection.Config = []byte("{ \"type\": \"vless\" }")
	next := old
	next.Connection.Config = []byte("{\"type\":\"vless\"}")
	next.Connection.Domains = []string{"example.org"}
	if !sameRunningConfig(old, next) {
		t.Fatal("editor JSON formatting triggered restart")
	}
	for _, change := range []func(*settings){
		func(s *settings) { s.Connection.Config = []byte("{}") },
		func(s *settings) { s.Connection.Processes = []string{"browser.exe"} },
		func(s *settings) { s.Connection.Epic = !s.Connection.Epic },
		func(s *settings) { s.Connection.Enabled = false },
		func(s *settings) { s.FakeTTL++ },
		func(s *settings) { s.Adapter = "other" },
	} {
		modified := next
		change(&modified)
		if sameRunningConfig(old, modified) {
			t.Fatal("domain edit hid another runtime change")
		}
	}
}

func TestApplyDomainsPreservesAWGJSON(t *testing.T) {
	raw, err := importAWGConf(sampleAWGConf)
	if err != nil {
		t.Fatal(err)
	}
	s := defaultSettings()
	s.Connection.Enabled = true
	s.Connection.Protocol = "amneziawg"
	s.Connection.Config = raw
	var cv connectionView
	cv.load(s)
	cv.domains.SetText("example.org")
	next := s
	next.Connection, next.Trace, err = cv.draft()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseNativeAWG(next.Connection.Config)
	if err != nil || parsed.Keepalive == nil || *parsed.Keepalive != 0 || !sameRunningConfig(s, next) {
		t.Fatal("editing only a domain changed AWG parameters or restarted the match")
	}
	cv.config.SetText(strings.Replace(sampleAWGConf, "PersistentKeepalive = 0", "PersistentKeepalive = 20", 1))
	next.Connection, next.Trace, err = cv.draft()
	if err != nil || sameRunningConfig(s, next) {
		t.Fatal("real profile edit was ignored")
	}
}
