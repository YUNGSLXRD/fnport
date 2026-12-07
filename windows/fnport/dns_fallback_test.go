package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"golang.org/x/net/dns/dnsmessage"
)

func TestTunnelDNSFallbackOnUnusableReply(t *testing.T) {
	query, wire, good := dnsFallbackMessages(t)
	for _, tc := range dnsFallbackCases(t, query, good) {
		t.Run(tc.name, func(t *testing.T) {
			b := newWinDNSBroker(&connectionRouter{settings: connectionSettings{Enabled: true}}, nil, nil)
			b.dohPrimary = dnsPipeResolver(tc.primary)
			b.dohFallback = dnsPipeResolver(good)
			want := tc.primary
			if tc.fallback {
				want = good
			}
			if got := b.answer(context.Background(), wire, dnsSelected); !bytes.Equal(got, want) {
				t.Fatal("selected process received the wrong DNS response")
			}
		})
	}

	b := newWinDNSBroker(&connectionRouter{settings: connectionSettings{Enabled: true}}, nil, nil)
	b.dohPrimary = dnsPipeResolver([]byte{0})
	b.dohFallback = dnsPipeResolver([]byte{0})
	want := vpn.DNSFailure(wire, dnsmessage.RCodeServerFailure)
	if got := b.answer(context.Background(), wire, dnsSelected); !bytes.Equal(got, want) {
		t.Fatal("exhausted tunnel resolvers did not return SERVFAIL")
	}
}

func TestPhysicalDNSFallbackOnUnusableReply(t *testing.T) {
	query, wire, good := dnsFallbackMessages(t)
	servers := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	for _, tc := range dnsFallbackCases(t, query, good) {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			exchange := func(_ context.Context, dst netip.AddrPort, sent []byte, tcp bool) ([]byte, error) {
				if calls >= len(servers) || tcp || dst != netip.AddrPortFrom(servers[calls], 53) || !bytes.Equal(sent, wire) {
					t.Fatal("unexpected physical DNS exchange")
				}
				calls++
				if calls == 1 {
					return tc.primary, nil
				}
				return good, nil
			}
			reply, err := forwardPhysicalDNS(context.Background(), wire, query.Header, query.Questions[0], servers, exchange)
			want, wantCalls := tc.primary, 1
			if tc.fallback {
				want, wantCalls = good, 2
			}
			if err != nil || !bytes.Equal(reply, want) || calls != wantCalls {
				t.Fatalf("wrong physical DNS result after %d exchanges: %v", calls, err)
			}
		})
	}
}

func TestPhysicalDNSTruncatedReplyUsesTCP(t *testing.T) {
	query, wire, good := dnsFallbackMessages(t)
	servers := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	message := query
	message.Response, message.Truncated = true, true
	truncated := packFallbackDNS(t, message)
	message.ID++
	unmatched := packFallbackDNS(t, message)

	type attempt struct {
		server int
		tcp    bool
		reply  []byte
		err    error
	}
	for _, tc := range []struct {
		name     string
		attempts []attempt
	}{
		{"matching", []attempt{{0, false, truncated, nil}, {0, true, good, nil}}},
		{"tcp failed", []attempt{{0, false, truncated, nil}, {0, true, nil, errors.New("test TCP exchange failed")}, {1, false, good, nil}}},
		{"unmatched", []attempt{{0, false, unmatched, nil}, {1, false, good, nil}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			exchange := func(_ context.Context, dst netip.AddrPort, _ []byte, tcp bool) ([]byte, error) {
				if calls >= len(tc.attempts) {
					t.Fatal("extra DNS attempt after fallback")
				}
				want := tc.attempts[calls]
				calls++
				if tcp != want.tcp || dst != netip.AddrPortFrom(servers[want.server], 53) {
					t.Fatal("unexpected transport or resolver after truncated reply")
				}
				return want.reply, want.err
			}
			reply, err := forwardPhysicalDNS(context.Background(), wire, query.Header, query.Questions[0], servers, exchange)
			if err != nil || !bytes.Equal(reply, good) || calls != len(tc.attempts) {
				t.Fatalf("truncated DNS result after %d exchanges: %v", calls, err)
			}
		})
	}
}

func dnsFallbackMessages(t *testing.T) (dnsmessage.Message, []byte, []byte) {
	t.Helper()
	q := dnsmessage.Question{
		Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	answer := query
	answer.Response = true
	answer.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}},
	}}
	return query, packFallbackDNS(t, query), packFallbackDNS(t, answer)
}

type dnsFallbackCase struct {
	name     string
	primary  []byte
	fallback bool
}

func dnsFallbackCases(t *testing.T, query dnsmessage.Message, good []byte) []dnsFallbackCase {
	t.Helper()
	query.Response = true
	response := func(code dnsmessage.RCode) []byte {
		reply := query
		reply.RCode = code
		return packFallbackDNS(t, reply)
	}
	wrongID := query
	wrongID.ID++
	wrongQuestion := query
	wrongQuestion.Questions = []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("other.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}
	return []dnsFallbackCase{
		{"SERVFAIL", response(dnsmessage.RCodeServerFailure), true},
		{"REFUSED", response(dnsmessage.RCodeRefused), true},
		{"wrong ID", packFallbackDNS(t, wrongID), true},
		{"wrong question", packFallbackDNS(t, wrongQuestion), true},
		{"malformed answer", good[:len(good)-1], true},
		{"NXDOMAIN", response(dnsmessage.RCodeNameError), false},
		{"NODATA", response(dnsmessage.RCodeSuccess), false},
	}
}

func packFallbackDNS(t *testing.T, message dnsmessage.Message) []byte {
	t.Helper()
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func dnsPipeResolver(reply []byte) *vpn.DoHClient {
	return vpn.NewDoHClient("plain", "cloudflare", func(context.Context, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if _, err := vpn.ReadTCPDNS(server); err == nil {
				_ = vpn.WriteTCPDNS(server, reply)
			}
		}()
		return client, nil
	})
}

func TestWindowsDNSRetryIsOptInAndDoesNotRouteOtherApps(t *testing.T) {
	r := &connectionRouter{settings: connectionSettings{Enabled: true, Processes: []string{"browser.exe"}}}
	b := newWinDNSBroker(r, nil, nil)
	query, _, _ := dnsFallbackMessages(t)
	q := &query.Questions[0]
	q.Name = dnsmessage.MustNewName("www.example.org.")
	wire := packFallbackDNS(t, query)
	negative := vpn.DNSFailure(wire, dnsmessage.RCodeNameError)
	makeA := func(a [4]byte) []byte {
		m := query
		m.Response = true
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: a}}}
		return packFallbackDNS(t, m)
	}
	good := makeA([4]byte{192, 0, 2, 42})
	physicalReply := negative
	var physicalErr error
	b.physical = func(_ context.Context, _ []byte, _ dnsmessage.Header, _ dnsmessage.Question) ([]byte, error) {
		return physicalReply, physicalErr
	}
	calls := 0
	alternate := good
	b.dohPrimary = vpn.NewDoHClient("plain", "cloudflare", func(context.Context, string) (net.Conn, error) {
		calls++
		client, server := net.Pipe()
		// Capture values on the caller: the next test may change alternate.
		reply := alternate
		go func() {
			defer server.Close()
			request, err := vpn.ReadTCPDNS(server)
			if err == nil && bytes.Equal(request, wire) {
				_ = vpn.WriteTCPDNS(server, reply)
			}
		}()
		return client, nil
	})
	b.dohFallback = dnsPipeResolver(negative)
	check := func(caller dnsCaller, want []byte, n int) {
		t.Helper()
		got := b.answer(context.Background(), wire, caller)
		if !bytes.Equal(got, want) || calls != n {
			t.Fatalf("unexpected shared DNS decision after %d retries, want %d", calls, n)
		}
	}
	check(dnsWindows, negative, 0)
	b.replaceDomains(context.Background(), nil, true)
	check(dnsOrdinary, negative, 0)
	check(dnsWindows, good, 1)
	physicalReply = good
	check(dnsWindows, good, 1)
	physicalReply = vpn.DNSFailure(wire, dnsmessage.RCodeSuccess)
	check(dnsWindows, physicalReply, 1)
	physicalReply, physicalErr = nil, errors.New("test timeout")
	check(dnsWindows, good, 2)
	physicalReply, physicalErr = negative, nil
	alternate = makeA([4]byte{10, 0, 0, 1})
	check(dnsWindows, negative, 3)
	b.replaceDomains(context.Background(), nil, false)
	check(dnsWindows, negative, 3)
	if len(b.addedRoutes) != 0 || r.serviceOf(netip.MustParseAddr("192.0.2.42")) != "" || len(r.domainNames()) != 0 {
		t.Fatal("shared DNS retry created routing policy")
	}
}

func TestWindowsDNSRetryScope(t *testing.T) {
	for _, host := range []string{"printer.", "nas.local.", "host.home.arpa.", "my.corp.", "box.lan.", "localhost.", "intranet.internal.", "example.test.", "org."} {
		q := dnsmessage.Question{Name: dnsmessage.MustNewName(host), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
		if publicAQuestion(q) {
			t.Errorf("local or reserved name accepted: %s", host)
		}
	}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsTypeHTTPS, dnsmessage.TypeTXT, dnsmessage.TypePTR} {
		q := dnsmessage.Question{Name: dnsmessage.MustNewName("cdn.example.org."), Type: typ, Class: dnsmessage.ClassINET}
		if publicAQuestion(q) != (typ == dnsmessage.TypeA) {
			t.Errorf("wrong retry policy for type %d", typ)
		}
	}
}
