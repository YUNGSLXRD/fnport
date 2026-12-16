package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ResolveVPNNode tries encrypted resolvers within one WAN-only deadline.
func ResolveVPNNode(parent context.Context, host string, dial func(context.Context, string) (net.Conn, error)) []netip.Addr {
	ctx, cancel := context.WithTimeout(parent, 4500*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()
	providers := [...]struct{ mode, name string }{
		{"https", "cloudflare"}, {"https", "google"}, {"https", "yandex"}, {"tls", "quad9"},
	}
	for i, p := range providers {
		if ctx.Err() != nil {
			break
		}
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(providers)-i))
		// net/http can otherwise keep a pending dial alive after the request ends.
		client := NewDoHClient(p.mode, p.name, func(_ context.Context, addr string) (net.Conn, error) {
			return dial(attempt, addr)
		})
		ips := client.LookupA(attempt, host)
		stop()
		client.CloseIdle()
		if len(ips) > 0 {
			return ips
		}
	}
	return nil
}

// sing-box uses exactly one explicit domain_resolver for a server address.
// Expose only the configured VPN hostnames over loopback. Keep the original
// server name in the outbound for TLS/Reality and let the core cache DNS.
type NodeDNS struct {
	socket    *net.UDPConn
	hosts     map[string]bool
	OnFailure func()
	Lookup    func(context.Context, string) []netip.Addr
	done      chan struct{}
}

func (b *NodeDNS) Open(nodes map[string]map[string]any) (map[string]any, error) {
	b.hosts = make(map[string]bool)
	for _, node := range nodes {
		server, _ := node["server"].(string)
		name := strings.TrimSuffix(strings.ToLower(server), ".")
		if _, err := netip.ParseAddr(name); err != nil && name != "" && CleanDomain(name) == name {
			b.hosts[name] = true
		}
	}
	if len(b.hosts) == 0 {
		return nil, nil
	}
	if b.Lookup == nil {
		return nil, errors.New("missing_node_resolver")
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, errors.New("node_dns_unavailable")
	}
	b.socket = socket
	return map[string]any{"type": "udp", "tag": "bootstrap", "server": "127.0.0.1", "server_port": socket.LocalAddr().(*net.UDPAddr).Port, "inet4_bind_address": "127.0.0.1"}, nil
}

// Start runs only when Open found a server name. Cancel ctx before Wait.
func (b *NodeDNS) Start(ctx context.Context) {
	if b.socket != nil {
		b.done = make(chan struct{})
		go b.serve(ctx)
	}
}

func (b *NodeDNS) Wait() {
	if b.done != nil {
		<-b.done
	}
}

// CloseUnused releases the pre-bound port when validation or core startup fails.
func (b *NodeDNS) CloseUnused() {
	if b.socket != nil && b.done == nil {
		b.socket.Close()
	}
}

func (b *NodeDNS) serve(ctx context.Context) {
	defer close(b.done)
	stop := context.AfterFunc(ctx, func() { b.socket.Close() })
	defer stop()
	defer b.socket.Close()

	// Only configured names can enter this bounded cache. Coalesce bursts of
	// queries across goroutines so retries never block behind a 4.5s DoH lookup.
	type recentAnswer struct {
		ips   []netip.Addr
		until time.Time
	}
	type inflight struct {
		done chan struct{}
		ips  []netip.Addr
	}
	var (
		mu      sync.Mutex
		recent  = make(map[string]recentAnswer)
		pending = make(map[string]*inflight)
		sem     = make(chan struct{}, 8)
		wg      sync.WaitGroup
	)
	lookupCached := func(name string) []netip.Addr {
		for {
			mu.Lock()
			if entry, ok := recent[name]; ok && time.Now().Before(entry.until) {
				mu.Unlock()
				return entry.ips
			}
			if call := pending[name]; call != nil {
				mu.Unlock()
				select {
				case <-call.done:
					return call.ips
				case <-ctx.Done():
					return nil
				}
			}
			call := &inflight{done: make(chan struct{})}
			pending[name] = call
			mu.Unlock()

			ips := b.Lookup(ctx, name)
			ttl := 2 * time.Second
			if len(ips) > 0 {
				ttl = 30 * time.Second
			}
			mu.Lock()
			recent[name] = recentAnswer{ips: ips, until: time.Now().Add(ttl)}
			delete(pending, name)
			call.ips = ips
			close(call.done)
			mu.Unlock()
			return ips
		}
	}

	var packet [1024]byte
loop:
	for ctx.Err() == nil {
		n, peer, err := b.socket.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			break
		}
		if !peer.Addr().IsLoopback() || n == len(packet) {
			continue
		}
		var query dnsmessage.Message
		if query.Unpack(packet[:n]) != nil || query.Response || query.OpCode != 0 || len(query.Questions) != 1 {
			continue
		}
		q := query.Questions[0]
		name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
		if q.Class != dnsmessage.ClassINET || !b.hosts[name] {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(query dnsmessage.Message, q dnsmessage.Question, name string, peer netip.AddrPort) {
			defer wg.Done()
			defer func() { <-sem }()
			response := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionDesired: query.RecursionDesired, RecursionAvailable: true},
				Questions: query.Questions,
			}
			if q.Type == dnsmessage.TypeA {
				for _, ip := range lookupCached(name) {
					if !ip.Is4() {
						continue
					}
					response.Answers = append(response.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
						Body:   &dnsmessage.AResource{A: ip.As4()},
					})
					if len(response.Answers) == 8 {
						break
					}
				}
				if len(response.Answers) == 0 && ctx.Err() == nil {
					response.RCode = dnsmessage.RCodeServerFailure
					if b.OnFailure != nil {
						b.OnFailure()
					}
				}
			}
			if wire, err := response.Pack(); err == nil {
				_, _ = b.socket.WriteToUDPAddrPort(wire, peer)
			}
		}(query, q, name, peer)
	}
	wg.Wait()
}
