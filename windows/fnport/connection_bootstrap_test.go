package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/vpn"
	"golang.org/x/net/dns/dnsmessage"
)

func TestVPNNodeEncryptedResolverOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	var mu sync.Mutex
	var calls []string
	ips := vpn.ResolveVPNNode(ctx, "node.example", func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		calls = append(calls, addr)
		mu.Unlock()
		if addr == "1.1.1.1:443" {
			<-ctx.Done()
		}
		return nil, errors.New("unavailable")
	})
	mu.Lock()
	defer mu.Unlock()
	if len(ips) != 0 || !slices.Equal(calls, []string{"1.1.1.1:443", "8.8.8.8:443", "77.88.8.8:443", "9.9.9.9:853"}) {
		t.Fatalf("encrypted attempts = %v", calls)
	}
}

func TestVPNNodeDNSIsScopedAndStops(t *testing.T) {
	var calls atomic.Int32
	b := vpn.NodeDNS{Lookup: func(_ context.Context, name string) []netip.Addr {
		calls.Add(1)
		if name != "node.example" {
			t.Error("unexpected upstream request")
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.73")}
	}}
	cfg, err := b.Open(map[string]map[string]any{"out": {"server": "NODE.example"}})
	if err != nil || cfg["inet4_bind_address"] != "127.0.0.1" || cfg["server"] != "127.0.0.1" {
		t.Fatal("wrong listener", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.Start(ctx)
	done := make(chan struct{})
	go func() { b.Wait(); close(done) }()
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: cfg["server_port"].(int)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	for i, host := range []string{"other.example.", "node.example."} {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(i + 1)}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(host), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
		wire, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(wire); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var answer dnsmessage.Message
	if answer.Unpack(buf[:n]) != nil || !answer.Response || answer.ID != 2 || len(answer.Answers) != 1 || calls.Load() != 1 {
		t.Fatal("unexpected DNS reply")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("DNS listener survived shutdown")
	}
}

func TestVPNNodeDNSLeavesCustomAndIPAlone(t *testing.T) {
	for _, raw := range []string{
		`{"type":"socks","server":"192.0.2.1","server_port":1080}`,
		`{"outbounds":[{"type":"socks","server":"node.example","server_port":1080,"tag":"chosen"}],"dns":{"servers":[{"type":"tls","tag":"mine","server":"192.0.2.1"}]}}`,
	} {
		var b vpn.NodeDNS
		s := transportSettings(raw)
		if strings.Contains(raw, "chosen") {
			s.Final = "chosen"
		}
		cfg, _, err := compileConnection(s, "Ethernet", 10000, "a", "b", &b)
		b.CloseUnused()
		if strings.Contains(string(cfg), `"inet4_bind_address":"127.0.0.1"`) {
			t.Fatal("unwanted DNS listener")
		}
		if err != nil {
			t.Fatal(err)
		}
		if s.Final != "" && !strings.Contains(string(cfg), `"server":"mine"`) {
			t.Fatal("custom resolver changed")
		}
	}
}

// Induce unambiguous errors using the bundled core, without contacting a provider.
func TestVPNCoreRealFailureStages(t *testing.T) {
	core := os.Getenv("FNPORT_TEST_SING_BOX")
	if core == "" {
		t.Skip("no native core")
	}
	for _, stage := range []string{"TCP", "TLS", "DNS"} {
		t.Run(stage, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			addr := ln.Addr().(*net.TCPAddr)
			server := "127.0.0.1"
			if stage == "TCP" {
				ln.Close()
			}
			if stage == "DNS" {
				server = "node.example"
			}
			if stage == "TLS" {
				go func() {
					peer, err := ln.Accept()
					if err != nil {
						return
					}
					defer peer.Close()
					peer.SetDeadline(time.Now().Add(time.Second))
					peer.Read(make([]byte, 4096))
					io.WriteString(peer, "HTTP/1.1 400 Bad Request\r\n\r\n")
				}()
			}
			raw, _ := json.Marshal(map[string]any{"type": "vless", "server": server, "server_port": addr.Port, "uuid": "00000000-0000-4000-8000-000000000001", "tls": map[string]any{"enabled": true, "server_name": "private.example"}})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			b := &vpn.NodeDNS{Lookup: func(context.Context, string) []netip.Addr { return nil }}
			s := connectionSettings{Enabled: true, Protocol: "vless", Config: raw}
			start := len(logLines())
			tr, err := runConnectionCore(ctx, s, "lo0", func(ctx context.Context, args ...string) *exec.Cmd { return exec.CommandContext(ctx, core, args...) }, b)
			if err != nil {
				t.Fatal(err)
			}
			defer tr.close()
			if c, err := tr.dial(ctx, netip.MustParseAddrPort("127.0.0.1:443")); err == nil {
				c.Close()
				t.Fatal("unexpected success")
			}
			deadline := time.Now().Add(time.Second)
			for {
				lines := strings.Join(logLines()[start:], "\n")
				if strings.Contains(lines, "private.example") || strings.Contains(lines, "node.example") {
					t.Fatal("name leaked")
				}
				if strings.Contains(lines, "об ошибке "+stage) || stage == "DNS" && strings.Contains(lines, "этап dns,") {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("core error not recognized", stage)
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}
