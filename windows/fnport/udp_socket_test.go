package main

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDirectSocketRejectsLateAssignment(t *testing.T) {
	for _, mode := range []string{"stopped", "replaced", "remap"} {
		t.Run(mode, func(t *testing.T) {
			cfg := testConfig()
			cfg.fakes = nil
			e := newEngine(cfg, newChanDev(), clientIP, nil)
			f := &uflow{key: flowKey{50001, netip.MustParseAddrPort("127.0.0.1:22333"), clientIP}, last: time.Now()}
			e.flows[f.key] = f
			var old *net.UDPConn
			if mode == "remap" {
				var err error
				old, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				f.conn = old
			}
			if mode == "replaced" {
				e.flows[f.key] = &uflow{key: f.key}
				defer e.close()
			} else {
				e.close()
			}
			if mode == "remap" {
				e.remap(f)
			} else {
				e.assign(f)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.conn != old {
				f.conn.Close()
				t.Fatal("detached flow acquired a live socket")
			}
		})
	}
}

func TestUDPSocketFailureKeepsStageAndCode(t *testing.T) {
	for _, tc := range []struct {
		op   string
		code syscall.Errno
	}{
		{"IP_UNICAST_IF", 10022}, {"bind", 10049}, {"IP_UNICAST_IF", 10013},
	} {
		calls := 0
		_, _, err := openPort(31500, func(port int, physical bool) (*net.UDPConn, error) {
			calls++
			if !physical || port != 31500 {
				t.Fatal("changed port or removed interface pin")
			}
			return nil, &net.OpError{Op: "listen", Net: "udp4", Addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 111)}, Err: os.NewSyscallError(tc.op, tc.code)}
		})
		got, ok := err.(*udpSocketError)
		if !ok || got.code != uint32(tc.code) || got.stage != tc.op || calls != 1 || strings.Contains(err.Error(), "192.0.2.111") {
			t.Fatal(calls, err)
		}
	}
}

func TestUDPSocketPortConflictFallsBackToOS(t *testing.T) {
	for _, code := range []syscall.Errno{10048, 10013} {
		calls := 0
		c, port, err := openPort(31000, func(port int, physical bool) (*net.UDPConn, error) {
			calls++
			if !physical || calls > 22 || (calls == 1 && port != 31000) {
				t.Fatal(calls, port, physical)
			}
			if port != 0 {
				return nil, os.NewSyscallError("bind", code)
			}
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		})
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if port == 0 || calls != 22 {
			t.Fatal(calls, port)
		}
	}
}

func TestUDPSocketExpiryRechecksActivityAndOwnership(t *testing.T) {
	e := newEngine(testConfig(), newChanDev(), clientIP, nil)
	defer e.close()
	f := &uflow{key: flowKey{50002, netip.MustParseAddrPort("127.0.0.1:22333"), clientIP}, last: time.Now()}
	e.flows[f.key] = f
	e.expireFlow(f)
	if e.flows[f.key] != f {
		t.Fatal("fresh activity was ignored")
	}
	f.last = time.Now().Add(-2 * idleAfter)
	e.expireFlow(f)
	if e.flows[f.key] != nil {
		t.Fatal("idle flow still attached")
	}
	replacement := &uflow{key: f.key}
	e.flows[f.key] = replacement
	e.expireFlow(f)
	if e.flows[f.key] != replacement {
		t.Fatal("old cleanup removed new flow")
	}
}

func TestUDPSocketEmptyProbeStopsWithoutVerdict(t *testing.T) {
	cfg := testConfig()
	p := newProber(cfg, &counters{})
	dst := netip.MustParseAddrPort("127.0.0.1:15023")
	if choice := p.pick(dst, func(int) bool { return true }); choice.port != 0 {
		t.Fatal("selected a busy port")
	}
	target := p.targets[dst]
	if len(target.tried) != 0 || target.silentRounds != 0 || target.badRounds != 0 || p.stat.snapshot().Tested != 0 || p.budgetUsed > cfg.batch {
		t.Fatal("an empty round triggered another probe or affected server verdict")
	}
}
