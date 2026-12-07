package qos

import (
	"net"
	"net/netip"
	"testing"
)

// an echo on 127.0.0.1:22222 that stops answering a source port after 25 replies
func echo(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: EchoPort})
	if err != nil {
		t.Skipf("no UDP %d on localhost: %v", EchoPort, err)
	}
	t.Cleanup(func() { c.Close() })
	seen := map[int]int{}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n != 22 { // the beacons' format: tag, sequence, 10 random bytes, 8 marker bytes
				continue
			}
			if seen[from.Port]++; seen[from.Port] <= 25 {
				c.WriteToUDP(buf[:n], from)
			}
		}
	}()
}

func TestProbeAndPing(t *testing.T) {
	echo(t)
	host := netip.MustParseAddr("127.0.0.1")
	rs, err := Probe(host, 2, nil, 0)
	if err != nil || len(rs) != 2 || Count(rs.Results(), "frozen") != 2 {
		t.Fatalf("probe %v %v", rs, err)
	}
	if rtt := Ping(host, 3); rtt <= 0 {
		t.Fatal("no ping reply")
	}
}

func TestEchoesCountUniqueRequestsAndKeepLast(t *testing.T) {
	tag := [2]byte{0x41, 0x17}
	var first, spread Echoes
	for i := 11; i >= 0; i-- {
		first.Record(tag, Packet(tag, i))
		first.Record(tag, Packet(tag, i))
		spread.Record(tag, Packet(tag, i+18))
	}
	first.Record(tag, nil)
	first.Record(tag, Packet([2]byte{0x41, 0x18}, 29))
	first.Record(tag, Packet(tag, Pkts))
	first.Record(tag, Packet(tag, 65535))
	if first.Last() != 12 || spread.Last() != 30 || first.Result() != 12 || spread.Result() != 12 {
		t.Fatalf("wrong shape: %032b %032b", first, spread)
	}
	for i := 12; i < 25; i++ {
		first.Record(tag, Packet(tag, i))
	}
	if first.Last() != 25 || first.Result() != 25 || Verdict(first.Result()) != "frozen" {
		t.Fatal("first 25 not identified", first)
	}
	first.Record(tag, Packet(tag, 29))
	if first.Result() != 26 || Verdict(first.Result()) != "pass" {
		t.Fatal("26 unique replies should pass", first)
	}
}

func TestEchoCutoffRequiresRepeatedPrefix(t *testing.T) {
	if (Round{0, 0}).Cutoff() != 0 || (Round{1<<30 - 1, 1<<30 - 1}).Cutoff() != 0 {
		t.Fatal("silence or a full round taught a cutoff")
	}
	for n := 1; n < Pkts; n++ {
		prefix := Echoes(1<<n - 1)
		if (Round{prefix, prefix << 1}).Cutoff() != 0 || (Round{prefix, prefix}).Cutoff() != n {
			t.Fatal("wrong cutoff", n)
		}
		r := (Round{prefix, prefix}).Results()[0]
		if Got(r) != n || IsLossy(r) || Passed(r) || IsShortTail(r) != (n >= PassMin) {
			t.Fatal("bad result or flag", n, r)
		}
	}
}
