// Package qos: probes of Epic's QoS echo (UDP 22222), the same as the router's ISP check
// (fnport-check) and fnport-probe. A socket sends 30 tagged packets; some paths stop replying
// after the first 25. Also a single ping, and STUN for the port the outside sees.
package qos

import (
	"crypto/rand"
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/YUNGSLXRD/fnport/windows/internal/wnet"
)

const (
	EchoPort  = 22222
	Pkts      = 30
	PassMin   = 26 // minimum for a usable port, subject to a measured cutoff
	FrozenMin = 20 // fewer replies are inconclusive
	pktGap    = 30 * time.Millisecond
	slowGap   = 100 * time.Millisecond
	waitAfter = 400 * time.Millisecond
	fakeGap   = 30 * time.Millisecond
)

// Packet: the format the router's check and the probe use (the echo answers it)
func Packet(tag [2]byte, seq int) []byte {
	p := make([]byte, 0, 22)
	p = append(p, tag[:]...)
	p = binary.BigEndian.AppendUint16(p, uint16(seq))
	var r [10]byte
	rand.Read(r[:])
	p = append(p, r[:]...)
	return append(p, 0xaa, 0xaa, 0xaa, 0xaa, 0xbb, 0xbb, 0xbb, 0xbb)
}

// Lossy marks a probe of 20–25 replies where some came to packets past the 25th: a fixed
// cutoff after request 25 cannot explain those results. Got removes the flag.
const Lossy = 1000

// Preserve the measured count for the existing integer-based TTL policy.
// A repeated identical tail gap can occur even above the usual pass mark.
const shortTail = 2 * Lossy

func Got(r int) int { return r % Lossy }

func IsLossy(r int) bool     { return r >= Lossy && r < shortTail }
func IsShortTail(r int) bool { return r >= shortTail }
func Passed(r int) bool      { return !IsShortTail(r) && Got(r) >= PassMin }

// Verdict: "pass", "frozen", "limited" (a few replies) or "silent"; a lossy probe passed: its flow
// was not frozen
func Verdict(got int) string {
	if IsShortTail(got) {
		return "limited"
	}
	if IsLossy(got) {
		return "pass"
	}
	switch {
	case got >= PassMin:
		return "pass"
	case got >= FrozenMin:
		return "frozen"
	case got > 0:
		return "limited"
	}
	return "silent"
}

func Count(res []int, what string) int {
	n := 0
	for _, r := range res {
		if Verdict(r) == what {
			n++
		}
	}
	return n
}

// Echoes stores one bit per request, even if the network duplicates or
// reorders replies. Sequence numbers on the wire start at zero.
type Echoes uint32

func (r *Echoes) Record(tag [2]byte, pkt []byte) {
	if len(pkt) < 4 || pkt[0] != tag[0] || pkt[1] != tag[1] {
		return
	}
	if seq := binary.BigEndian.Uint16(pkt[2:4]); seq < Pkts {
		*r |= 1 << seq
	}
}

// Last is the highest request number answered (1–30), or zero.
func (r Echoes) Last() int { return bits.Len32(uint32(r)) }

func (r Echoes) Result() int {
	got := bits.OnesCount32(uint32(r))
	if got >= FrozenMin && got < PassMin && r.Last() >= PassMin {
		return got + Lossy
	}
	return got
}

type Round []Echoes

// Cutoff returns the furthest exact prefix shared by at least two sockets
// in this round. A full reply set gives no upper bound. A gap anywhere in
// the prefix could be ordinary loss, so it cannot teach a cutoff.
func (rs Round) Cutoff() int {
	var seen [Pkts]bool
	stop := 0
	for _, r := range rs {
		n := r.Last()
		if n == 0 || n >= Pkts || Got(r.Result()) != n {
			continue
		}
		if seen[n] && n > stop {
			stop = n
		}
		seen[n] = true
	}
	return stop
}

func (rs Round) Results() []int {
	out := make([]int, len(rs))
	cutoff := rs.Cutoff()
	for i, r := range rs {
		out[i] = r.Result()
		if cutoff >= PassMin && r.Last() <= cutoff && Passed(out[i]) {
			out[i] += shortTail
		}
	}
	return out
}

// Probe measures fresh sockets on the physical interface.
func Probe(host netip.Addr, n int, fake []byte, ttl int) (Round, error) {
	return probe(host, n, fake, ttl, pktGap)
}

// ProbeSlow reduces the request rate on a fresh set of ports.
func ProbeSlow(host netip.Addr, n int, fake []byte, ttl int) (Round, error) {
	return probe(host, n, fake, ttl, slowGap)
}

func probe(host netip.Addr, n int, fake []byte, ttl int, gap time.Duration) (Round, error) {
	var cs []*net.UDPConn
	var wg sync.WaitGroup
	defer func() {
		for _, c := range cs {
			c.Close()
		}
		wg.Wait()
	}()
	for i := 0; i < n; i++ {
		c, err := wnet.ListenUDP(0, true)
		if err != nil {
			return nil, err
		}
		cs = append(cs, c)
	}
	dst := netip.AddrPortFrom(host, EchoPort)
	tags := make([][2]byte, n)
	replies := make(Round, n)
	readErr := make([]error, n)
	if fake != nil && ttl > 0 {
		for _, c := range cs {
			if err := wnet.SendWithTTL(c, fake, dst, ttl); err != nil {
				return nil, err
			}
		}
		time.Sleep(fakeGap)
	}
	for i, c := range cs {
		rand.Read(tags[i][:])
		wg.Add(1)
		go func(i int, c *net.UDPConn) {
			defer wg.Done()
			// Windows reports an oversized datagram as a read error before
			// the sender can be checked. Accept a full UDP datagram here.
			buf := make([]byte, 1<<16)
			for {
				k, from, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
						readErr[i] = err
					}
					return
				}
				if from.Addr().Unmap() == host && from.Port() == EchoPort {
					replies[i].Record(tags[i], buf[:k])
				}
			}
		}(i, c)
	}
	for seq := 0; seq < Pkts; seq++ {
		if seq > 0 {
			time.Sleep(gap)
		}
		for i, c := range cs {
			if _, err := c.WriteToUDPAddrPort(Packet(tags[i], seq), dst); err != nil {
				return nil, err
			}
		}
	}
	// Scheduler delays during the send loop must not cut off the tail.
	end := time.Now().Add(waitAfter)
	for _, c := range cs {
		if err := c.SetReadDeadline(end); err != nil {
			return nil, err
		}
	}
	wg.Wait()
	for _, err := range readErr {
		if err != nil {
			return nil, err
		}
	}
	return replies, nil
}

// Ping: the best RTT of a few echo packets from a fresh socket on the physical interface;
// 0 without replies. Far below the 25 packets that freeze a flow.
func Ping(host netip.Addr, packets int) time.Duration {
	c, err := wnet.ListenUDP(0, true)
	if err != nil {
		return 0
	}
	defer c.Close()
	dst := netip.AddrPortFrom(host, EchoPort)
	var tag [2]byte
	rand.Read(tag[:])
	sent := make([]time.Time, packets)
	var best time.Duration
	buf := make([]byte, 2048)
	for i := range sent {
		payload := Packet(tag, i)
		sent[i] = time.Now()
		if _, err := c.WriteToUDPAddrPort(payload, dst); err != nil {
			return best
		}
		// Read between sends so an early reply doesn't wait in the socket queue.
		wait := 20 * time.Millisecond
		if i == len(sent)-1 {
			wait = time.Second
		}
		c.SetReadDeadline(sent[i].Add(wait))
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				break
			}
			if from != dst || n < 4 || buf[0] != tag[0] || buf[1] != tag[1] {
				continue
			}
			seq := int(binary.BigEndian.Uint16(buf[2:4]))
			if seq <= i {
				rtt := time.Since(sent[seq])
				if best == 0 || rtt < best {
					best = rtt
				}
			}
		}
	}
	return best
}
