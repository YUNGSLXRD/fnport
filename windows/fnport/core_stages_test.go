package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

const (
	coreTestDNS = "\x1b[31mERROR\x1b[0m[0007] [\x1b[38;5;123m1234\x1b[0m 7.35s] dns: lookup failed for private.example: read udp 192.0.2.3:52934->192.0.2.53:53: i/o timeout"
	coreTestTCP = "ERROR[0010] [835 10.00s] connection: open connection to 192.0.2.8:443 using outbound/vless[private-tag]: dial tcp 198.51.100.8:443: connectex: connection refused"
	coreTestTLS = "ERROR[0012] [836 10ms] connection: open connection to 192.0.2.8:443 using outbound/vless[private-tag]: remote error: tls: handshake failure"
)

func TestClassifyCoreStage(t *testing.T) {
	const open = "ERROR[0000] connection: open connection to [2001:db8::1]:443 using outbound/vless[private-tag]: "
	tests := []struct {
		name string
		line string
		want coreFailureStage
	}{
		{"dns lookup colored", coreTestDNS + "\r", coreStageDNS},
		{"dns exchange over tcp", "ERROR[0003] dns: exchange failed for private.example. IN A: dial tcp 192.0.2.53:53: i/o timeout", coreStageDNS},
		{"tcp refused", coreTestTCP, coreStageTCP},
		{"tcp ipv6 with source", open + "dial tcp6 [2001:db8::2]:0->[2001:db8::3]:443: i/o timeout", coreStageTCP},
		{"tcp resolved targets", "ERROR[0001] connection: open connection to [192.0.2.1,2001:db8::1] using outbound/direct[private-tag]: dial tcp 192.0.2.1:443: i/o timeout", coreStageTCP},
		{"tcp aggregate", open + "(dial tcp 192.0.2.1:443: i/o timeout | dial tcp [2001:db8::1]:443: connection refused)", coreStageTCP},
		{"tls alert", coreTestTLS, coreStageTLS},
		{"tls certificate", open + "tls: failed to verify certificate: x509: certificate is valid for private.example", coreStageTLS},
		{"tls wrapped read", open + "tls handshake: read tcp [2001:db8::2]:52800->[2001:db8::3]:443: i/o timeout", coreStageTLS},
		{"reality", open + "reality verification failed", coreStageTLS},
		{"tls underlying packet connection", "ERROR[0005] connection: listen packet connection using  using outbound/vless[private-tag]: tls: first record does not look like a TLS handshake", coreStageTLS},
		{"bare timeout", open + "context deadline exceeded", coreStageUnknown},
		{"bare read timeout", open + "read tcp [2001:db8::2]:52800->[2001:db8::3]:443: i/o timeout", coreStageUnknown},
		{"bare EOF", open + "EOF", coreStageUnknown},
		{"udp dial", open + "dial udp 192.0.2.1:443: i/o timeout", coreStageUnknown},
		{"socks handshake", "ERROR[0000] inbound/socks[fnport-local]: process connection from 127.0.0.1:59701: invalid SOCKS version", coreStageUnknown},
		{"websocket handshake", open + "websocket: bad handshake", coreStageUnknown},
		{"application handshake", "ERROR[0000] connection: connection upload handshake: read tcp 192.0.2.1:443: i/o timeout", coreStageUnknown},
		{"message mentions tls", open + "unexpected response: tls: i/o timeout", coreStageUnknown},
		{"tag mentions tcp", "ERROR[0000] connection: open connection to 192.0.2.1:443 using outbound/vless[dial tcp 192.0.2.1:443: connect]: EOF", coreStageUnknown},
		{"mixed aggregate", open + "(dial tcp 192.0.2.1:443: i/o timeout | tls: handshake failure)", coreStageUnknown},
		{"aggregate with unknown failure", open + "(dial tcp 192.0.2.1:443: i/o timeout | context deadline exceeded)", coreStageUnknown},
		{"malformed tcp", open + "dial tcp private.example:443: i/o timeout", coreStageUnknown},
		{"warning", strings.Replace(coreTestTCP, "ERROR", "WARN", 1), coreStageUnknown},
		{"embedded record", "panic: " + coreTestTCP, coreStageUnknown},
		{"colored body injection", open + "t\x1b[31mls: bogus", coreStageUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyCoreStage([]byte(tt.line)); got != tt.want {
				t.Fatalf("stage = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCoreStageWriterFramingAndPrivacy(t *testing.T) {
	var w coreStageWriter
	before := len(logLines())
	write := func(p string) {
		t.Helper()
		if n, err := w.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write returned (%d, %v) for %d bytes", n, err, len(p))
		}
	}
	for i := range len(coreTestDNS) {
		write(coreTestDNS[i : i+1])
	}
	write("\r")
	if got := len(logLines()); got != before {
		t.Fatal("logged an incomplete record")
	}
	write("\n" + coreTestTCP + "\n" + coreTestTLS + "\n")
	want := []string{
		"Подключения: sing-box сообщил об ошибке DNS",
		"Подключения: sing-box сообщил об ошибке TCP",
		"Подключения: sing-box сообщил об ошибке TLS",
	}
	lines := logLines()
	if len(lines) != before+len(want) {
		t.Fatalf("got %d new log entries, want %d", len(lines)-before, len(want))
	}
	for i, line := range lines[before:] {
		_, message, _ := strings.Cut(line, " ")
		if message != want[i] {
			t.Fatalf("log entry %d differs from the fixed category message", i)
		}
	}
	if w.used != 0 || bytes.Count(w.line[:], []byte{0}) != len(w.line) {
		t.Fatal("writer retained bytes after processing complete records")
	}
}

func TestCoreStageWriterOversizedRecordsAndRateLimit(t *testing.T) {
	var w coreStageWriter
	before := len(logLines())
	w.Write([]byte(coreTestTCP))
	w.Write([]byte(strings.Repeat("x", coreStageLineLimit)))
	w.Write([]byte(coreTestTLS + "\n"))
	if len(logLines()) != before || w.used != 0 || w.discard {
		t.Fatal("oversized record was not discarded as a single record")
	}
	if bytes.Count(w.line[:], []byte{0}) != len(w.line) {
		t.Fatal("writer retained bytes from an oversized record")
	}
	exactLimit := coreTestTCP + strings.Repeat("x", coreStageLineLimit-len(coreTestTCP))
	w.Write([]byte(strings.Repeat("x", coreStageLineLimit+1) + "\n" + exactLimit + "\n"))
	if got := len(logLines()) - before; got != 1 {
		t.Fatalf("got %d log entries, want one from the record at the limit", got)
	}
	for range 100 {
		w.Write([]byte(coreTestTCP + "\n"))
	}
	if got := len(logLines()) - before; got != 1 {
		t.Fatalf("got %d log entries, want one", got)
	}
	w.last[coreStageTCP] = time.Now().Add(-coreStageLogPeriod)
	w.Write([]byte(coreTestTCP + "\n"))
	if got := len(logLines()) - before; got != 2 {
		t.Fatalf("got %d log entries, want two after the rate limit expires", got)
	}
}
