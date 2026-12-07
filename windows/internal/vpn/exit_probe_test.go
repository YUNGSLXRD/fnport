package vpn

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func exitTestTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		DNSNames:     []string{"ipwho.is", "ipinfo.io", "one.one.one.one"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, roots
}

func exitTestReply(ctx context.Context, config *tls.Config, response string) net.Conn {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		stop := context.AfterFunc(ctx, func() { _ = server.Close() })
		defer stop()
		tc := tls.Server(server, config)
		if _, err := http.ReadRequest(bufio.NewReader(tc)); err == nil {
			_, _ = io.WriteString(tc, response)
		}
	}()
	return client
}

func exitTestHTTP(status, body string) string {
	return fmt.Sprintf("HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
}

func TestProbeVPNExitReservesTimeForIPFallback(t *testing.T) {
	config, roots := exitTestTLS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()

	var calls []string
	report, err := probeVPNExit(ctx, func(attempt context.Context, host string, port uint16) (net.Conn, error) {
		calls = append(calls, host)
		if port != 443 {
			t.Fatalf("dial port = %d, want 443", port)
		}
		if host != "1.1.1.1" {
			<-attempt.Done()
			return nil, attempt.Err()
		}
		deadline, ok := attempt.Deadline()
		if !ok || time.Until(deadline) < 100*time.Millisecond {
			t.Fatalf("IP fallback has no useful time remaining before %v", deadline)
		}

		body := "ip=203.0.113.17\r\ncolo=FRA\r\nloc=NL\r\n"
		reply := fmt.Sprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(body), body)
		return exitTestReply(attempt, config, reply), nil
	}, roots)
	if err != nil || report.Address != "203.0.113.17" || report.Colo != "FRA" || report.Country != "NL" || report.RTT <= 0 {
		t.Fatalf("fallback report = %+v, error = %v", report, err)
	}
	if !slices.Equal(calls, []string{"ipwho.is", "ipinfo.io", "1.1.1.1"}) {
		t.Fatalf("dial order = %q", calls)
	}
}

func TestProbeVPNExitRejectsIncompleteGeoIPAndLocalizesFallback(t *testing.T) {
	config, roots := exitTestTLS(t)
	report, err := probeVPNExit(context.Background(), func(ctx context.Context, host string, _ uint16) (net.Conn, error) {
		switch host {
		case "ipwho.is":
			return exitTestReply(ctx, config, exitTestHTTP("200 OK", `{"success":true,"country_code":"DE"}`)), nil
		case "ipinfo.io":
			return exitTestReply(ctx, config, exitTestHTTP("200 OK", `{"ip":"2001:4860::1","country":"NL","city":"Amsterdam"}`)), nil
		default:
			t.Fatalf("unexpected dial after the valid GeoIP response: %q", host)
			return nil, nil
		}
	}, roots)
	if err != nil || report.Address != "2001:4860::1" || FormatExitLocation(report, false) != "Амстердам, Нидерланды" {
		t.Fatalf("GeoIP report = %+v, error = %v", report, err)
	}
}

func TestProbeVPNExitKeepsSafeStagesAndDialCauses(t *testing.T) {
	dnsErr := &net.DNSError{Err: "sensitive lookup failure", Name: "private.test"}
	tcpErr := errors.New("sensitive tunnel failure")
	_, err := ProbeVPNExit(context.Background(), func(_ context.Context, host string, _ uint16) (net.Conn, error) {
		switch host {
		case "ipwho.is", "ipinfo.io":
			return nil, fmt.Errorf("lookup before dial: %w", dnsErr)
		default:
			return nil, fmt.Errorf("tunnel dial: %w", tcpErr)
		}
	})
	var probeErr *ExitProbeError
	var gotDNS *net.DNSError
	if !errors.As(err, &probeErr) || probeErr.Stage != ExitProbeTCP || !errors.As(err, &gotDNS) || gotDNS != dnsErr || !errors.Is(err, tcpErr) {
		t.Fatalf("error = %v, typed probe error = %v, DNS error found = %t", err, probeErr, gotDNS == dnsErr)
	}
	if err.Error() != "exit_probe_tcp" {
		t.Fatalf("public error = %q", err)
	}
}

func TestExitProbeValidatesHTTPAndTrace(t *testing.T) {
	config, roots := exitTestTLS(t)
	body := "ip=203.0.113.17\ncolo=FRA\nloc=NL\n"
	cases := []struct {
		name, reply, stage string
	}{
		{name: "valid", reply: exitTestHTTP("200 OK", body)},
		{name: "http status", reply: exitTestHTTP("503 Unavailable", body), stage: ExitProbeHTTP},
		{name: "invalid http", reply: body, stage: ExitProbeHTTP},
		{name: "html", reply: exitTestHTTP("200 OK", "<html>\n"+body+"</html>"), stage: ExitProbeResponse},
		{name: "invalid IP", reply: exitTestHTTP("200 OK", strings.Replace(body, "203.0.113.17", "not-an-address", 1)), stage: ExitProbeResponse},
		{name: "missing location", reply: exitTestHTTP("200 OK", "ip=203.0.113.17\ncolo=42\nloc=XX\n"), stage: ExitProbeResponse},
		{name: "oversized body", reply: exitTestHTTP("200 OK", body+strings.Repeat(" ", 16<<10)), stage: ExitProbeResponse},
		{name: "incomplete body", reply: "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + body, stage: ExitProbeResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			report, err := traceExitTarget(false).probe(ctx, func(ctx context.Context, _ string, _ uint16) (net.Conn, error) {
				return exitTestReply(ctx, config, tc.reply), nil
			}, roots)
			if tc.stage == "" {
				if err != nil || report.Country != "DE" || FormatExitLocation(report, true) != "Франкфурт (FRA), Германия" {
					t.Fatalf("trace report = %+v, error = %v", report, err)
				}
			} else if err == nil || err.Stage != tc.stage {
				t.Fatalf("error = %v, want stage %q", err, tc.stage)
			}
		})
	}
}

func TestExitProbeDistinguishesDNSAndTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	target := traceExitTarget(false)
	_, err := target.probe(ctx, func(context.Context, string, uint16) (net.Conn, error) {
		return nil, &net.DNSError{}
	}, nil)
	if err == nil || err.Stage != ExitProbeDNS {
		t.Fatalf("lookup error = %v, want stage %q", err, ExitProbeDNS)
	}
	_, err = target.probe(ctx, func(context.Context, string, uint16) (net.Conn, error) {
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}, nil)
	if err == nil || err.Stage != ExitProbeTLS {
		t.Fatalf("handshake error = %v, want stage %q", err, ExitProbeTLS)
	}
}
