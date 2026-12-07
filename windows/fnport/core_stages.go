package main

import (
	"bytes"
	"net/netip"
	"regexp"
	"sync"
	"time"
)

const (
	coreStageLineLimit = 4096
	coreStageLogPeriod = 10 * time.Second
)

type coreFailureStage uint8

const (
	coreStageUnknown coreFailureStage = iota
	coreStageDNS
	coreStageTCP
	coreStageTLS
)

var coreStageMessages = [...]string{
	coreStageDNS: "Подключения: sing-box сообщил об ошибке DNS",
	coreStageTCP: "Подключения: sing-box сообщил об ошибке TCP",
	coreStageTLS: "Подключения: sing-box сообщил об ошибке TLS",
}

// coreStageWriter logs only fixed categories from complete sing-box stderr records.
type coreStageWriter struct {
	mu      sync.Mutex
	line    [coreStageLineLimit]byte
	used    int
	discard bool
	last    [len(coreStageMessages)]time.Time
}

func (w *coreStageWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		part, rest, complete := bytes.Cut(p, []byte{'\n'})
		if !w.discard {
			if len(part) > len(w.line)-w.used {
				w.discard = true
			} else {
				w.used += copy(w.line[w.used:], part)
			}
		}
		if complete && !w.discard {
			w.report(classifyCoreStage(w.line[:w.used]))
		}
		if complete || w.discard {
			clear(w.line[:w.used])
			w.used = 0
		}
		if complete {
			w.discard = false
		}
		p = rest
	}
	return n, nil
}

func (w *coreStageWriter) report(stage coreFailureStage) {
	if stage == coreStageUnknown {
		return
	}
	now := time.Now()
	if now.Sub(w.last[stage]) >= coreStageLogPeriod {
		w.last[stage] = now
		logf("%s", coreStageMessages[stage])
	}
}

// sing-box 1.14.4 log.Formatter uses an elapsed-seconds prefix and an optional
// connection ID. Its SGR sequences can occur only in these two fields.
var coreErrorHeader = regexp.MustCompile(`^(?:ERROR|\x1b\[31mERROR\x1b\[0m)\[[0-9]{4,}\] (?:\[(?:[0-9]+|\x1b\[38;5;[0-9]{1,3}m[0-9]+\x1b\[0m) [0-9]+(?:ms|\.[0-9]+s|m[0-9]+s)\] )?`)

// Match the fixed connection manager wrappers so tag and address text are
// never searched for error markers.
const coreOutbound = `outbound/[a-z0-9_-]+\[[^\[\][:cntrl:]]*\]`

var coreOpenError = regexp.MustCompile(`^connection: (?:open (?:packet )?connection to (?:[a-zA-Z0-9._%-]+:[0-9]+|\[[a-zA-Z0-9._%,:-]+\](?::[0-9]+)?)(?: using ` + coreOutbound + `)?|listen packet connection using  using ` + coreOutbound + `): `)

func classifyCoreStage(line []byte) coreFailureStage {
	line = bytes.TrimSuffix(line, []byte{'\r'})
	header := coreErrorHeader.FindIndex(line)
	if header == nil {
		return coreStageUnknown
	}
	message := line[header[1]:]
	for _, prefix := range []string{"dns: lookup failed for ", "dns: exchange failed for "} {
		if detail, ok := bytes.CutPrefix(message, []byte(prefix)); ok {
			question, cause, found := bytes.Cut(detail, []byte(": "))
			if found && len(question) > 0 && len(cause) > 0 {
				return coreStageDNS
			}
			return coreStageUnknown
		}
	}

	open := coreOpenError.FindIndex(message)
	if open == nil {
		return coreStageUnknown
	}
	cause := message[open[1]:]
	const separator = " | "
	if !bytes.Contains(cause, []byte(separator)) {
		return classifyCoreDialError(cause)
	}
	// sing-box groups parallel failures as (error | error). The category is
	// usable only if every attempt has the same unambiguous stage.
	if len(cause) < 2 || cause[0] != '(' || cause[len(cause)-1] != ')' {
		return coreStageUnknown
	}
	first, rest, _ := bytes.Cut(cause[1:len(cause)-1], []byte(separator))
	stage := classifyCoreDialError(first)
	if stage != coreStageUnknown {
		for attempt := range bytes.SplitSeq(rest, []byte(separator)) {
			if classifyCoreDialError(attempt) != stage {
				return coreStageUnknown
			}
		}
	}
	return stage
}

func classifyCoreDialError(cause []byte) coreFailureStage {
	for _, prefix := range []string{"tls: ", "tls handshake: ", "remote error: tls: ", "local error: tls: "} {
		if bytes.HasPrefix(cause, []byte(prefix)) && len(cause) > len(prefix) {
			return coreStageTLS
		}
	}
	if bytes.Equal(cause, []byte("reality verification failed")) || bytes.Equal(cause, []byte("apple TLS: handshake failed")) {
		return coreStageTLS
	}
	for _, prefix := range []string{"dial tcp ", "dial tcp4 ", "dial tcp6 "} {
		if detail, ok := bytes.CutPrefix(cause, []byte(prefix)); ok {
			addresses, reason, found := bytes.Cut(detail, []byte(": "))
			if found && len(reason) > 0 && coreTCPAddresses(addresses) {
				return coreStageTCP
			}
		}
	}
	return coreStageUnknown
}

func coreTCPAddresses(addresses []byte) bool {
	source, target, hasSource := bytes.Cut(addresses, []byte("->"))
	if !hasSource {
		_, err := netip.ParseAddrPort(string(source))
		return err == nil
	}
	_, sourceErr := netip.ParseAddrPort(string(source))
	_, targetErr := netip.ParseAddrPort(string(target))
	return sourceErr == nil && targetErr == nil
}
