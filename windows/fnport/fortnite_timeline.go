package main

import (
	"bytes"
	"fmt"
	"strings"
	"time"
)

// Both reports use the same local scan. Keep only fixed labels, numeric
// results and timestamps in the timeline, never a slice of the input.
type fortniteLog struct {
	attempts, summaries []fortniteAttempt
	note                string
	newest              time.Time
	recent              [100]fortniteEvent
	count               int
}

type fortniteEvent struct {
	at    time.Time
	label string
}

func (log *fortniteLog) writeTimeline(out *strings.Builder) {
	if log.note != "" {
		fmt.Fprintln(out, log.note)
	}
	if log.count > len(log.recent) {
		fmt.Fprintf(out, "Показаны последние %d событий.\n", len(log.recent))
	}
	for i := max(0, log.count-len(log.recent)); i < log.count; i++ {
		e := log.recent[i%len(log.recent)]
		fmt.Fprintf(out, "- %s · %s\n", e.at.Format("15:04:05.000"), e.label)
	}
}

// Pending entries have no reliable time interval. Never use them to
// infer peer addresses or a connection route. A summary supersedes them.
type fortnitePending struct {
	tail    []fortniteAttempt
	ticket  fortniteEntry
	request fortniteAttemptLog
	timeout time.Time
}

func (p *fortnitePending) resetSession() {
	p.ticket, p.request, p.timeout = fortniteEntry{}, fortniteAttemptLog{}, time.Time{}
}

func (p *fortnitePending) observe(line []byte, at time.Time, log *fortniteLog) {
	if len(line) < 32 || line[25] != '[' {
		return
	}
	_, rest, ok := bytes.Cut(line[26:], []byte("]"))
	if !ok {
		return
	}
	cat, body, ok := bytes.Cut(rest, []byte(":"))
	if !ok {
		return
	}
	a := fortniteAttempt{at: at}
	var label string
	switch string(cat) {
	case "LogFortIslandDownloadManager":
		m := fortniteDownload.FindSubmatch(fortniteLogMessage(body))
		if m == nil {
			return
		}
		switch string(m[2]) {
		case "started":
			label = "Началась предзагрузка острова"
		case "completed successfully":
			label = "Предзагрузка завершена"
		case "failed":
			label = "Ошибка предзагрузки"
			a.failed = fortniteStages["Download Content"]
			a.entry.download = fortniteDownloadFailed
		}
	case "LogMatchmakingServiceClient":
		msg := fortniteLogMessage(body)
		switch {
		case bytes.HasPrefix(msg, []byte("StartMatchmaking -")):
			p.resetSession()
			label = "Начался подбор"
		case bytes.HasPrefix(msg, []byte("HandleWebSocketConnectionError")):
			label = "Ошибка соединения со службой подбора"
			a.failed = fortniteStages["Call Matchmaking Service"]
		case bytes.HasPrefix(msg, []byte("HandleWebSocketConnected")):
			label = "Соединение со службой подбора установлено"
		case (bytes.HasPrefix(msg, []byte("HandleError")) || bytes.HasPrefix(msg, []byte("HandleWebSocketMessage"))) &&
			bytes.Contains(msg, []byte("match.matchmaking_time_limit_exceeded.405")):
			// The WebSocket message and HandleError normally name the same timeout.
			if !p.timeout.IsZero() && !at.Before(p.timeout) && at.Sub(p.timeout) < time.Second {
				return
			}
			p.timeout = at
			label = "Служба подбора сообщила о таймауте"
			a.failed, a.timedOut = fortniteStages["Call Matchmaking Service"], true
		default:
			switch p.ticket.observeTicket(&p.request, body) {
			case ticketRequested:
				p.timeout = time.Time{}
				label = "Запрошен билет"
			case ticketResponse:
				label = fmt.Sprintf("Ответ на запрос билета — HTTP %d", p.ticket.ticketHTTP)
			case ticketQueued:
				label = "Подтверждена очередь"
			default:
				return
			}
		}
		a.entry = p.ticket
		if a.timedOut {
			p.ticket = fortniteEntry{}
			p.request = fortniteAttemptLog{}
		}
	default:
		return
	}
	log.recent[log.count%len(log.recent)] = fortniteEvent{at, label}
	log.count++
	a.lastEvent = label
	// In the short report keep one progress record until an explicit error.
	// A retry can follow that error without a summary for the first attempt.
	n := len(p.tail)
	if n > 0 && p.tail[n-1].failed == "" {
		p.tail[n-1] = a
		return
	}
	if n == 2 {
		p.tail[0] = p.tail[1]
		p.tail = p.tail[:1]
	}
	p.tail = append(p.tail, a)
}
