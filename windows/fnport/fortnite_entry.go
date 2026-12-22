package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const fortnitePreloadGrace = 3 * time.Second

var (
	fortniteLinkCode = regexp.MustCompile(`^LinkId[ \t]+\[Mnemonic=\[([0-9]{4}-[0-9]{4}-[0-9]{4})\]`)
	fortniteDownload = regexp.MustCompile(`^(?:\[[^\]]+\][ \t]+)?Download for ([0-9]{4}-[0-9]{4}-[0-9]{4}) (started|completed successfully|failed)\b`)
)

// Kept only for the two scans. The island code refers to the original log.
type fortniteAttemptLog struct {
	previousAt, islandStarted time.Time
	previousLine, summaryLine int
	islandCode                []byte
	awaitingTicket            bool
}

type fortniteDownloadState uint8

const (
	fortniteDownloadUnknown fortniteDownloadState = iota
	fortniteDownloadStarted
	fortniteDownloadCompleted
	fortniteDownloadFailed
)

type fortniteEntry struct {
	preloadFrom time.Time
	download    fortniteDownloadState
	ticketHTTP  int
	queued      int
}

func fortniteLogMessage(body []byte) []byte {
	body = bytes.TrimSpace(body)
	level, message, _ := bytes.Cut(body, []byte(":"))
	switch string(level) {
	case "Verbose", "VeryVerbose", "Warning", "Error", "Display", "Log":
		return bytes.TrimSpace(message)
	}
	return body
}

func (a *fortniteAttempt) observeIsland(source *fortniteAttemptLog, at time.Time, body []byte) {
	if source.islandCode == nil || at.Before(a.from.Add(-fortniteWindow)) {
		return
	}
	match := fortniteDownload.FindSubmatch(fortniteLogMessage(body))
	if match == nil || !bytes.Equal(match[1], source.islandCode) {
		return
	}
	beforePreload := at.Before(a.from.Add(-fortnitePreloadGrace))
	switch string(match[2]) {
	case "started":
		source.islandStarted = at
		if !beforePreload {
			a.entry.download = fortniteDownloadStarted
			a.entry.preloadFrom = time.Time{}
		}
	case "completed successfully", "failed":
		start := source.islandStarted
		source.islandStarted = time.Time{}
		if beforePreload {
			return
		}
		a.entry.preloadFrom = time.Time{}
		if bytes.Equal(match[2], []byte("failed")) {
			a.entry.download = fortniteDownloadFailed
			return
		}
		a.entry.download = fortniteDownloadCompleted
		if !start.IsZero() && !start.After(at) && start.Before(a.from) {
			a.entry.preloadFrom = start
		}
	}
}

type ticketEvent uint8

const (
	ticketUnrelated ticketEvent = iota
	ticketRequested
	ticketResponse
	ticketQueued
)

func (e *fortniteEntry) observeTicket(source *fortniteAttemptLog, body []byte) ticketEvent {
	body = fortniteLogMessage(body)
	const request = "ObtainTicket - Sending ticket request"
	switch {
	case bytes.Equal(body, []byte(request)), bytes.HasPrefix(body, []byte(request+":")):
		e.ticketHTTP, e.queued = 0, 0
		source.awaitingTicket = true
		return ticketRequested
	case bytes.HasPrefix(body, []byte("ObtainTicket_HttpRequestComplete - Status:")):
		status := bytes.TrimSpace(body[len("ObtainTicket_HttpRequestComplete - Status:"):])
		if len(status) < 3 || (len(status) > 3 && status[3] != ' ' && status[3] != '\t') {
			return ticketUnrelated
		}
		if code, err := strconv.Atoi(string(status[:3])); err == nil && code >= 100 && code <= 599 {
			e.ticketHTTP = code
			source.awaitingTicket = false
			return ticketResponse
		}
	case bytes.HasPrefix(body, []byte("HandleWebSocketMessage - Received message:")):
		if source.awaitingTicket || (e.ticketHTTP != 0 && (e.ticketHTTP < 200 || e.ticketHTTP >= 300)) {
			return ticketUnrelated
		}
		var update struct {
			Name    string `json:"name"`
			Payload struct {
				State string `json:"state"`
			} `json:"payload"`
		}
		message := bytes.TrimSpace(body[len("HandleWebSocketMessage - Received message:"):])
		// In the game log the JSON object can be wrapped in literal quotes.
		if len(message) >= 2 && message[0] == '"' && message[len(message)-1] == '"' {
			message = message[1 : len(message)-1]
		}
		if json.Unmarshal(message, &update) == nil && update.Name == "StatusUpdate" && update.Payload.State == "Queued" {
			e.queued++
			return ticketQueued
		}
	}
	return ticketUnrelated
}

func (a fortniteAttempt) contentFrom() time.Time {
	if !a.entry.preloadFrom.IsZero() {
		return a.entry.preloadFrom
	}
	return a.from
}

func (a fortniteAttempt) writeEntry(b *strings.Builder) {
	switch a.entry.download {
	case fortniteDownloadStarted:
		b.WriteString("Fortnite начал загрузку острова. Итог загрузки за эту попытку неизвестен.\n")
	case fortniteDownloadCompleted:
		b.WriteString("Fortnite подтвердил предварительную загрузку острова.\n")
	case fortniteDownloadFailed:
		b.WriteString("Fortnite сообщил об ошибке предварительной загрузки острова.\n")
	}
	if a.entry.ticketHTTP != 0 {
		fmt.Fprintf(b, "Ответ на запрос билета подбора — HTTP %d.\n", a.entry.ticketHTTP)
	}
	if a.entry.queued != 0 {
		fmt.Fprintf(b, "Подтверждения очереди (Queued) — %d.\n", a.entry.queued)
	}
}
