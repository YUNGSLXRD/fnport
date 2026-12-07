package main

import (
	"strings"
	"testing"
	"time"
)

const (
	entryIslandDownload = "LogFortIslandDownloadManager: [private-download] Download for "
	entryMatchmaking    = "LogMatchmakingServiceClient: "
	entryTicketRequest  = "ObtainTicket - Sending ticket request: https://example.test/hidden-token"
	entryTicketResponse = "Verbose: ObtainTicket_HttpRequestComplete - Status: "
	entryQueuedMessage  = `Verbose: HandleWebSocketMessage - Received message: "{"payload":{"ticketId":"private-ticket","state":"Queued"},"name":"StatusUpdate"}"`
)

func entryLogLine(stamp, message string) string {
	return "[2026.12.06-21.00." + stamp + "][ 16]" + message + "\r\n"
}

func entrySummary(stamp string, code string) string {
	return gameSummary("2026.12.06-21.00."+stamp, "Private Player - 10s\n"+
		"LinkId [Mnemonic=["+code+"] Version=[latest]]\n"+
		"Call Matchmaking Service - 8s - Failed:\nJoin Session - Immediate - NotExecuted:")
}

func TestFortniteEntryNearStartAndPrivacy(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	log := entryLogLine("01:000", entryIslandDownload+"1111-2222-3333 started") +
		entryLogLine("09:950", entryIslandDownload+"1111-2222-3333 completed successfully") +
		entryLogLine("09:999", entryMatchmaking+entryQueuedMessage) +
		entryLogLine("11:000", entryMatchmaking+entryTicketRequest) +
		entryLogLine("12:000", entryMatchmaking+entryTicketResponse+"200 Response: {private-account}") +
		entryLogLine("13:000", entryMatchmaking+entryQueuedMessage) +
		entryLogLine("14:000", entryIslandDownload+"1111-2222-3334 failed") +
		entryLogLine("15:000", entryMatchmaking+entryQueuedMessage) +
		entrySummary("20:000", "1111-2222-3333") +
		entryLogLine("20:000", entryMatchmaking+entryQueuedMessage)
	got := parseFortniteAttempts([]byte(log), now)
	if len(got) != 1 {
		t.Fatal("wanted one attempt")
	}
	a := got[0]
	if a.entry.download != fortniteDownloadCompleted || a.entry.ticketHTTP != 200 || a.entry.queued != 2 {
		t.Fatalf("unexpected entry facts: %+v", a.entry)
	}
	if !a.from.Equal(time.Date(2026, 12, 6, 21, 0, 10, 0, time.UTC)) || !a.contentFrom().Equal(a.from.Add(-9*time.Second)) {
		t.Fatal("confirmed download did not extend only the content window")
	}
	var b strings.Builder
	a.writeEntry(&b)
	for _, want := range []string{"подтвердил предварительную загрузку острова", "HTTP 200", "(Queued) — 2"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("entry report is missing %q", want)
		}
	}
	for _, private := range []string{"1111-2222-3333", "Private Player", "https://", "private-", "hidden-token", "LinkId"} {
		if strings.Contains(b.String(), private) {
			t.Fatal("raw game data leaked into the entry report")
		}
	}
}

func TestFortniteEntryRetryAndInvalidMessages(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	originalQueue := entryLogLine("11:000", entryMatchmaking+entryTicketRequest) +
		entryLogLine("12:000", entryMatchmaking+entryTicketResponse+"200 Response: secret") +
		entryLogLine("13:000", entryMatchmaking+entryQueuedMessage)
	retry := entryLogLine("14:000", entryMatchmaking+entryTicketRequest) +
		entryLogLine("15:000", entryMatchmaking+entryQueuedMessage) +
		entryLogLine("16:000", "LogNet: "+entryTicketResponse+"200")
	bad := entryLogLine("17:000", entryMatchmaking+entryTicketResponse+"4030")
	otherUpdates := entryLogLine("19:700", entryMatchmaking+`Verbose: HandleWebSocketMessage - Received message: "{"payload":{"state":"Queued"},"name":"Debug"}"`) +
		entryLogLine("19:800", entryMatchmaking+`Verbose: HandleWebSocketMessage - Received message: {"payload":{"state":"Waiting","meta":{"state":"Queued"}},"name":"StatusUpdate"}`)
	newResponse := entryLogLine("19:000", entryMatchmaking+entryTicketResponse+"403 Response: secret")
	okResponse := entryLogLine("19:000", entryMatchmaking+entryTicketResponse+"200 Response: secret") +
		entryLogLine("19:500", entryMatchmaking+entryQueuedMessage)
	for _, tc := range []struct {
		name, response string
		http, queued   int
	}{
		{"awaiting new ticket", "", 0, 0},
		{"new ticket rejected", newResponse, 403, 0},
		{"new queue confirmed", okResponse, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := originalQueue + retry + bad + tc.response + otherUpdates + entrySummary("20:000", "1111-2222-3333")
			got := parseFortniteAttempts([]byte(log), now)
			if len(got) != 1 || got[0].entry.ticketHTTP != tc.http || got[0].entry.queued != tc.queued {
				t.Fatal("ticket and queue events did not reset or validate")
			}
		})
	}
}

func TestFortniteEntrySummaryAndFileBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	const code = "1111-2222-3333"
	log := entryLogLine("08:000", entryIslandDownload+code+" started") +
		entryLogLine("09:000", entryIslandDownload+code+" completed successfully") +
		entryLogLine("09:500", entryMatchmaking+entryTicketResponse+"200 Response: secret") +
		entrySummary("10:000", code) +
		entryLogLine("10:000", entryIslandDownload+code+" failed") +
		entryLogLine("10:000", entryMatchmaking+entryQueuedMessage) +
		entryLogLine("11:000", entryIslandDownload+code+" started") +
		"Log file open, synthetic restart\n" +
		entryLogLine("12:000", entryIslandDownload+code+" completed successfully") +
		entrySummary("20:000", code)
	got := parseFortniteAttempts([]byte(log), now)
	if len(got) != 2 || got[0].entry.download != fortniteDownloadCompleted || got[0].entry.ticketHTTP != 200 ||
		got[0].entry.queued != 0 || got[1].entry.download != fortniteDownloadCompleted || got[1].entry.ticketHTTP != 0 ||
		got[1].entry.queued != 0 || !got[1].contentFrom().Equal(got[1].from) {
		t.Fatal("events were assigned across a summary or file boundary")
	}
}

func TestFortniteEntryNeedsAnIntervalAndMatchingIsland(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	const code = "1111-2222-3333"
	log := entryLogLine("06:999", entryIslandDownload+code+" completed successfully") +
		entryLogLine("13:000", entryIslandDownload+"9999-2222-3333 failed") +
		entryLogLine("14:000", "LogNet: "+entryTicketResponse+"403") +
		entryLogLine("15:000", entryMatchmaking+entryQueuedMessage)
	unknown := gameSummary("2026.12.06-21.00.20:000", "Join Session - 1s - Failed:\nLinkId [Mnemonic=["+code+"]]")
	got := parseFortniteAttempts([]byte(log+unknown), now)
	if len(got) != 1 || !got[0].from.IsZero() || got[0].entry != (fortniteEntry{}) {
		t.Fatal("events were reported without a known interval")
	}
	got = parseFortniteAttempts([]byte(log+entrySummary("20:000", code)), now)
	if len(got) != 1 || got[0].entry.download != fortniteDownloadUnknown ||
		got[0].entry.ticketHTTP != 0 || got[0].entry.queued != 1 {
		t.Fatal("unrelated log events were reported")
	}
	for _, tc := range []struct {
		message string
		state   fortniteDownloadState
	}{
		{"started", fortniteDownloadStarted},
		{"failed", fortniteDownloadFailed},
	} {
		got = parseFortniteAttempts([]byte(log+entryLogLine("16:000", entryIslandDownload+code+" "+tc.message)+entrySummary("20:000", code)), now)
		if len(got) != 1 || got[0].entry.download != tc.state || !got[0].contentFrom().Equal(got[0].from) {
			t.Fatal("an incomplete or failed download extended the content window")
		}
	}
}
