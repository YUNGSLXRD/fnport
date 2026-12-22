package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gameSummary(stamp, steps string) string {
	return "[" + stamp + "][522]MatchmakingLog: [1234]\r\nMatchmaking Flow Summary: \r\n\r\n" + steps + "\r\n"
}

func TestFortniteReportStagesAndPrivacy(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 1, 0, 0, time.FixedZone("MSK", 3*60*60))
	log := "\ufeff" + gameSummary("2026.12.06-20.59.50:888",
		"\tJoin Session - 6s - Success:\r\n\tTravel To Session - 1ms - Success:") +
		"[2026.12.06-21.00.07:961][522]LogMatchmakingServiceClient: HandleError - Code: 'match.matchmaking_time_limit_exceeded.405'\r\n" +
		"[2026.12.06-21.00.07:962][522]LogNet: RemoteAddr: 192.0.2.15:7712?token=PrivateValue\r\n" +
		gameSummary("2026.12.06-21.00.07:969", "PrivatePlayer - 1m 20s 39ms\r\n\tLinkId [Mnemonic=[1111-2222-3333]]\r\n"+
			"\tCall Matchmaking Service - 1m 17s 908ms - Failed:\r\n\tFind Session - Immediate - NotExecuted:\r\n"+
			"\tJoin Session - Immediate - NotExecuted:\r\n\tTravel To Session - Immediate - NotExecuted:")
	got := parseFortniteAttempts([]byte(log), now)
	if len(got) != 2 || !got[0].travelOK || !got[1].timedOut || !got[1].joinSkipped || got[1].elapsed != 77908*time.Millisecond {
		t.Fatalf("attempts: %+v", got)
	}
	s := defaultSettings()
	report := fortniteSnapshot{}.withFortniteAttempts(newController(s).report(&checkResult{Settings: s, Freeze: "no"}), got)
	for _, want := range []string{"23:59:50", "Этап перехода в игру завершён", "00:00:07", "Истекло время подбора игроков (77,9 с)", "Подключение к сессии не начиналось"} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q", want)
		}
	}
	for _, private := range []string{"PrivatePlayer", "PrivateValue", "192.0.2.15", "?token=PrivateValue", "1111-2222-3333", "LinkId", "MatchmakingLog"} {
		if strings.Contains(report, private) {
			t.Error("raw game data leaked into report")
		}
	}
}

func TestFortniteStageBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	const failed = "Call Matchmaking Service - 1m 20s - Failed:"
	const timeout = "[2026.12.06-21.00.00:000][100]LogMatchmakingServiceClient: HandleError - match.matchmaking_time_limit_exceeded.405\n"
	for _, tt := range []struct{ input, want string }{
		{timeout + gameSummary("2026.12.06-21.00.05:000", failed), "подбор игроков"},
		{timeout + gameSummary("2026.12.06-21.00.01:000", "Join Session - Immediate - NotExecuted:") +
			gameSummary("2026.12.06-21.00.02:000", failed), "подбор игроков"},
		{timeout + gameSummary("2026.12.06-21.00.01:000", "Join Session - 8s - Failed:"), "подключение к сессии"},
		{gameSummary("2026.12.06-21.00.01:000", "Download Content - 500ms - Failed:\nTravel To Session - Immediate - NotExecuted:"), "загрузка контента"},
		{gameSummary("2026.12.06-21.00.01:000", "PrivateStage - Immediate - Failed:"), "неизвестный этап входа"},
	} {
		got := parseFortniteAttempts([]byte(tt.input), now)
		if len(got) != 1 || got[0].failed != tt.want || got[0].timedOut || strings.Contains(got[0].description(), "PrivateStage") {
			t.Errorf("want %q, got %+v", tt.want, got)
		}
	}
	log := gameSummary("2026.12.06-20.30.59:999", failed) + gameSummary("2026.12.06-21.02.00:000", failed) +
		gameSummary("invalid", failed) + gameSummary("2026.12.06-21.00.01:000", "Join Session - Immediate - NotExecuted:") +
		"[2026.12.06-21.00.02:000][100]LogNet: unrelated\n" + failed + "\n" +
		gameSummary("2026.12.06-21.00.03:000", "Travel To Session - 1s - Fai")
	if got := parseFortniteAttempts([]byte(log), now); len(got) != 0 {
		t.Fatalf("stale or incomplete data treated as an outcome: %+v", got)
	}
}

func TestFortnitePartialJoinAndWebSocket(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	log := gameSummary("2026.12.06-21.00.00:000", "Join Session - 1s - Success:\nTravel To Session - 1s - Fai") +
		"[2026.12.06-21.00.01:100][123]LogMatchmakingServiceClient: Verbose: HandleWebSocketMessage match.matchmaking_time_limit_exceeded.405\n" +
		gameSummary("2026.12.06-21.00.01:102", "Call Matchmaking Service - 70s - Failed:")
	got := parseFortniteAttempts([]byte(log), now)
	if len(got) != 2 || !got[0].joinOK || got[0].travelOK || !strings.Contains(got[0].description(), "неизвестен") || !got[1].timedOut {
		t.Fatalf("unexpected partial entry or timeout: %+v", got)
	}
}

func TestRecentFortniteAttemptsFile(t *testing.T) {
	root := t.TempDir()
	t.Setenv("LOCALAPPDATA", root)
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	if got := recentFortniteAttempts(now); len(got) != 0 || !strings.HasPrefix(fortniteSnapshot{}.withFortniteAttempts("base", got), "base") {
		t.Fatal("missing log returned data")
	}
	dir := filepath.Join(root, "FortniteGame", "Saved", "Logs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "FortniteGame.log")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const failed = "Join Session - 8s - Failed:"
	first := gameSummary("2026.12.06-20.31.00:000", failed)
	last := gameSummary("2026.12.06-21.00.00:000", failed)
	write(first + last + strings.Repeat("x", fortniteLogLimit-len(last)))
	if got := recentFortniteAttempts(now); len(got) != 1 || got[0].at.Minute() != 0 {
		t.Fatalf("unexpected log tail: %+v", got)
	}
	write(first + gameSummary("2026.12.06-20.51.00:000", failed) + last)
	if got := recentFortniteAttempts(now); len(got) != 2 || got[0].at.Minute() != 51 || got[1].at.Minute() != 0 {
		t.Fatalf("wanted last two attempts: %+v", got)
	}
	// If Fortnite restarted and active log is now empty, fall back to recent backup log.
	write("Log file open, 12/06/26 21:00:50\r\n")
	backup := filepath.Join(dir, "FortniteGame-backup-2026.12.06-21.00.40.log")
	if err := os.WriteFile(backup, []byte(last), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(backup, now.Add(-time.Minute), now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := recentFortniteAttempts(now); len(got) != 1 || got[0].at.Minute() != 0 {
		t.Fatalf("did not read recent backup log: %+v", got)
	}
}

func TestFortniteStandaloneErrorsWithoutSummary(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	log := "[2026.12.06-21.00.10:123][400]LogFortIslandDownloadManager: Warning: Download for 1111-2222-3333 failed (secret-url)\r\n" +
		"[2026.12.06-21.00.45:456][401]LogMatchmakingServiceClient: Warning: HandleError - Code: 'match.matchmaking_time_limit_exceeded.405'\r\n"
	got := parseFortniteAttempts([]byte(log), now)
	if len(got) != 2 || got[0].entry.download != fortniteDownloadFailed || !got[1].timedOut {
		t.Fatalf("standalone errors not detected: %+v", got)
	}
	report := fortniteSnapshot{}.withFortniteAttempts("base", got)
	if strings.Contains(report, "1111-2222-3333") || strings.Contains(report, "secret-url") {
		t.Fatal("private data leaked from standalone error")
	}
}

// Most parser tests exercise just the two most recent entries.
func parseFortniteAttempts(data []byte, now time.Time) []fortniteAttempt {
	return analyzeFortniteLog(data, now).attempts
}

func recentFortniteAttempts(now time.Time) []fortniteAttempt {
	attempts, _ := recentFortniteLog(now)
	return attempts
}

func TestFortniteTimelineBeforeSummary(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	completed := gameSummary("2026.12.06-21.00.00:000", "Find Session - 100ms - Success:\nTravel To Session - 1s - Success:")
	queue := entryLogLine("02:000", entryMatchmaking+entryTicketRequest) + entryLogLine("02:012", entryMatchmaking+entryTicketResponse+"200 Response: private-data") + entryLogLine("03:012", entryMatchmaking+entryQueuedMessage)
	fail := entryLogLine("04:001", entryMatchmaking+"HandleWebSocketMessage - match.matchmaking_time_limit_exceeded.405") +
		entryLogLine("04:002", entryMatchmaking+"HandleError - match.matchmaking_time_limit_exceeded.405")
	for _, tt := range []struct{ name, extra, want string }{
		{"pending", "", "Подтверждена очередь"},
		{"timeout", fail, "Служба подбора сообщила о таймауте"},
		{"truncated summary", fail + gameSummary("2026.12.06-21.00.04:005", "Call Matchmaking Service - 75s - Fai"), "Служба подбора сообщила о таймауте"},
		{"connection problem", entryLogLine("04:002", entryMatchmaking+"HandleWebSocketConnectionError - private-reason"), "Ошибка соединения со службой подбора"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := analyzeFortniteLog([]byte(completed+queue+tt.extra), now)
			if len(log.attempts) != 2 || len(log.summaries) != 1 || !log.attempts[0].travelOK {
				t.Fatal("missing summary or partial entry")
			}
			rep := fortniteSnapshot{}.withFortniteAttempts("base", log.attempts)
			for _, want := range []string{"Игра нашла сессию", tt.want, "HTTP 200", "(Queued) — 1", "Итоговой сводки нет"} {
				if strings.Count(rep, want) != 1 {
					t.Errorf("want exactly one %q", want)
				}
			}
			if strings.Contains(rep, "private-") || strings.Contains(rep, "https://") || strings.Contains(rep, "таймауте") != strings.Contains(tt.extra, ".405") {
				t.Fatal("unexpected data or timeout")
			}
		})
	}
}

func TestFortniteTimelineNewTicket(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	first := entryLogLine("01:000", entryMatchmaking+entryTicketResponse+"200") + entryLogLine("02:000", entryMatchmaking+entryQueuedMessage)
	retry := entryLogLine("03:000", entryMatchmaking+entryTicketRequest) + entryLogLine("03:001", entryMatchmaking+entryQueuedMessage) + entryLogLine("04:000", entryMatchmaking+entryTicketResponse+"403 Response: private-response")
	got := parseFortniteAttempts([]byte(first+retry), now)
	if len(got) != 1 || got[0].entry.ticketHTTP != 403 || got[0].entry.queued != 0 {
		t.Fatal("retry inherited queue from a different ticket")
	}
	rep := fortniteSnapshot{}.withFortniteAttempts("", got)
	if strings.Count(rep, "HTTP 403") != 1 || strings.Contains(rep, "private-") || strings.Contains(rep, "HTTP 200") {
		t.Fatal("wrong response in report")
	}
}

func TestFortniteTimelineReadStatus(t *testing.T) {
	now := time.Date(2026, 12, 6, 21, 1, 0, 0, time.UTC)
	dir := diagnosticTestLogs(t)
	file := filepath.Join(dir, "FortniteGame.log")
	check := func(want string) {
		t.Helper()
		rep := fortniteSnapshot{}.withRecentFortniteLog("base", now)
		if !strings.HasPrefix(rep, "base") || !strings.Contains(rep, want) || strings.Contains(rep, dir) {
			t.Errorf("expected status %q", want)
		}
	}
	check("Журнал не найден")
	for _, tt := range []struct{ body, want string }{
		{"", "Журнал пуст"},
		{"unrecognized private content", "не распознан"},
		{"[2026.12.06-19.00.00:000][7]LogInit: name", "старше 30 минут"},
		{"[2026.12.06-22.00.00:000][7]LogInit: name", "опережает"},
		{entryLogLine("13:000", "LogInit: name"), "события входа не найдены"},
	} {
		if err := os.WriteFile(file, []byte(tt.body), 0600); err != nil {
			t.Fatal(err)
		}
		check(tt.want)
	}
	if err := os.Rename(file, filepath.Join(dir, "unrelated.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	check("Не удалось прочитать")
	backup := filepath.Join(dir, "FortniteGame-backup-private.log")
	if err := os.WriteFile(backup, []byte(entryLogLine("10:000", entryMatchmaking+entryTicketResponse+"403")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(backup, now, now); err != nil {
		t.Fatal(err)
	}
	check("резервного журнала")
	check("HTTP 403")
}
