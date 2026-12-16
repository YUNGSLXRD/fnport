package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	fortniteLogLimit = 2 << 20
	fortniteWindow   = 30 * time.Minute
)

// Only the report button reads this file. Read a bounded snapshot, even if
// Fortnite keeps appending to the log while the report is being prepared.
// If the player already restarted Fortnite before copying the report, fall back
// to the newest recent backup log in the same folder.
func recentFortniteAttempts(now time.Time) []fortniteAttempt {
	root := os.Getenv("LOCALAPPDATA")
	if root == "" {
		return nil
	}
	dir := filepath.Join(root, "FortniteGame", "Saved", "Logs")
	if got := readFortniteLogFile(filepath.Join(dir, "FortniteGame.log"), now); len(got) > 0 {
		return got
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type backup struct {
		name string
		mod  time.Time
	}
	var backups []backup
	cutoff := now.Add(-fortniteWindow - 5*time.Minute)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "FortniteGame-backup-") || !strings.HasSuffix(name, ".log") {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.ModTime().Before(cutoff) {
			continue
		}
		backups = append(backups, backup{name: name, mod: info.ModTime()})
	}
	for i := 0; i < len(backups); i++ {
		for j := i + 1; j < len(backups); j++ {
			if backups[j].mod.After(backups[i].mod) {
				backups[i], backups[j] = backups[j], backups[i]
			}
		}
	}
	for i := 0; i < len(backups) && i < 2; i++ {
		if got := readFortniteLogFile(filepath.Join(dir, backups[i].name), now); len(got) > 0 {
			return got
		}
	}
	return nil
}

func readFortniteLogFile(path string, now time.Time) []fortniteAttempt {
	f, err := openFortniteLog(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil
	}
	buf := make([]byte, min(info.Size(), fortniteLogLimit))
	offset := info.Size() - int64(len(buf))
	if _, err := f.ReadAt(buf, offset); err != nil {
		return nil
	}
	// A partial first entry is ignored unless it has a full timestamp and category.
	return parseFortniteAttempts(buf, now)
}

// No text supplied by the game (names, IDs, URLs, tokens) goes into a report.
// Even an unfamiliar failed step gets a fixed label.
var fortniteStages = map[string]string{
	"Matchmaking Begin":                              "начало подбора",
	"Refresh MCP Profiles":                           "обновление профиля",
	"Validity Checks":                                "проверка условий входа",
	"QosUpdate":                                      "проверка качества связи",
	"Anticheat":                                      "проверка античита",
	"Install Game Features":                          "установка компонентов игры",
	"Request Reservation":                            "запрос места",
	"Wait For World Session":                         "ожидание игровой сессии",
	"Find World Session":                             "поиск игровой сессии",
	"Request World Token":                            "запрос доступа к сессии",
	"Call Matchmaking Service":                       "подбор игроков",
	"Find Session":                                   "поиск сессии",
	"Query Session Encryption Key":                   "получение ключа сессии",
	"Query User Session ID Tokens":                   "получение токенов сессии",
	"Reserve Position Within Existing Session":       "бронирование места в сессии",
	"Refresh Auth Tokens":                            "обновление авторизации",
	"Join Session":                                   "подключение к сессии",
	"Download Content":                               "загрузка контента",
	"Wait For Server Initialization":                 "ожидание запуска сервера",
	"Wait For Non Local Party Members Before Travel": "ожидание участников группы",
	"Loading Screen":                                 "экран загрузки",
	"Travel To Session":                              "переход в игру",
}

type fortniteAttempt struct {
	from, at                                time.Time
	entry                                   fortniteEntry
	peers                                   []netip.AddrPort // temporary, never rendered verbatim
	morePeers                               bool
	failed                                  string // localized label only
	elapsed                                 time.Duration
	timedOut, joinSkipped, joinOK, travelOK bool
}

func (a fortniteAttempt) description() string {
	if a.failed == "" {
		if a.travelOK {
			return "Этап перехода в игру завершён."
		}
		return "Подключение к сессии прошло. Итог перехода в игру неизвестен."
	}
	msg := "Сбой на этапе «" + a.failed + "»"
	if a.timedOut {
		msg = "Истекло время подбора игроков"
	}
	if a.elapsed > 0 && a.elapsed < time.Second {
		msg += fmt.Sprintf(" (%d мс)", a.elapsed.Milliseconds())
	} else if a.elapsed >= time.Second {
		msg += " (" + strings.Replace(fmt.Sprintf("%.1f", a.elapsed.Seconds()), ".", ",", 1) + " с)"
	}
	msg += "."
	if a.joinSkipped {
		msg += " Подключение к сессии не начиналось."
	}
	return msg
}

// Fortnite uses UTC [YYYY.MM.DD-HH.MM.SS:mmm]. Keep millisecond precision
// when matching a service error to the summary that immediately follows it.
func fortniteTime(line []byte) time.Time {
	if len(line) < 25 || line[0] != '[' || line[20] != ':' || line[24] != ']' {
		return time.Time{}
	}
	t, _ := time.Parse("2006.01.02-15.04.05.000", string(line[1:20])+"."+string(line[21:24]))
	return t
}

func parseFortniteAttempts(data []byte, now time.Time) []fortniteAttempt {
	var attempts []fortniteAttempt
	var sources []fortniteAttemptLog
	var entry []byte
	var timeout time.Time
	var current fortniteAttempt
	var source fortniteAttemptLog
	var nearTimeout, firstRow bool
	var previous, lastSummary time.Time
	var lineNumber, entryLine, lastSummaryLine int
	finish := func() {
		if current.failed != "" || current.joinOK || current.travelOK {
			if len(attempts) == 2 {
				attempts = attempts[1:]
				sources = sources[1:]
			}
			attempts = append(attempts, current)
			sources = append(sources, source)
		}
		current = fortniteAttempt{}
		source = fortniteAttemptLog{}
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	for raw := range bytes.Lines(data) {
		lineNumber++
		line := bytes.TrimSpace(raw)
		if bytes.HasPrefix(line, []byte("Log file open,")) || bytes.HasPrefix(line, []byte("Log file closed,")) {
			finish()
			entry, timeout, lastSummary = nil, time.Time{}, time.Time{}
			lastSummaryLine = lineNumber
			continue
		}
		if len(line) > 24 && line[0] == '[' && line[24] == ']' {
			finish()
			entry, entryLine = line, lineNumber
			if bytes.Contains(line, []byte("LogMatchmakingServiceClient:")) &&
				(bytes.Contains(line, []byte("HandleError")) || bytes.Contains(line, []byte("HandleWebSocketMessage"))) &&
				bytes.Contains(line, []byte("match.matchmaking_time_limit_exceeded.405")) {
				timeout = fortniteTime(line)
			}
		}
		if bytes.HasSuffix(line, []byte("Matchmaking Flow Summary:")) {
			finish()
			if !bytes.Contains(entry, []byte("]MatchmakingLog:")) {
				timeout = time.Time{}
				continue
			}
			at := fortniteTime(entry)
			previous, lastSummary = lastSummary, at
			source = fortniteAttemptLog{previousAt: previous, previousLine: lastSummaryLine, summaryLine: entryLine}
			lastSummaryLine = entryLine
			firstRow = true
			nearTimeout = !timeout.IsZero() && !at.Before(timeout) && at.Sub(timeout) < 5*time.Second
			entry, timeout = nil, time.Time{}
			if !at.IsZero() && !at.Before(now.Add(-fortniteWindow)) && !at.After(now.Add(5*time.Second)) {
				current.at = at.In(now.Location())
			}
			continue
		}
		if current.at.IsZero() || len(line) == 0 {
			continue
		}
		if firstRow {
			firstRow = false
			current.setInterval(line, previous)
		}
		if source.islandCode == nil && bytes.HasPrefix(line, []byte("LinkId")) {
			if match := fortniteLinkCode.FindSubmatch(line); match != nil {
				source.islandCode = match[1]
			}
		}
		if len(line) > 180 {
			continue
		}
		name, rest, ok := strings.Cut(string(line), " - ")
		if !ok || name == "" {
			continue
		}
		span, status, ok := strings.Cut(rest, " - ")
		if !ok {
			continue
		}
		duration, err := time.ParseDuration(strings.ReplaceAll(span, " ", ""))
		if span != "Immediate" && (err != nil || duration < 0 || duration > time.Hour) {
			continue
		}
		switch status {
		case "Failed:":
			if current.failed == "" {
				current.failed = fortniteStages[name]
				if current.failed == "" {
					current.failed = "неизвестный этап входа"
				}
				current.elapsed = duration
				current.timedOut = nearTimeout && name == "Call Matchmaking Service"
			}
		case "NotExecuted:":
			if name == "Join Session" {
				current.joinSkipped = true
			}
		case "Success:":
			switch name {
			case "Join Session":
				current.joinOK = true
			case "Travel To Session":
				current.travelOK = true
			}
		}
	}
	finish()
	collectFortniteDetails(data, attempts, sources)
	if len(attempts) == 0 {
		attempts = parseStandaloneFortniteErrors(data, now)
	}
	return attempts
}

// Fallback when the game closed or aborted before writing Matchmaking Flow Summary:
// still report fixed localized labels for standalone matchmaking timeouts or island
// download failures within fortniteWindow, without copying any raw game text.
func parseStandaloneFortniteErrors(data []byte, now time.Time) []fortniteAttempt {
	var attempts []fortniteAttempt
	add := func(a fortniteAttempt) {
		if len(attempts) == 2 {
			attempts = attempts[1:]
		}
		attempts = append(attempts, a)
	}
	for raw := range bytes.Lines(data) {
		line := bytes.TrimSpace(raw)
		if len(line) < 32 || line[0] != '[' || line[25] != '[' {
			continue
		}
		at := fortniteTime(line)
		if at.IsZero() || at.Before(now.Add(-fortniteWindow)) || at.After(now.Add(5*time.Second)) {
			continue
		}
		_, rest, ok := bytes.Cut(line[26:], []byte("]"))
		if !ok {
			continue
		}
		category, body, _ := bytes.Cut(rest, []byte(":"))
		switch string(category) {
		case "LogMatchmakingServiceClient":
			if (bytes.Contains(body, []byte("HandleError")) || bytes.Contains(body, []byte("HandleWebSocketMessage"))) &&
				bytes.Contains(body, []byte("match.matchmaking_time_limit_exceeded.405")) {
				add(fortniteAttempt{at: at.In(now.Location()), failed: fortniteStages["Call Matchmaking Service"], timedOut: true})
			}
		case "LogFortIslandDownloadManager":
			if match := fortniteDownload.FindSubmatch(fortniteLogMessage(body)); match != nil && bytes.Equal(match[2], []byte("failed")) {
				add(fortniteAttempt{
					at:     at.In(now.Location()),
					failed: fortniteStages["Download Content"],
					entry:  fortniteEntry{download: fortniteDownloadFailed},
				})
			}
		}
	}
	return attempts
}

// Use the existing second scan for both the attempt's endpoints and entry events.
func collectFortniteDetails(data []byte, attempts []fortniteAttempt, sources []fortniteAttemptLog) {
	if len(attempts) == 0 {
		return
	}
	lineNumber := 0
	for raw := range bytes.Lines(data) {
		lineNumber++
		if lineNumber >= sources[len(sources)-1].summaryLine {
			break
		}
		if len(raw) < 32 || raw[0] != '[' || raw[25] != '[' {
			continue
		}
		_, rest, ok := bytes.Cut(raw[26:], []byte("]"))
		if !ok {
			continue
		}
		category, body, _ := bytes.Cut(rest, []byte(":"))
		switch string(category) {
		case "LogFortIslandDownloadManager", "LogMatchmakingServiceClient",
			"LogNet", "LogNetCore", "LogNetConnection", "LogBeacon", "LogHandshake", "LogOnlineSession", "LogSockets", "LogContentBeaconV2":
		default:
			continue
		}
		at := fortniteTime(raw)
		for i := range attempts {
			a, source := &attempts[i], &sources[i]
			if a.from.IsZero() || lineNumber <= source.previousLine || lineNumber >= source.summaryLine ||
				!at.After(source.previousAt) || at.After(a.at) {
				continue
			}
			switch {
			case string(category) == "LogFortIslandDownloadManager":
				a.observeIsland(source, at, body)
			case at.Before(a.from):
				continue
			case string(category) == "LogMatchmakingServiceClient":
				a.entry.observeTicket(source, body)
			case !a.morePeers:
				a.observePeers(body)
			}
		}
	}
}
