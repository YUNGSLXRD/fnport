package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	fortniteLogLimit = 2 << 20
	fortniteWindow   = 30 * time.Minute
)

// Copy uses only the first log with recent activity. Always identify
// backup data so an older attempt isn't mistaken for a new one.
func recentFortniteLog(now time.Time) (attempts []fortniteAttempt, note string) {
	visitFortniteLogs(now, func(index int, log *fortniteLog) bool {
		if index == 0 {
			note = log.note
		}
		if len(log.attempts) == 0 {
			return false
		}
		if index != 0 {
			note += " Показаны события из резервного журнала."
		}
		attempts = log.attempts
		return true
	})
	return attempts, note
}

func inspectFortniteLog(data []byte, err error, now time.Time) *fortniteLog {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return &fortniteLog{note: "Журнал не найден."}
	case err != nil:
		return &fortniteLog{note: "Не удалось прочитать журнал."}
	case len(data) == 0:
		return &fortniteLog{note: "Журнал пуст."}
	}
	return analyzeFortniteLog(data, now)
}

// Index 0 is the active file. Only a fixed numeric label leaves the reader.
func visitFortniteLogs(now time.Time, visit func(int, *fortniteLog) bool) {
	root := os.Getenv("LOCALAPPDATA")
	if root == "" {
		visit(0, inspectFortniteLog(nil, os.ErrNotExist, now))
		return
	}
	dir := filepath.Join(root, "FortniteGame", "Saved", "Logs")
	read := func(index int, name string) bool {
		data, err := readFortniteLogTail(filepath.Join(dir, name))
		return visit(index, inspectFortniteLog(data, err, now))
	}
	if read(0, "FortniteGame.log") {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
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
	slices.SortStableFunc(backups, func(a, b backup) int { return b.mod.Compare(a.mod) })
	for i := 0; i < len(backups) && i < 2; i++ {
		if read(i+1, backups[i].name) {
			return
		}
	}
}

func readFortniteLogTail(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := openFortniteLog(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	if info.Size() == 0 {
		return nil, nil
	}
	buf := make([]byte, min(info.Size(), fortniteLogLimit))
	if _, err = f.ReadAt(buf, info.Size()-int64(len(buf))); err != nil {
		return nil, err
	}
	return buf, nil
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
	lastEvent                               string // fixed label for an event without a flow summary
	findSkipped, findOK                     bool
	elapsed                                 time.Duration
	timedOut, joinSkipped, joinOK, travelOK bool
}

func (a fortniteAttempt) description() string {
	if a.lastEvent != "" {
		return a.lastEvent + ". Итоговой сводки нет."
	}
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

// Parse the summary and the event timeline together. Only complete
// summaries carry a reliable interval for matching routes and game peers.
func analyzeFortniteLog(data []byte, now time.Time) *fortniteLog {
	log := new(fortniteLog)
	cutoff, limit := now.Add(-fortniteWindow), now.Add(5*time.Second)
	var pending fortnitePending
	var attempts []fortniteAttempt
	var sources []fortniteAttemptLog
	var entry []byte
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
			// An empty or half-written summary must not erase the last event.
			pending.tail = nil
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
			entry, lastSummary = nil, time.Time{}
			pending.resetSession()
			lastSummaryLine = lineNumber
			continue
		}
		if len(line) > 24 && line[0] == '[' && line[24] == ']' {
			finish()
			entry, entryLine = line, lineNumber
			at := fortniteTime(line)
			if at.After(log.newest) {
				log.newest = at
			}
			if !at.IsZero() && at.After(lastSummary) && !at.Before(cutoff) && !at.After(limit) {
				pending.observe(line, at.In(now.Location()), log)
			}
		}
		if bytes.HasSuffix(line, []byte("Matchmaking Flow Summary:")) {
			finish()
			if !bytes.Contains(entry, []byte("]MatchmakingLog:")) {
				continue
			}
			at := fortniteTime(entry)
			previous, lastSummary = lastSummary, at
			source = fortniteAttemptLog{previousAt: previous, previousLine: lastSummaryLine, summaryLine: entryLine}
			lastSummaryLine = entryLine
			firstRow = true
			nearTimeout = !pending.timeout.IsZero() && !at.Before(pending.timeout) && at.Sub(pending.timeout) < 5*time.Second
			entry = nil
			pending.resetSession()
			if !at.IsZero() && !at.Before(cutoff) && !at.After(limit) {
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
			if name == "Find Session" {
				current.findSkipped = true
			}
			if name == "Join Session" {
				current.joinSkipped = true
			}
		case "Success:":
			switch name {
			case "Find Session":
				current.findOK = true
			case "Join Session":
				current.joinOK = true
			case "Travel To Session":
				current.travelOK = true
			}
		}
	}
	finish()
	collectFortniteDetails(data, attempts, sources)
	log.summaries = attempts
	log.attempts = append(attempts, pending.tail...)
	if n := len(log.attempts); n > 2 {
		log.attempts = log.attempts[n-2:]
	}
	if len(log.attempts) == 0 {
		switch {
		case log.newest.IsZero():
			log.note = "Формат записей не распознан."
		case log.newest.Before(cutoff):
			log.note = "Последняя запись старше 30 минут."
		case log.newest.After(limit):
			log.note = "Время журнала опережает системные часы."
		default:
			log.note = "За последние 30 минут события входа не найдены."
		}
	}
	return log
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
