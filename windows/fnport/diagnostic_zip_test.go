package main

import (
	"archive/zip"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func diagnosticTestLogs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("LOCALAPPDATA", root)
	dir := filepath.Join(root, "FortniteGame", "Saved", "Logs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func readDiagnosticZIP(t *testing.T, path string) map[string]string {
	t.Helper()
	r, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := make(map[string]string)
	for _, f := range r.File {
		if f.Name != "fnport.md" && f.Name != "fortnite.md" {
			t.Fatal("unexpected filename")
		}
		stream, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(stream)
		stream.Close()
		if err != nil {
			t.Fatal(err)
		}
		got[f.Name] = string(b)
	}
	if len(r.File) != 2 || len(got) != 2 {
		t.Fatal("missing or duplicate entry")
	}
	return got
}

func TestDiagnosticZIPPrivacy(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 34, 0, 0, time.UTC)
	dir := diagnosticTestLogs(t)
	const data = `[2026.12.22-12.31.00:000][100]LogInit: User: Example GivenName
[2026.12.22-12.31.01:000][101]LogNet: LocalAddr: 203.0.113.15
[2026.12.22-12.31.02:000][102]LogFortIslandDownloadManager: [123] Download for 1111-2222-3333 started
[2026.12.22-12.31.06:005][103]LogFortIslandDownloadManager: Download for 1111-2222-3333 completed successfully
[2026.12.22-12.31.07:000][104]LogMatchmakingServiceClient: ObtainTicket - Sending ticket request: https://example.invalid/?ticket=DemoTicket14
[2026.12.22-12.31.08:023][105]LogMatchmakingServiceClient: Verbose: ObtainTicket_HttpRequestComplete - Status: 200 Response: {
 "payload": "TestPayloadOnly",
 "signature": "TestSignatureOnly"
}
[2026.12.22-12.31.09:458][106]LogMatchmakingServiceClient: HandleWebSocketMessage - Received message: {"payload":{"ticketId":"DemoTicket14","state":"Queued"},"name":"StatusUpdate"}
[2026.12.22-12.32.26:731][107]LogMatchmakingServiceClient: HandleWebSocketMessage - match.matchmaking_time_limit_exceeded.405
[2026.12.22-12.32.26:736][108]LogMatchmakingServiceClient: Warning: HandleError - Code: 'match.matchmaking_time_limit_exceeded.405'
[2026.12.22-12.32.27:000][109]LogUnknown: SomeUnknownValue
`
	if err := os.WriteFile(filepath.Join(dir, "FortniteGame.log"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	c := newController(defaultSettings())
	c.err = "PrivateError"
	c.stats.GameFlows, c.stats.Tested, c.stats.Good = 1, 4, 2
	c.history = []flowInfo{{Initial: initialQueue{wait: 4030 * time.Millisecond, packets: 5},
		Server: netip.MustParseAddrPort("34.0.224.1:9038"), GamePort: 51322, Match: true, Out: 71, In: 2, Started: now.Add(-6 * time.Minute)}}
	out := t.TempDir()
	name, err := c.saveDiagnostics(out, now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := c.saveDiagnostics(out, now)
	if err != nil || other == name {
		t.Fatalf("second export: %v", err)
	}
	got := readDiagnosticZIP(t, filepath.Join(out, name))
	all := got["fnport.md"] + got["fortnite.md"]
	for _, s := range []string{"Example", "GivenName", "203.0.113.15", "1111-2222-3333", "example.invalid", "DemoTicket14", "TestPayloadOnly", "TestSignatureOnly", "SomeUnknownValue", "PrivateError", "34.0.224.1", "51322"} {
		if strings.Contains(all, s) {
			t.Errorf("unexpected private field %s", s)
		}
	}
	for _, s := range []string{"Предзагрузка завершена", "HTTP 200", "Подтверждена очередь", "12:32:26.731", "До первой отправки 4030 мс, в очереди 5, не поместилось 0",
		"порт сервера 9038, отправок 71, ответов 2, смен порта 0 · Google Cloud · europe-west3"} {
		if !strings.Contains(all, s) {
			t.Errorf("missing %s", s)
		}
	}
	if strings.Count(all, "таймауте") != 1 || strings.Contains(all, "Истекло время подбора") {
		t.Fatal("duplicate timeout")
	}
}

func TestDiagnosticZIPRecentLogs(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 34, 0, 0, time.UTC)
	dir := diagnosticTestLogs(t)
	for i := 1; i <= 3; i++ {
		path := filepath.Join(dir, fmt.Sprintf("FortniteGame-backup-Private%d.log", i))
		body := gameSummary(fmt.Sprintf("2026.12.22-12.31.0%d:000", i), "PrivateStep - 1s - Failed:")
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		at := now.Add(-time.Duration(i) * time.Minute)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	name, err := newController(defaultSettings()).saveDiagnostics(out, now)
	if err != nil {
		t.Fatal(err)
	}
	s := readDiagnosticZIP(t, filepath.Join(out, name))["fortnite.md"]
	if !strings.Contains(s, "Журнал не найден") || !strings.Contains(s, "12:31:01") || !strings.Contains(s, "12:31:02") || strings.Contains(s, "12:31:03") || strings.Contains(s, "Private") {
		t.Fatal("incorrect log selection or filtering")
	}
}

func TestDiagnosticTimelineLimits(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 34, 0, 0, time.UTC)
	var result strings.Builder
	const old = "[2026.12.22-11.31.00:000][1]LogFortIslandDownloadManager: Download for 1111-2222-3333 failed\n"
	analyzeFortniteLog([]byte(old), now).writeTimeline(&result)
	if !strings.Contains(result.String(), "старше 30 минут") {
		t.Fatal("old logs must be identified")
	}
	result.Reset()
	const line = "[2026.12.22-12.31.00:000][1]LogFortIslandDownloadManager: Download for 1111-2222-3333 started\n"
	analyzeFortniteLog([]byte(old+strings.Repeat(line, 101)), now).writeTimeline(&result)
	if strings.Count(result.String(), "Началась") != 100 || strings.Contains(result.String(), "Ошибка предзагрузки") {
		t.Fatal("event bound not respected")
	}
}

type diagnosticErrorWriter struct{}

func (diagnosticErrorWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestDiagnosticZIPWriteFailure(t *testing.T) {
	if err := writeDiagnostics(diagnosticErrorWriter{}, "stats", "events"); err == nil {
		t.Fatal("missing write failure")
	}
	t.Setenv("LOCALAPPDATA", "")
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if name, err := newController(defaultSettings()).saveDiagnostics(path, time.Now()); name != "" || err == nil {
		t.Fatal("reported success for invalid output directory")
	}
}

func TestDiagnosticZIPAfterEarlierSummary(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 34, 0, 0, time.UTC)
	dir := diagnosticTestLogs(t)
	body := gameSummary("2026.12.22-12.31.02:000", "Travel To Session - 1s - Success:") +
		"[2026.12.22-12.33.00:005][120]LogMatchmakingServiceClient: ObtainTicket - Sending ticket request\n" +
		"[2026.12.22-12.33.01:000][121]LogMatchmakingServiceClient: ObtainTicket_HttpRequestComplete - Status: 503 Response: {}\n"
	if err := os.WriteFile(filepath.Join(dir, "FortniteGame.log"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	name, err := newController(defaultSettings()).saveDiagnostics(out, now)
	if err != nil {
		t.Fatal(err)
	}
	report := readDiagnosticZIP(t, filepath.Join(out, name))["fortnite.md"]
	if !strings.Contains(report, "12:31:02") || !strings.Contains(report, "12:33:01.000") || !strings.Contains(report, "HTTP 503") {
		t.Fatal("incomplete attempt lost after an earlier summary")
	}
}
