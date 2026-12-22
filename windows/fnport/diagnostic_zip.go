package main

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The ZIP is derived from typed counters and known events, never a copy of
// the clipboard report (which includes free-form log lines and adapter names).
func (c *controller) saveDiagnostics(dir string, now time.Time) (string, error) {
	var stats, events strings.Builder
	fmt.Fprintf(&stats, "# fnport %s · %s\n\n", version, now.Format("15:04:05"))
	conn := c.settings().Connection
	mode := "выключено"
	if conn.Enabled {
		mode = "другой туннель"
		if conn.Protocol == "warp" {
			mode = "WARP"
		}
	}
	islands := "выключены"
	if conn.Enabled && conn.EpicIslands {
		islands = "включены"
	}
	fmt.Fprintf(&stats, "Подключение в настройках — %s. Творческие карты — %s.\n\n", mode, islands)
	c.writeGameTraffic(&stats)
	snap := c.fortniteSnapshot()
	events.WriteString("События Fortnite за последние 30 минут. Время местное. Учитываются последние 2 МиБ каждого журнала.\n")
	visitFortniteLogs(now, func(index int, log *fortniteLog) bool {
		if index == 0 {
			events.WriteString("\n## Основной журнал\n")
		} else {
			fmt.Fprintf(&events, "\n## Резервный журнал %d\n", index)
		}
		log.writeTimeline(&events)
		if n := len(log.attempts); n > 0 && log.attempts[n-1].lastEvent != "" {
			events.WriteString("\nУ последних событий нет итоговой сводки входа.\n")
		}
		if len(log.summaries) > 0 {
			events.WriteString("\n### Итоги входа из журнала игры\n")
			events.WriteString(snap.withFortniteAttempts("", log.summaries))
		}
		return false
	})
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "fnport-"+now.Format("20060102-150405")+"-*.zip")
	if err != nil {
		return "", err
	}
	name := f.Name()
	err = writeDiagnostics(f, stats.String(), events.String())
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return filepath.Base(name), nil
}

func writeDiagnostics(dst io.Writer, stats, events string) error {
	z := zip.NewWriter(dst)
	for _, part := range []struct{ name, data string }{{"fnport.md", stats}, {"fortnite.md", events}} {
		file, err := z.Create(part.name)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(file, part.data); err != nil {
			return err
		}
	}
	return z.Close()
}
