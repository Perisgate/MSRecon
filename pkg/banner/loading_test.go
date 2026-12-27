package banner

import (
	"bytes"
	"strings"
	"testing"
)

func TestLoading(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	var out bytes.Buffer
	l := &loading{monitor: true, stop: make(chan struct{}), closed: make(chan struct{})}
	l.stage(1, 4, "Lockfiles")
	l.sample(6)
	if p, _ := l.state(); p != .3 {
		t.Fatal(p)
	}
	go l.animate(&out, 90)
	l.waitMonitor()
	l.finish()
	s := out.String()
	if !strings.HasSuffix(s, "\r\033[2K") || strings.ContainsAny(s, "\n") || strings.Contains(s, "100%") || !strings.Contains(s, "░") || !strings.Contains(s, "█") || strings.Contains(s, "\033[1;32m") {
		t.Fatal(s)
	}
}
