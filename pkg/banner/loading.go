package banner

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"charm.land/bubbles/v2/progress"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"
)

const runtimeSamples = 12

// Progress is measured in scan stages. The concurrent monitor contributes
// one stage, divided across its samples. The spinner remains live during I/O.
type loading struct {
	mu                   sync.Mutex
	done, total, samples int
	label                string
	monitor              bool
	stop                 chan struct{}
	closed               chan struct{}
}

func startLoading(w io.Writer, monitor bool) *loading {
	f, ok := w.(*os.File)
	if !ok || !term.IsTerminal(f.Fd()) || os.Getenv("TERM") == "dumb" {
		return nil
	}
	width, _, _ := term.GetSize(f.Fd())
	if width <= 0 {
		width = 80
	}
	l := &loading{monitor: monitor, label: "Starting", stop: make(chan struct{}), closed: make(chan struct{})}
	go l.animate(w, width)
	return l
}

func (l *loading) stage(done, total int, label string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.done, l.total, l.label = done, total, label
}

func (l *loading) sample(n int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.samples = n
}

func (l *loading) waitMonitor() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.done, l.label = l.total, "Monitor"
}

func (l *loading) finish() {
	if l == nil {
		return
	}
	close(l.stop)
	<-l.closed
}

func (l *loading) state() (float64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	done, total := float64(l.done), float64(l.total)
	if l.monitor {
		done += float64(l.samples) / runtimeSamples
		total++
	}
	return min(.99, done/max(1, total)), l.label
}

func (l *loading) animate(w io.Writer, width int) {
	defer close(l.closed)
	ticker := time.NewTicker(90 * time.Millisecond)
	defer ticker.Stop()
	draw := func(p float64, label string) { fmt.Fprintf(w, "\r\033[2K%s", barLine(width, p, label)) }
	for i := 0; ; i++ {
		p, label := l.state()
		draw(p, spin(i, label))
		select {
		case <-l.stop:
			fmt.Fprint(w, "\r\033[2K")
			return
		case <-ticker.C:
		}
	}
}

func spin(i int, label string) string {
	frames := []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
	return string(frames[i%len(frames)]) + " " + label
}

func barLine(width int, p float64, label string) string {
	bar := progress.New(progress.WithWidth(min(50, max(4, width-34))), progress.WithFillCharacters('█', '░'), progress.WithoutPercentage())
	_, noColor := os.LookupEnv("NO_COLOR")
	blocks := ansi.Strip(bar.ViewAs(p))
	if !noColor {
		blocks = "\033[1;32m" + blocks + "\033[0m"
	}
	line := fmt.Sprintf("%s %3d%% | MSRecon  %s", blocks, int(100*p), label)
	if width < 36 {
		line = fmt.Sprintf("%d%% %s", int(100*p), label)
	}
	return ansi.Truncate(line, max(1, width-1), "")
}
