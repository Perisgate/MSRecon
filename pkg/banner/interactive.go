package banner

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"github.com/perisgate/msrecon/pkg/report"
	"github.com/spf13/cobra"
)

type scanFinished struct {
	report.Result
	err error
}
type pulse struct{}

func tick() tea.Cmd { return tea.Tick(90*time.Millisecond, func(time.Time) tea.Msg { return pulse{} }) }

// Use one terminal reader across all questions, scanning and export.
type interactive struct {
	output               io.Writer
	ctx                  context.Context
	cancel               context.CancelFunc
	opts                 autoOptions
	form                 *huh.Form
	width, frame         int
	loader               *loading
	completed            *scanFinished
	format, path, notice string
	manual               bool
}

func runInteractive(cmd *cobra.Command) error {
	ctx, cancel := context.WithCancel(cmd.Context())
	defer cancel()
	m := &interactive{output: cmd.OutOrStdout(), ctx: ctx, cancel: cancel, width: 80}
	m.form = m.opts.form()
	_, err := tea.NewProgram(m, tea.WithInput(cmd.InOrStdin()), tea.WithOutput(cmd.OutOrStdout()), tea.WithContext(cmd.Context())).Run()
	if err != nil {
		return err
	}
	if m.manual {
		return runManual(cmd)
	}
	if m.notice != "" {
		fmt.Fprintln(cmd.OutOrStdout(), m.notice)
	}
	if m.completed != nil && m.completed.err != nil {
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		return scanError(m.completed.err)
	}
	return nil
}

func (m *interactive) Init() tea.Cmd { return m.form.Init() }
func (m *interactive) View() tea.View {
	if m.loader != nil {
		p, label := m.loader.state()
		return tea.NewView(barLine(m.width, p, spin(m.frame, label)))
	}
	return tea.NewView(m.form.View())
}
func (m *interactive) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = v.Width
	case scanFinished:
		m.completed = &v
		m.loader = nil
		printReport := tea.Println(strings.Trim(v.Summary(m.output), "\n"))
		if m.ctx.Err() != nil {
			return m, tea.Sequence(printReport, tea.Quit)
		}
		m.form = huh.NewForm(huh.NewGroup(huh.NewSelect[string]().Title("Save this report?").Options(
			huh.NewOption("Finish without saving", "skip"),
			huh.NewOption("JSON · full data", "json"),
			huh.NewOption("Markdown · detailed report", "md"),
		).Value(&m.format)))
		return m, tea.Batch(printReport, m.form.Init(), tea.RequestWindowSize)
	}
	if m.loader != nil {
		switch v := msg.(type) {
		case tea.KeyPressMsg:
			if v.String() == "ctrl+c" {
				m.cancel()
			}
		case pulse:
			m.frame++
			return m, tick()
		}
		return m, nil
	}
	_, cmd := m.form.Update(msg)
	if m.form.State == huh.StateAborted {
		return m, tea.Quit
	}
	if m.form.State != huh.StateCompleted {
		return m, cmd
	}
	if m.completed == nil {
		if m.opts.mode == ModeManual {
			m.manual = true
			return m, tea.Quit
		}
		opts, binary := m.opts.config()
		loader := &loading{monitor: binary != "", label: "Starting"}
		m.loader = loader
		return m, tea.Batch(tick(), func() tea.Msg {
			r, err := inspect(m.ctx, opts, binary, loader)
			return scanFinished{r, err}
		})
	}
	if m.format == "skip" {
		return m, tea.Quit
	}
	var warning tea.Cmd
	if m.path != "" {
		if err := m.completed.Save(m.path, m.format == "md"); err == nil {
			m.notice = fmt.Sprintf("Saved %q", m.path)
			return m, tea.Quit
		} else {
			warning = tea.Printf("Cannot save %q (%q). Choose another path.", m.path, err.Error())
		}
	} else {
		m.path = "msrecon-" + time.Now().Format("20060102-150405") + "." + m.format
	}
	m.form = huh.NewForm(huh.NewGroup(huh.NewInput().Title("Save report to").Value(&m.path)))
	return m, tea.Batch(warning, m.form.Init(), tea.RequestWindowSize)
}
