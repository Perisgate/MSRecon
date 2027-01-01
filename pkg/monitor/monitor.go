// Package monitor streams local resource reports from the Rust msrecon-monitor binary.
package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"time"
)

type Config struct {
	Binary      string
	Interval    time.Duration
	Sensitivity float64
	Count       uint64 // Zero keeps streaming until cancellation.
}

type Process struct {
	ModuleRoot  string  `json:"module_root,omitempty"`
	PID         uint32  `json:"pid"`
	PPID        *uint32 `json:"ppid"`
	StartedUnix uint64  `json:"started_unix"`
	Name        string  `json:"name"`
	Interpreter bool    `json:"interpreter"`
	InlineCode  bool    `json:"inline_code"`
	NoTTY       *bool   `json:"no_tty"`
}

type Finding struct {
	Metric    string   `json:"metric"`
	Reason    string   `json:"reason"`
	Value     float64  `json:"value"`
	Baseline  *float64 `json:"baseline"`
	Threshold float64  `json:"threshold"`
}

type Resource struct {
	Domains  []string           `json:"domains"`
	Metrics  map[string]float64 `json:"metrics"`
	Findings []Finding          `json:"findings"`
	Process  *Process           `json:"process"`
	Events   []string           `json:"events"`
}

type Report struct {
	Version         int                 `json:"version"`
	TimestampMS     int64               `json:"timestamp_ms"`
	ElapsedSeconds  float64             `json:"elapsed_s"`
	Sample          uint64              `json:"sample"`
	Resources       map[string]Resource `json:"resources"`
	Exited          []Process           `json:"exited"`
	AffectedDomains []string            `json:"affected_domains"`
	Warnings        []string            `json:"warnings"`
}

// Stream runs one monitor and calls consume synchronously for each sample.
// Returning an error from consume stops the monitor and propagates the error.
func Stream(ctx context.Context, c Config, consume func(Report) error) error {
	if consume == nil {
		return errors.New("monitor requires a callback")
	}
	if c.Binary == "" {
		c.Binary = "msrecon-monitor"
	}
	if c.Interval == 0 {
		c.Interval = time.Second
	}
	if c.Sensitivity == 0 {
		c.Sensitivity = 1
	}
	if c.Interval < 250*time.Millisecond || c.Interval > time.Hour || !(c.Sensitivity >= 0.1 && c.Sensitivity <= 100) {
		return errors.New("invalid monitor interval or sensitivity")
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(child, c.Binary, strconv.FormatInt(c.Interval.Milliseconds(), 10), strconv.FormatFloat(c.Sensitivity, 'g', -1, 64), strconv.FormatUint(c.Count, 10))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	decoder := json.NewDecoder(stdout)
	var seen uint64
	for {
		var report Report
		err = decoder.Decode(&report)
		if err == io.EOF {
			err = nil
			break
		}
		if err != nil {
			break
		}
		if report.Version != 1 || report.Sample != seen+1 || report.Resources == nil {
			err = errors.New("invalid monitor report or unsupported schema")
			break
		}
		seen++
		if err = consume(report); err != nil {
			break
		}
	}
	if err != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if waitErr != nil {
		return fmt.Errorf("monitor: %w: %s", waitErr, stderr.String())
	}
	if c.Count == 0 || seen != c.Count {
		return io.ErrUnexpectedEOF
	}
	return nil
}
