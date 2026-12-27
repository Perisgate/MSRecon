package monitor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	for _, c := range []Config{{Interval: time.Millisecond}, {Sensitivity: -1}} {
		if err := Stream(t.Context(), c, func(Report) error { return nil }); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}

func TestMonitorLifecycle(t *testing.T) {
	binary := os.Getenv("MSRECON_MONITOR")
	if binary == "" || runtime.GOOS != "linux" {
		t.Skip("set MSRECON_MONITOR to a built Linux binary")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	shell := exec.CommandContext(ctx, "/bin/sh", "-c", "read line; exit 0")
	stdin, err := shell.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	var found, exited bool
	err = Stream(ctx, Config{Binary: binary, Interval: 300 * time.Millisecond, Count: 4}, func(r Report) error {
		if r.Sample == 1 {
			for _, key := range []string{"cpu", "memory", "process"} {
				if len(r.Resources[key].Metrics) == 0 {
					return errors.New("missing " + key)
				}
			}
			return shell.Start()
		}
		for _, v := range r.Resources {
			p := v.Process
			if p == nil || p.PID != uint32(shell.Process.Pid) || found {
				continue
			}
			if p.PPID == nil || *p.PPID != uint32(os.Getpid()) || !p.InlineCode || !slices.Contains(v.Events, "first_seen") {
				return errors.New("missing shell metadata")
			}
			found = true
			stdin.Close()
			return shell.Wait()
		}
		for _, p := range r.Exited {
			if p.PID == uint32(shell.Process.Pid) {
				exited = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found || !exited {
		t.Fatalf("shell found=%t exited=%t", found, exited)
	}
	stop := errors.New("stop callback")
	if err := Stream(ctx, Config{Binary: binary, Interval: 250 * time.Millisecond}, func(Report) error { return stop }); !errors.Is(err, stop) {
		t.Fatal(err)
	}
}
