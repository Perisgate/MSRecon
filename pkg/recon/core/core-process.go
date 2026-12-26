package core

import (
	"fmt"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/process"
)

// ProcessUsage holds CPU usage information for a detected process.
type ProcessUsage struct {
	PID        int32
	Name       string
	CPUPercent float64
}

// Result holds the outcome of the suspicious activity check.
type Result struct {
	Suspicious       bool
	Reason           string
	CPUUsagePercent  float64
	LogicalCores     int
	PhysicalCores    int
	Platform         string
	PlatformVersion  string
	KernelVersion    string
	UnknownProcesses []ProcessUsage
}

// defaultKnownProcesses lists OS-level and well-known programs that are
// considered "trusted" by default. Adjust this list to fit your environment.
var defaultKnownProcesses = []string{
	// Windows core
	"system", "system idle process", "registry", "memory compression",
	"smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
	"winlogon.exe", "svchost.exe", "explorer.exe", "taskhostw.exe",
	"dwm.exe", "fontdrvhost.exe", "sihost.exe", "spoolsv.exe",

	// Linux core
	"systemd", "kthreadd", "kworker", "init", "bash", "sh", "zsh",
	"ksoftirqd", "migration", "watchdog",

	// macOS core
	"launchd", "kernel_task", "loginwindow", "windowserver",
}

// CheckSuspiciousCPUActivity inspects CPU usage and reports whether it
// originates from an unknown process rather than from the OS itself or
// any recognized program.
//
// extraKnown: additional process names to treat as trusted.
// cpuThreshold: minimum CPU percentage for an unknown process to be
//
//	considered suspicious. If <= 0, defaults to 5.0.
func CheckSuspiciousCPUActivity(extraKnown []string, cpuThreshold float64) (Result, error) {
	if cpuThreshold <= 0 {
		cpuThreshold = 5.0
	}

	var res Result

	// 1) Operating system information
	hostInfo, err := host.Info()
	if err != nil {
		return res, fmt.Errorf("host.Info: %w", err)
	}
	res.Platform = hostInfo.Platform
	res.PlatformVersion = hostInfo.PlatformVersion
	res.KernelVersion = hostInfo.KernelVersion

	// 2) CPU core counts
	logical, err := cpu.Counts(true)
	if err != nil {
		return res, fmt.Errorf("cpu.Counts(true): %w", err)
	}
	physical, err := cpu.Counts(false)
	if err != nil {
		return res, fmt.Errorf("cpu.Counts(false): %w", err)
	}
	res.LogicalCores = logical
	res.PhysicalCores = physical

	// 3) Overall system CPU usage percentage (sampled over 1 second)
	overallPercents, err := cpu.Percent(time.Second, false)
	if err != nil {
		return res, fmt.Errorf("cpu.Percent: %w", err)
	}
	if len(overallPercents) > 0 {
		res.CPUUsagePercent = overallPercents[0]
	}

	// 4) Build the whitelist
	whitelist := make(map[string]struct{})
	for _, name := range defaultKnownProcesses {
		whitelist[strings.ToLower(name)] = struct{}{}
	}
	for _, name := range extraKnown {
		whitelist[strings.ToLower(name)] = struct{}{}
	}

	// 5) Enumerate all processes
	procs, err := process.Processes()
	if err != nil {
		return res, fmt.Errorf("process.Processes: %w", err)
	}

	var unknown []ProcessUsage
	var totalKnownCPU float64

	for _, p := range procs {
		name, err := p.Name()
		if err != nil {
			// Some processes may not expose their name (insufficient permissions); skip.
			continue
		}

		cpuPct, err := p.CPUPercent()
		if err != nil {
			continue
		}

		if _, known := whitelist[strings.ToLower(name)]; known {
			totalKnownCPU += cpuPct
			continue
		}

		// Unknown process exceeding the threshold
		if cpuPct >= cpuThreshold {
			unknown = append(unknown, ProcessUsage{
				PID:        p.Pid,
				Name:       name,
				CPUPercent: cpuPct,
			})
		}
	}

	res.UnknownProcesses = unknown

	// 6) Decide the result
	if len(unknown) > 0 {
		res.Suspicious = true
		res.Reason = fmt.Sprintf(
			"found %d unknown process(es) using more than %.1f%% CPU: %s",
			len(unknown), cpuThreshold, joinProcessNames(unknown),
		)
		return res, nil
	}

	// Indirect check: if overall CPU is high but known processes account for
	// only a tiny fraction of it, there may be a hidden or kernel-level process.
	if res.CPUUsagePercent >= cpuThreshold {
		expectedMaxKnown := res.CPUUsagePercent * float64(res.LogicalCores)
		if totalKnownCPU < expectedMaxKnown*0.1 {
			res.Suspicious = true
			res.Reason = fmt.Sprintf(
				"overall CPU usage is %.2f%% but known processes account for only %.2f%% "+
					"(expected at least 10%% of overall CPU)",
				res.CPUUsagePercent, totalKnownCPU,
			)
		}
	}

	return res, nil
}

func joinProcessNames(list []ProcessUsage) string {
	parts := make([]string, 0, len(list))
	for _, p := range list {
		parts = append(parts, fmt.Sprintf("%s(PID=%d, CPU=%.2f%%)", p.Name, p.PID, p.CPUPercent))
	}
	return strings.Join(parts, ", ")
}
