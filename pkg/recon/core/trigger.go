package core

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/host"
)

type Baseline struct {
	HostID        string `json:"host_id"`
	Platform      string `json:"platform"`
	CPUModel      string `json:"cpu_model"`
	Microcode     string `json:"microcode"`
	BIOSVersion   string `json:"bios_version"`
	SMBIOSVersion string `json:"smbios_version"`
}

func CollectBaseline(ctx context.Context) (*Baseline, error) {
	h, err := host.InfoWithContext(ctx)
	if err != nil {
		return nil, err
	}
	cpus, err := cpu.InfoWithContext(ctx)
	if err != nil || len(cpus) == 0 {
		return nil, fmt.Errorf("failed to get CPU info: %w", err)
	}

	// gopsutil ไม่มี BIOS info → เรียก dmidecode
	biosVer, _ := runCommand("dmidecode", "-s", "bios-version")
	smbiosVer, _ := runCommand("dmidecode", "-s", "bios-release-date")

	return &Baseline{
		HostID:        h.HostID,
		Platform:      h.Platform,
		CPUModel:      cpus[0].ModelName,
		Microcode:     cpus[0].Microcode,
		BIOSVersion:   strings.TrimSpace(biosVer),
		SMBIOSVersion: strings.TrimSpace(smbiosVer),
	}, nil
}

func InspectFirmware(ctx context.Context) (map[string]interface{}, error) {
	result := make(map[string]interface{})

	// ตรวจสอบ Secure Boot status
	secureBoot, _ := runCommand("mokutil", "--sb-state")
	result["secure_boot"] = strings.TrimSpace(secureBoot)

	// ตรวจสอบ UEFI variables ที่ผิดปกติ
	efiVars, _ := runCommand("efivar", "-l")
	result["efi_variables_count"] = len(strings.Split(strings.TrimSpace(efiVars), "\n"))

	// เรียก CHIPSEC (ต้องติดตั้งแยก)
	chipsecOut, err := runCommand("sudo", "python3", "chipsec_main.py", "-m", "common.secureboot.variables")
	if err == nil {
		result["chipsec_secureboot"] = chipsecOut
	}

	return result, nil
}

func DetectAnomalies(ctx context.Context, baseline *Baseline) ([]string, error) {
	var anomalies []string

	current, err := CollectBaseline(ctx)
	if err != nil {
		return nil, err
	}

	// ตรวจ BIOS version drift
	if current.BIOSVersion != baseline.BIOSVersion {
		anomalies = append(anomalies,
			fmt.Sprintf("BIOS version changed: %s → %s",
				baseline.BIOSVersion, current.BIOSVersion))
	}

	// ตรวจ CPU microcode change
	if current.Microcode != baseline.Microcode {
		anomalies = append(anomalies,
			fmt.Sprintf("CPU microcode changed: %s → %s",
				baseline.Microcode, current.Microcode))
	}

	// ตรวจ Platform/HostID mismatch (อาจบ่งชี้ hardware swap)
	if current.HostID != baseline.HostID {
		anomalies = append(anomalies, "HostID mismatch – possible hardware replacement")
	}

	return anomalies, nil
}

func runCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s failed: %w", name, err)
	}
	return string(out), nil
}
