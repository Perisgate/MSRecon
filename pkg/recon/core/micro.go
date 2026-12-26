package core

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/elastic/go-sysinfo"
	"github.com/klauspost/cpuid/v2"
)

// ===========================================================================
// Struct รวมผลลัพธ์ทั้งหมด
// ===========================================================================

type Report struct {
	// จาก golang.org/x/sys/cpu
	InstructionSets CPUFeaturesSys
	// จาก klauspost/cpuid/v2
	CPUID CPUIDInfo
	// จาก elastic/go-sysinfo
	OS OSInfo
	// จาก /proc/cpuinfo + sysfs
	MicrocodeVersion string
}

// ===========================================================================
// 1. golang.org/x/sys/cpu : Instruction Sets & Features
// ===========================================================================

type CPUFeaturesSys struct {
	// x86-64
	HasAVX2   bool
	HasAVX512 bool
	HasAES    bool
	HasSHA    bool
	HasERMS   bool
	HasPOPCNT bool
	HasFMA    bool
	// ARM64
	HasNEON   bool
	HasAESARM bool
	HasSHA1   bool
	HasSHA2   bool
}

// รองรับทุก architecture ในไฟล์เดียว
func DetectCPUFeaturesSys() CPUFeaturesSys {
	return CPUFeaturesSys{
		// x86
		HasAVX2:   cpuid.CPU.Supports(cpuid.AVX2),
		HasAVX512: cpuid.CPU.Supports(cpuid.AVX512F),
		HasAES:    cpuid.CPU.Supports(cpuid.AESNI),
		HasSHA:    cpuid.CPU.Supports(cpuid.SHA),
		HasERMS:   cpuid.CPU.Supports(cpuid.ERMS),
		HasPOPCNT: cpuid.CPU.Supports(cpuid.POPCNT),
		HasFMA:    cpuid.CPU.Supports(cpuid.FMA3),

		// ARM64 — cpuid/v2 ใช้ flag name เดียวกัน
		HasNEON:   cpuid.CPU.Supports(cpuid.ASIMD),
		HasAESARM: cpuid.CPU.Supports(cpuid.AESNI), // shared flag
		HasSHA1:   cpuid.CPU.Supports(cpuid.SHA1),
		HasSHA2:   cpuid.CPU.Supports(cpuid.SHA2),
	}
}

// ===========================================================================
// 2. klauspost/cpuid/v2 : Vendor / Family / Model / Stepping / Features
// ===========================================================================

type CPUIDInfo struct {
	VendorID      string
	BrandName     string
	Family        int
	Model         int
	Stepping      int
	Features      []string
	PhysicalCores int
	LogicalCores  int
}

func DetectCPUIDInfo() CPUIDInfo {
	c := cpuid.CPU
	return CPUIDInfo{
		VendorID:      c.VendorString,
		BrandName:     c.BrandName,
		Family:        c.Family,
		Model:         c.Model,
		Stepping:      c.Stepping,
		Features:      c.FeatureSet(),
		PhysicalCores: c.PhysicalCores,
		LogicalCores:  c.LogicalCores,
	}
}

// ===========================================================================
// 3. elastic/go-sysinfo : OS Info
// ===========================================================================

type OSInfo struct {
	Hostname      string
	Architecture  string
	OSName        string
	OSVersion     string
	KernelVersion string
}

func DetectOSInfo() (OSInfo, error) {
	host, err := sysinfo.Host()
	if err != nil {
		return OSInfo{}, err
	}
	info := host.Info()
	return OSInfo{
		Hostname:      info.Hostname,
		Architecture:  info.Architecture,
		OSName:        info.OS.Name,
		OSVersion:     info.OS.Version,
		KernelVersion: info.KernelVersion,
	}, nil
}

// ===========================================================================
// 4. Microcode : อ่านเวอร์ชันที่โหลดอยู่ + ตรวจสอบไฟล์ต้นฉบับ
// ===========================================================================

// อ่าน microcode revision ปัจจุบันของ CPU
func CurrentMicrocodeVersion() (string, error) {
	// วิธีที่ 1: /proc/cpuinfo
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "microcode") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					return strings.TrimSpace(parts[1]), nil
				}
			}
		}
	}

	// วิธีที่ 2: sysfs
	data, err := os.ReadFile("/sys/devices/system/cpu/microcode/version")
	if err != nil {
		return "", fmt.Errorf("cannot read microcode version: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

// ---- Intel ----

// โครงสร้าง Header ของ Intel Microcode Update (Intel SDM Vol.3A 9.11.1)
type IntelMicrocodeHeader struct {
	HeaderVersion  uint32 // BCD
	UpdateRevision uint32
	Date           uint32
	ProcessorSig   uint32
	Checksum       uint32
	LoaderRevision uint32
	ProcessorFlags uint32
	DataSize       uint32
	TotalSize      uint32
}

func VerifyIntelMicrocode(filePath string) (bool, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return false, err
	}
	if len(data) < 48 {
		return false, fmt.Errorf("file too small")
	}

	hdr := IntelMicrocodeHeader{
		HeaderVersion:  binary.LittleEndian.Uint32(data[0:4]),
		UpdateRevision: binary.LittleEndian.Uint32(data[4:8]),
		Date:           binary.LittleEndian.Uint32(data[8:12]),
		ProcessorSig:   binary.LittleEndian.Uint32(data[12:16]),
		Checksum:       binary.LittleEndian.Uint32(data[16:20]),
		LoaderRevision: binary.LittleEndian.Uint32(data[20:24]),
		ProcessorFlags: binary.LittleEndian.Uint32(data[24:28]),
		DataSize:       binary.LittleEndian.Uint32(data[28:32]),
		TotalSize:      binary.LittleEndian.Uint32(data[32:36]),
	}

	// checksum: ผลรวม DWORD ทั้งไฟล์ต้องเป็น 0
	var sum uint32
	for i := 0; i+4 <= len(data); i += 4 {
		sum += binary.LittleEndian.Uint32(data[i : i+4])
	}
	if sum != 0 {
		return false, fmt.Errorf("Intel checksum mismatch: sum=0x%x", sum)
	}

	curStr, err := CurrentMicrocodeVersion()
	if err != nil {
		return false, err
	}
	curVer, err := strconv.ParseUint(strings.TrimPrefix(curStr, "0x"), 16, 32)
	if err != nil {
		return false, fmt.Errorf("parse running microcode: %w", err)
	}

	if hdr.UpdateRevision != uint32(curVer) {
		return false, fmt.Errorf("revision mismatch: file=0x%x running=0x%x",
			hdr.UpdateRevision, curVer)
	}
	return true, nil
}

// ---- AMD ----

func VerifyAMDMicrocode(filePath, expectedSHA256 string) (bool, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return false, err
	}

	// SHA-256 กับ hash ที่คาดหวัง
	h := sha256.Sum256(data)
	actual := hex.EncodeToString(h[:])
	if expectedSHA256 != "" && !strings.EqualFold(actual, expectedSHA256) {
		return false, fmt.Errorf("AMD SHA-256 mismatch: got=%s want=%s", actual, expectedSHA256)
	}

	// offset ของ revision ขึ้นกับ Family (ค่านี้เป็นตัวอย่าง ปรับตาม CPU จริง)
	if len(data) < 0x14 {
		return false, fmt.Errorf("AMD patch too small")
	}
	fileRev := binary.LittleEndian.Uint32(data[0x10:0x14])

	curStr, err := CurrentMicrocodeVersion()
	if err != nil {
		return false, err
	}
	curVer, err := strconv.ParseUint(strings.TrimPrefix(curStr, "0x"), 16, 32)
	if err != nil {
		return false, fmt.Errorf("parse running microcode: %w", err)
	}

	if fileRev != uint32(curVer) {
		return false, fmt.Errorf("revision mismatch: file=0x%x running=0x%x",
			fileRev, curVer)
	}
	return true, nil
}

// ---- Dispatcher ----

func VerifyMicrocode(filePath, expectedAMDHash string) (bool, error) {
	switch cpuid.CPU.VendorString {
	case "GenuineIntel":
		return VerifyIntelMicrocode(filePath)
	case "AuthenticAMD":
		return VerifyAMDMicrocode(filePath, expectedAMDHash)
	default:
		return false, fmt.Errorf("unsupported CPU vendor: %s", cpuid.CPU.VendorString)
	}
}

// ===========================================================================
// 5. Entry point : เรียกทั้งหมดครั้งเดียว
// ===========================================================================

func CollectReport() (Report, error) {
	osInfo, err := DetectOSInfo()
	if err != nil {
		return Report{}, err
	}
	uc, _ := CurrentMicrocodeVersion()

	return Report{
		InstructionSets:  DetectCPUFeaturesSys(),
		CPUID:            DetectCPUIDInfo(),
		OS:               osInfo,
		MicrocodeVersion: uc,
	}, nil
}
