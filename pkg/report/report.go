package report

import "fmt"

// สี ANSI
const (
	colorGreen = "\033[32m"
	colorRed   = "\033[31m"
	colorWhite = "\033[97m"
	colorReset = "\033[0m"
)

// Clean = ไม่พบร่องรอย (เขียว)
func Clean(target, detail string) string {
	return fmt.Sprintf("%s✔ %s: %s%s", colorGreen, target, detail, colorReset)
}

// Anomaly = พบสิ่งผิดปกติ (แดง)
func Anomaly(target, detail string) string {
	return fmt.Sprintf("%s✘ %s: %s%s", colorRed, target, detail, colorReset)
}

// Inconclusive = แสกนไม่ครบ / เกิดข้อผิดพลาด / ไม่ฟันธง (ธงขาว)
func Inconclusive(target, detail string) string {
	return fmt.Sprintf("%s%s %s: %s%s", colorWhite, target, detail, colorReset)
}
