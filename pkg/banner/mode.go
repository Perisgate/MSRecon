package banner

import (
	"fmt"

	"charm.land/huh/v2"
)

type Mode string

const (
	ModeManual     Mode = "manual"
	ModeAutoScript Mode = "auto"
)

func modeField(selectedMode *Mode) *huh.Select[Mode] {
	return huh.NewSelect[Mode]().
		Title("Select Execution Mode").
		Options(
			huh.NewOption("Manual", ModeManual),
			huh.NewOption("Auto Scripts", ModeAutoScript),
		).
		Value(selectedMode)
}

func SelectMode() (Mode, error) {
	var selectedMode Mode
	err := modeField(&selectedMode).Run()

	if err != nil {
		return "", fmt.Errorf("failed to select mode: %w", err)
	}

	return selectedMode, nil
}
