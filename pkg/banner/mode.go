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

func SelectMode() (Mode, error) {

	var selectedMode Mode

	err := huh.NewSelect[Mode]().
		Title("Select Execution Mode").
		Options(
			huh.NewOption("Manual", ModeManual),
			huh.NewOption("Auto Script", ModeAutoScript),
		).
		Value(&selectedMode).
		Run()

	if err != nil {
		return "", fmt.Errorf("failed to select mode: %w", err)
	}

	if selectedMode == ModeAutoScript {
		if _, err := Select(); err != nil {
			return "", fmt.Errorf("failed to run auto option: %w", err)
		}
	}

	return selectedMode, nil
}
