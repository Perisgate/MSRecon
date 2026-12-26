package banner

import "charm.land/huh/v2"

// Select displays a menu for the user to pick a command and returns the chosen command.
// The returned value will be one of: "/search", "/disk", "/root".
func Select() (string, error) {
	var choice string

	menu := huh.NewSelect[string]().
		Title("Select a command").
		Description("Use arrow keys to move and Enter to confirm").
		Options(
			huh.NewOption("/auto", "/auto"),
			huh.NewOption("/cache", "/cache"),
			huh.NewOption("/system-os-files", "/system-os-files"),
			huh.NewOption("/system-root", "/system-root"),
		).
		Value(&choice)

	form := huh.NewForm(huh.NewGroup(menu))

	if err := form.Run(); err != nil {
		return "", err
	}

	return choice, nil
}
