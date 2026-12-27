package banner

import (
	"github.com/spf13/cobra"
)

func init() {
	// ปิดการใช้งานคำสั่ง completion เริ่มต้น
	RootCmd.CompletionOptions.DisableDefaultCmd = true

	// ปิดการแสดง "completion" command
	RootCmd.SetHelpCommand(&cobra.Command{Hidden: true})

}
