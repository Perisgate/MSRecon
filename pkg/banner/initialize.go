package banner

import (
	"github.com/spf13/cobra"
)

func init() {
	// ปิดการใช้งานคำสั่ง completion เริ่มต้น
	RootCmd.CompletionOptions.DisableDefaultCmd = true

	// ปิดการแสดง "completion" command
	RootCmd.SetHelpCommand(&cobra.Command{Hidden: true})

	// Usage Template
	RootCmd.SetUsageTemplate(`  
    Usage:
        msrecon [flags] <values> 

    Flags:
    STARTS:
        -t,  --template			Use template to scan your system			

    OPTIONS:
        -t  , --template			Use template to scan your system

    OTHERS:
        -h,  --help			Help for MSRecon
        -v,  --version			Version for MSRecon
    `)

}
