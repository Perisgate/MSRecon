package banner

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

const logo = `

███╗   ███╗███████╗██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
████╗ ████║██╔════╝██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
██╔████╔██║███████╗██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
██║╚██╔╝██║╚════██║██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
██║ ╚═╝ ██║███████║██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
╚═╝     ╚═╝╚══════╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝`

// PrintBanner แสดงโลโก้ MSRecon โดยไล่สีทีละบรรทัด
// ตั้งค่า environment variable NO_COLOR เพื่อปิดสี
func PrintBanner() {
	colors := []int{51, 45, 39, 33, 27, 21} // ฟ้า -> น้ำเงิน (ANSI 256)
	_, noColor := os.LookupEnv("NO_COLOR")

	paint := func(code int, text string) string {
		if noColor {
			return text
		}
		return fmt.Sprintf("\033[38;5;%dm%s\033[0m", code, text)
	}

	for i, line := range strings.Split(strings.TrimPrefix(logo, "\n"), "\n") {
		fmt.Println(paint(colors[i%len(colors)], line))
	}

	fmt.Println(paint(240, strings.Repeat("─", 62)))
	fmt.Println(paint(255, fmt.Sprintf("%62s", "by Perisgate")))
	fmt.Println()
}

var (
	Version = "1.0.0"
)

var RootCmd = &cobra.Command{
	Long:    `MSRecon is a tool to detect malicious that may remain on your system even after uninstall a package.`,
	Version: Version,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}
