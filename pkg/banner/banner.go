package banner

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"strings"

	"charm.land/huh/v2"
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
	Use:   "msrecon",
	Short: "MSRecon is a tool to detect malicious that may remain on your system even after uninstall a package.",

	RunE: func(cmd *cobra.Command, args []string) error {
		PrintBanner()
		mode, err := SelectMode()
		if errors.Is(err, huh.ErrUserAborted) {
			return nil
		}
		if err != nil {
			return err
		}

		switch mode {

		case ModeManual:
			return runManual(cmd)

		case ModeAutoScript:
			fmt.Println("Starting Auto Script Mode...")

		default:
			return fmt.Errorf("unknown execution mode: %s", mode)
		}

		return nil
	},
}

// currentUsername คืนชื่อผู้ใช้ของระบบปฏิบัติการ (Windows, macOS, Linux)
func currentUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		name := u.Username
		// Windows จะคืนค่าเป็น DOMAIN\username จึงตัดเอาเฉพาะชื่อผู้ใช้
		if i := strings.LastIndex(name, `\`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}

	// สำรอง: อ่านจาก environment variable
	// USER ใช้บน macOS/Linux ส่วน USERNAME ใช้บน Windows
	for _, key := range []string{"USER", "USERNAME"} {
		if name := os.Getenv(key); name != "" {
			return name
		}
	}

	return "user"
}

func runManual(cmd *cobra.Command) error {
	type inputResult struct {
		command string
		err     error
	}

	inputs := make(chan inputResult)
	done := make(chan struct{})
	defer close(done)

	go func() {
		scanner := bufio.NewScanner(cmd.InOrStdin())
		for scanner.Scan() {
			select {
			case inputs <- inputResult{command: scanner.Text()}:
			case <-done:
				return
			}
		}
		err := scanner.Err()
		if err == nil {
			err = io.EOF
		}
		select {
		case inputs <- inputResult{err: err}:
		case <-done:
		}
	}()

	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)

	username := currentUsername() // ดึงครั้งเดียวก่อนเข้า loop

	for {
		fmt.Fprintf(cmd.OutOrStdout(), "%s> ", username)
		select {
		case <-interrupts:
			return nil
		case result := <-inputs:
			if errors.Is(result.err, io.EOF) {
				<-interrupts
				return nil
			}
			if result.err != nil {
				return fmt.Errorf("failed to read CLI command: %w", result.err)
			}

			command := strings.TrimSpace(result.command)
			if command == "" {
				continue
			}
			if command == "-h" || command == "--help" || command == "msrecon -h" || command == "msrecon --help" {
				if err := cmd.Usage(); err != nil {
					return fmt.Errorf("failed to show CLI options: %w", err)
				}
				continue
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Command entered: %s\n", command)
		}
	}
}
