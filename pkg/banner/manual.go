package banner

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/charmbracelet/x/term"
	"github.com/perisgate/msrecon/pkg/report"
	"github.com/spf13/cobra"
)

func init() {
	manual := &cobra.Command{
		Use: "manual", Short: "Open the interactive scan prompt", Args: cobra.NoArgs,
		Long: "Open the Manual prompt. Type -h to list commands and scan flags.",
		RunE: func(cmd *cobra.Command, _ []string) error { return runManual(cmd) },
	}
	manual.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		help := (&manualSession{}).command()
		help.SetOut(cmd.OutOrStdout())
		_ = help.Help()
	})
	RootCmd.AddCommand(manual)
}

type manualSession struct {
	last *report.Result
	exit bool
}

func runManual(cmd *cobra.Command) error {
	input := cmd.InOrStdin()
	f, ok := input.(*os.File)
	prompt := ""
	if ok && term.IsTerminal(f.Fd()) {
		prompt = currentUsername() + "> "
		fmt.Fprintln(cmd.ErrOrStderr(), "Manual mode  ·  scan . to start  ·  -h for help  ·  exit to quit")
	}
	scanner := bufio.NewScanner(input)
	var session manualSession
	for !session.exit {
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		fmt.Fprint(cmd.ErrOrStderr(), prompt)
		if !scanner.Scan() {
			return scanner.Err()
		}
		args, err := splitCommand(scanner.Text())
		if err == nil && len(args) > 0 && args[0] == "msrecon" {
			args = args[1:]
		}
		if err == nil && len(args) > 0 {
			root := session.command()
			root.SetArgs(args)
			root.SetOut(cmd.OutOrStdout())
			root.SetErr(cmd.ErrOrStderr())
			root.SetIn(input)
			err = root.ExecuteContext(cmd.Context())
		}
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error  %s\n", err)
		}
	}
	return nil
}

func (s *manualSession) command() *cobra.Command {
	scan := newScanCommand(func(r report.Result) { s.last = &r })
	root := &cobra.Command{
		Use: "msrecon", Short: "Manual mode", SilenceUsage: true, SilenceErrors: true,
		Long:    "Manual mode · run a scan, inspect the result and save it without rescanning.\n\nScan options\n" + scan.Flags().FlagUsages(),
		Example: "  scan . --user-cache\n  scan \"my project\" --watch demo@1.2.3\n  show --markdown\n  export report.json report.md\n  exit",
	}
	root.CompletionOptions.DisableDefaultCmd = true
	needReport := func(*cobra.Command, []string) error {
		if s.last == nil {
			return errors.New("no report yet. Run scan first")
		}
		return nil
	}
	var jsonMode, markdown bool
	show := &cobra.Command{
		Use: "show", Short: "Display the latest scan summary, JSON or Markdown", Args: cobra.NoArgs,
		PreRunE: needReport,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if markdown {
				return s.last.Markdown(cmd.OutOrStdout())
			}
			return s.last.Write(cmd.OutOrStdout(), jsonMode)
		},
	}
	show.Flags().BoolVar(&jsonMode, "json", false, "Print the complete JSON report")
	show.Flags().BoolVar(&markdown, "markdown", false, "Print the detailed Markdown report")
	show.MarkFlagsMutuallyExclusive("json", "markdown")
	export := &cobra.Command{
		Use: "export <file> [file...]", Short: "Save the latest report to new .json and/or .md files",
		Example: "  export report.json report.md", Args: cobra.MinimumNArgs(1), PreRunE: needReport,
		RunE: func(cmd *cobra.Command, args []string) error {
			files, err := reportFiles(args, false, false)
			if err != nil {
				return err
			}
			return saveReports(cmd.OutOrStdout(), s.last, files)
		},
	}
	quit := &cobra.Command{
		Use: "exit", Aliases: []string{"quit"}, Short: "End this session", Args: cobra.NoArgs,
		Run: func(*cobra.Command, []string) { s.exit = true },
	}
	root.AddCommand(scan, show, export, quit)
	return root
}

// Accept quoted paths and literal Windows backslashes. No shell expansion.
func splitCommand(line string) ([]string, error) {
	var args []string
	var word strings.Builder
	var quote rune
	active := false
	for _, ch := range line {
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				word.WriteRune(ch)
			}
		case ch == '"' || ch == '\'':
			active = true
			quote = ch
		case unicode.IsSpace(ch):
			if active {
				args = append(args, word.String())
				word.Reset()
				active = false
			}
		default:
			active = true
			word.WriteRune(ch)
		}
	}
	if quote != 0 {
		return nil, errors.New("missing closing quote")
	}
	if active {
		args = append(args, word.String())
	}
	return args, nil
}
