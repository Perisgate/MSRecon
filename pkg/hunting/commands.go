package hunting

import (
	"path"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func add(labels *[]string, s string) {
	if !slices.Contains(*labels, s) {
		*labels = append(*labels, s)
	}
}

func (f *Finding) observeText(s string) {
	lower := strings.ToLower(s)
	for _, token := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "%temp%", "\\appdata\\local\\temp"} {
		if strings.Contains(lower, token) {
			add(&f.Indicators, "temporary_path")
			break
		}
	}
	for _, token := range []string{"curl ", "wget ", "invoke-webrequest", "downloadstring(", "invoke-restmethod"} {
		if strings.Contains(lower, token) {
			add(&f.Indicators, "network_fetch")
			break
		}
	}
}

func (f *Finding) startup(line string) {
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
		return
	}
	switch f.Kind {
	case "systemd", "autostart":
		key, cmd, ok := strings.Cut(line, "=")
		if !ok || !slices.Contains([]string{"ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost", "Exec"}, strings.TrimSpace(key)) {
			return
		}
		cmd = strings.TrimLeft(strings.TrimSpace(cmd), "-+!:@")
		// ExecStart is an argument vector. Shell operators are active only
		// inside an explicit interpreter invocation.
		f.shell(cmd, 0)
	case "cron":
		fields := strings.Fields(line)
		skip := 5
		if strings.HasPrefix(line, "@") {
			skip = 1
		}
		p := strings.ReplaceAll(f.Path, "\\", "/")
		if strings.Contains(p, "/etc/cron.d/") || strings.HasSuffix(p, "/etc/crontab") {
			skip++
		}
		if strings.Contains(p, "/etc/cron.") && !strings.Contains(p, "/etc/cron.d/") {
			skip = 0
		}
		if len(fields) > skip {
			f.shell(strings.Join(fields[skip:], " "), 0)
		}
	case "preload":
		for _, lib := range strings.Fields(line) {
			if strings.HasPrefix(lib, "#") {
				break
			}
			if temporary(lib) {
				add(&f.Rules, "temporary_preload")
			}
		}
	}
}

func temporary(name string) bool {
	for _, prefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "%temp%/"} {
		if strings.HasPrefix(strings.ToLower(strings.ReplaceAll(name, "\\", "/")), prefix) {
			return true
		}
	}
	return false
}

func literal(word *syntax.Word) string {
	if len(word.Parts) == 1 {
		switch part := word.Parts[0].(type) {
		case *syntax.SglQuoted:
			return part.Value
		case *syntax.DblQuoted:
			if len(part.Parts) == 1 {
				if lit, ok := part.Parts[0].(*syntax.Lit); ok {
					return lit.Value
				}
			}
		}
	}
	return word.Lit()
}

func command(c syntax.Command) (string, []*syntax.Word) {
	call, ok := c.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return "", nil
	}
	args := call.Args
	for len(args) > 1 && slices.Contains([]string{"exec", "command", "env", "sudo", "nohup"}, literal(args[0])) {
		args = args[1:]
	}
	return literal(args[0]), args[1:]
}

func program(name string) string {
	return strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(name, "\\", "/"))), ".exe")
}

func fetch(name string) bool {
	return slices.Contains([]string{"curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"}, name)
}

func interpreter(name string) bool {
	return slices.Contains([]string{"sh", "bash", "dash", "zsh", "ksh", "node", "python", "python3", "ruby", "perl", "pwsh", "powershell"}, name)
}

func decode(name string, args []*syntax.Word) bool {
	return name == "base64" && slices.ContainsFunc(args, func(arg *syntax.Word) bool { return literal(arg) == "-d" || literal(arg) == "--decode" })
}

// Inspect actual command nodes, never combine unrelated commands or lines.
// Expansion, sourcing and execution are deliberately absent.
func (f *Finding) shell(text string, depth int) {
	if text == "" || depth > 3 {
		return
	}
	tree, err := syntax.NewParser().Parse(strings.NewReader(text), "")
	if err != nil {
		// Shell dialects vary. Keep weak observations without promoting a substring.
		f.observeText(text)
		add(&f.Limitations, "unparsed_command")
		return
	}
	syntax.Walk(tree, func(n syntax.Node) bool {
		switch c := n.(type) {
		case *syntax.BinaryCmd:
			if c.Op != syntax.Pipe && c.Op != syntax.PipeAll {
				break
			}
			if depth == 0 && (f.Kind == "systemd" || f.Kind == "autostart") {
				break
			}
			left, args := command(c.X.Cmd)
			right, params := command(c.Y.Cmd)
			sink := program(right)
			// A shell invoked with a script path reads the script, not stdin.
			readsInput := interpreter(sink) && (len(params) == 0 || literal(params[0]) == "-s" || literal(params[0]) == "-")
			if readsInput || sink == "iex" || sink == "invoke-expression" {
				if fetch(program(left)) {
					add(&f.Rules, "download_to_interpreter")
				}
				if decode(program(left), args) {
					add(&f.Rules, "decode_to_interpreter")
				}
			}
		case *syntax.CallExpr:
			exe, args := command(c)
			name := program(exe)
			if temporary(exe) {
				add(&f.Rules, "temporary_executable")
			}
			if fetch(name) {
				add(&f.Indicators, "network_fetch")
			}
			if decode(name, args) {
				add(&f.Indicators, "decoded_data")
			}
			if name == "eval" {
				add(&f.Indicators, "inline_execution")
				if len(args) == 1 {
					f.substitution(args[0])
				}
			}
			if !interpreter(name) {
				break
			}
			if depth == 0 && name == "node" && (f.Kind == "lifecycle" || f.Kind == "project_lifecycle") && len(args) > 0 {
				f.node(args)
			}
			for i, arg := range args {
				value := literal(arg)
				if !strings.HasPrefix(value, "-") {
					if temporary(value) {
						add(&f.Rules, "temporary_script")
					}
					break
				}
				if i+1 >= len(args) {
					break
				}
				switch name {
				case "pwsh", "powershell":
					if slices.Contains([]string{"-enc", "-encodedcommand"}, strings.ToLower(value)) {
						add(&f.Rules, "encoded_powershell")
						return true
					}
				case "sh", "bash", "dash", "zsh", "ksh":
					if value == "-c" || value == "-lc" {
						add(&f.Indicators, "inline_execution")
						f.substitution(args[i+1])
						f.shell(literal(args[i+1]), depth+1)
						return true
					}
				case "node", "perl", "ruby", "python", "python3":
					if value == "-e" || value == "--eval" || value == "-c" {
						add(&f.Indicators, "inline_execution")
						return true
					}
				}
			}
		}
		return true
	})
}

func (f *Finding) node(args []*syntax.Word) {
	first := literal(args[0])
	if first == "-e" || first == "--eval" {
		if len(args) > 1 && literal(args[1]) != "" {
			f.javascript([]byte(literal(args[1])))
		}
		return
	}
	if first == "" || strings.HasPrefix(first, "-") {
		return
	}
	if f.inspected == nil {
		f.inspected = map[string]bool{}
	}
	if f.inspected[first] {
		return
	}
	if len(f.inspected) >= 16 {
		add(&f.Limitations, "script_count_limit")
		return
	}
	f.inspected[first] = true
	data, err := scriptSource(filepath.Dir(f.Path), first)
	if err != nil {
		add(&f.Limitations, "script_not_inspected")
		return
	}
	f.javascript(data)
}

// Only direct substitutions can supply the full command to eval or sh -c.
func (f *Finding) substitution(arg *syntax.Word) {
	parts := arg.Parts
	if len(parts) != 1 {
		return
	}
	if quoted, ok := parts[0].(*syntax.DblQuoted); ok {
		parts = quoted.Parts
	}
	if len(parts) != 1 {
		return
	}
	sub, ok := parts[0].(*syntax.CmdSubst)
	if !ok || len(sub.Stmts) != 1 {
		return
	}
	exe, args := command(sub.Stmts[0].Cmd)
	if fetch(program(exe)) {
		add(&f.Rules, "download_to_interpreter")
	}
	if decode(program(exe), args) {
		add(&f.Rules, "decode_to_interpreter")
	}
}
