package hunting

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// Only inspect literal relative entry points below the manifest's directory.
// A package cannot use an install command to request arbitrary file reads.
func scriptSource(dir, name string) ([]byte, error) {
	if !filepath.IsLocal(name) || !slices.Contains([]string{".js", ".cjs", ".mjs"}, filepath.Ext(name)) {
		return nil, errors.New("unsupported entry point")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	clean := filepath.Clean(name)
	for p := clean; p != "."; p = filepath.Dir(p) {
		info, err := root.Lstat(p)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || (p == clean && !info.Mode().IsRegular()) {
			return nil, errors.New("not a regular script")
		}
	}
	file, err := root.Open(clean)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if len(data) > limit {
		return nil, errors.New("script exceeds 1 MiB")
	}
	return data, err
}

func (f *Finding) javascript(data []byte) {
	tree, err := js.Parse(parse.NewInputBytes(data), js.Options{})
	if err != nil {
		add(&f.Limitations, "unparsed_javascript")
		return
	}
	js.Walk(jsCalls(func(call *js.CallExpr) {
		if len(call.Args.List) == 0 {
			return
		}
		first := call.Args.List[0].Value
		switch jsName(call.X) {
		case "exec", "execSync", "child_process.exec", "child_process.execSync", "cp.exec", "cp.execSync":
			if command := jsString(first); command != "" {
				f.shell(command, 1)
			}
		case "eval", "Function", "vm.runInNewContext", "vm.runInThisContext":
			js.Walk(jsCalls(func(inner *js.CallExpr) {
				name := jsName(inner.X)
				if name == "atob" || (name == "Buffer.from" && len(inner.Args.List) >= 2 && jsString(inner.Args.List[1].Value) == "base64") {
					add(&f.Rules, "decoded_javascript_execution")
				}
			}), first)
		case "fetch", "axios.post", "axios.put", "axios.request", "https.request", "http.request":
			// Require the sensitive expression in this request's argument subtree.
			// Reading settings elsewhere in the same script is common.
			js.Walk(jsCalls(func(inner *js.CallExpr) {
				if len(inner.Args.List) == 0 {
					return
				}
				arg := inner.Args.List[0].Value
				switch jsName(inner.X) {
				case "JSON.stringify":
					if jsName(arg) == "process.env" {
						add(&f.Rules, "environment_in_request")
					}
				case "fs.readFileSync", "readFileSync":
					path := filepath.Base(jsString(arg))
					if slices.Contains([]string{".npmrc", "id_rsa", "id_ed25519", ".netrc"}, path) {
						add(&f.Rules, "credential_file_in_request")
					}
				}
			}), &call.Args)
		}
	}), tree)
}

type jsCalls func(*js.CallExpr)

func (visit jsCalls) Enter(n js.INode) js.IVisitor {
	if call, ok := n.(*js.CallExpr); ok {
		visit(call)
	}
	return visit
}
func (jsCalls) Exit(js.INode) {}

func jsString(expr js.IExpr) string {
	lit, ok := expr.(*js.LiteralExpr)
	if !ok || lit.TokenType != js.StringToken || len(lit.Data) < 2 {
		return ""
	}
	return string(lit.Data[1 : len(lit.Data)-1])
}

func jsName(expr js.IExpr) string {
	switch e := expr.(type) {
	case *js.Var:
		return string(e.Name())
	case js.LiteralExpr:
		return string(e.Data)
	case *js.LiteralExpr:
		return string(e.Data)
	case *js.DotExpr:
		if call, ok := e.X.(*js.CallExpr); ok && len(call.Args.List) == 1 && jsName(call.X) == "require" {
			return strings.TrimPrefix(jsString(call.Args.List[0].Value), "node:") + "." + jsName(e.Y)
		}
		if v, ok := e.X.(*js.Var); ok {
			return string(v.Name()) + "." + jsName(e.Y)
		}
	}
	return ""
}
