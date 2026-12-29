# MSRecon Manual mode

Use Manual mode to scan a project, inspect the findings, and save the same result in JSON and Markdown. For a first scan, choose a project where you previously installed or removed a package.

## 1. Open Manual mode in your terminal

If MSRecon is installed, open a terminal in the project you want to check and run this command.

```sh
msrecon manual
```

If you are working from the MSRecon source repository, run this command from the repository root instead.

```sh
go run ./cmd/msrecon manual
```

You can also start MSRecon without arguments and select **Manual**. When you see a prompt such as `alex>`, enter one command at a time. Leave out the prompt itself.

## 2. Run your first scan at the Manual prompt

```text
scan .
show
export report.json report.md
```

1. `scan .` checks the directory where you started MSRecon. It prints a summary when the scan finishes. The default scan checks local evidence, including lockfiles, installed Node packages, project caches and Git hooks.
2. `show` displays that summary again without running another scan.
3. `export report.json report.md` saves both files in the directory where you started MSRecon. Look for a separate `Saved` message for each file.

**If you started from the MSRecon repository, `.` means the MSRecon repository.** To check another project, replace `.` with its path. Choose one example and substitute your own directory.

```text
scan "/home/alex/projects/my app"
scan "/Users/alex/projects/my app"
scan "C:\Users\Alex\Projects\My App"
```

Quote paths containing spaces. Manual mode does not expand `~`, `$HOME` or `%USERPROFILE%`. Relative input and output paths always start from the launch directory, even after you scan another folder.

## 3. Read the help and choose scan options

Type `-h` for the command list and scan options. Type `scan -h`, `show -h` or `export -h` for help with one command. Use this pattern when composing a scan.

```text
scan [directory] [options]
```

The brackets mark optional parts. Type `scan`, one project path, then the options you want, separated by spaces. For example, to look for a removed version in a project and your user caches, run the following.

```text
scan "my project" --user-cache --watch demo@1.2.3
```

Here `"my project"` selects the folder, `--user-cache` adds cache locations, and `--watch demo@1.2.3` flags that exact package version wherever it appears in the scan. The scanner still checks other packages.

### What does `[=true|false]` mean?

This is normal help notation for an on/off switch. The brackets mean the value is optional. The vertical bar separates the two choices. Leave out the brackets and the vertical bar when typing a command.

| Command | Effect |
| --- | --- |
| `scan .` | Print the default summary. |
| `scan . --json` | Turn JSON output on. This is the usual spelling. |
| `scan . --json=true` | Same result as `scan . --json`. |
| `scan . --json=false` | Turn JSON output off. This gives the default summary. |

Use `=` for an explicit Boolean value. In `scan --json false`, the switch already enables JSON and the parser treats `false` as the directory name. The same switch syntax applies to `--markdown`, `--user-cache`, `--system`, `--osv` and `--help`.

The words `string` and `stringArray` describe values you supply. For `string`, enter one value after the option. For `stringArray`, repeat the option for each value, as in `--watch demo --watch @scope/tool@2.0.0`.

### Scan options by task

| What you want to do | Command at the Manual prompt |
| --- | --- |
| Include user caches and global Node packages | `scan . --user-cache` |
| Include OS startup locations and temporary files | `scan . --system` |
| Include both sets of locations | `scan . --user-cache --system` |
| Flag all versions of one package and a specific version of another | `scan . --watch demo --watch @scope/tool@2.0.0` |
| Check discovered npm versions against OSV online | `scan . --osv` |
| Collect 12 live runtime measurements about one second apart | `scan . --monitor ./target/release/msrecon-monitor` |
| Print the complete JSON result | `scan . --json` |
| Print a detailed Markdown report | `scan . --markdown` |
| Save a file and print the summary | `scan . --output report.json` |
| Save both formats from one scan | `scan . -o report.json -o report.md` |

**Privacy.** Scans run locally by default. Adding `--osv` sends discovered npm package names and versions to `api.osv.dev`. This can include private names from the project and any extra locations you select. Every new scan starts with fresh options.

**Rust monitor.** The `--monitor` option runs the executable you supply. Use a trusted build. To build it, run `cargo build --release --bin msrecon-monitor` in a system terminal at the MSRecon repository root. The relative path in the table assumes you also launched MSRecon there. Otherwise, supply the full path to the binary. On Windows, include `.exe`.

## 4. Review and save the latest result

- **COMPLETE** means the enabled checks finished without a rule match. It does not guarantee safety.
- **REVIEW** means the report contains alerts. Inspect the package version, rule and evidence paths. A cache entry alone cannot prove that a package ran.
- **INCOMPLETE** means some checks had limited coverage. Read the listed issues. A partial scan can also contain alerts.

Use `show --json` or `show --markdown` to change how you view the latest result without rescanning. Choose one display format at a time. To save both formats after a scan, use `export` with two filenames.

```text
export "my report.json" "my report.md"
```

MSRecon selects the file format from `.json`, `.md` or `.markdown`. It refuses to overwrite existing files. If one file fails, retry that file with a new name. For multiple outputs during a scan, repeat `-o` and omit `--json` and `--markdown`.

**Export before running another scan or leaving Manual mode.** The session keeps only the latest result in memory, including partial results. Type `exit` or `quit` to leave.
