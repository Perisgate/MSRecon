use serde::Serialize;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Clone, Serialize, Debug, PartialEq)]
pub struct Identity {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub started_unix: u64,
    pub name: String,
    pub interpreter: bool,
    pub inline_code: bool,
    pub no_tty: Option<bool>,
}

pub struct Sample {
    pub identity: Identity,
    pub cpu: f64,
    pub rss: u64,
    pub read: u64,
    pub written: u64,
}

fn interpreter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let base = lower.trim_end_matches(".exe");
    matches!(
        base,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "node"
            | "perl"
            | "ruby"
            | "php"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "wscript"
            | "cscript"
    ) || base
        .strip_prefix("python")
        .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

fn inline_flag(name: &str, cmd: &[std::ffi::OsString]) -> bool {
    let name = name.to_ascii_lowercase();
    let base = name.trim_end_matches(".exe");
    for arg in cmd.iter().skip(1) {
        let arg = arg.to_string_lossy();
        if arg == "--" || !(arg.starts_with('-') || (base == "cmd" && arg.starts_with('/'))) {
            break;
        }
        let inline = match base {
            "cmd" => arg.eq_ignore_ascii_case("/c"),
            "powershell" | "pwsh" => matches!(
                arg.to_ascii_lowercase().as_str(),
                "-c" | "-command" | "-encodedcommand" | "-enc"
            ),
            "node" => matches!(arg.as_ref(), "-e" | "--eval"),
            "perl" | "ruby" => arg == "-e",
            "php" => arg == "-r",
            "wscript" | "cscript" => false,
            "sh" | "bash" | "dash" | "zsh" | "fish" => !arg.starts_with("--") && arg.contains('c'),
            _ => arg == "-c",
        };
        if inline {
            return true;
        }
    }
    false
}

#[test]
fn interpreter_specific_options() {
    let args = ["bash".into(), "-e".into(), "script.sh".into()];
    assert!(!inline_flag("bash", &args));
    assert!(inline_flag("node", &args));
    assert!(inline_flag("bash", &["bash".into(), "-lc".into()]));
}

#[cfg(target_os = "linux")]
fn no_tty(pid: u32) -> Option<bool> {
    // comm may contain spaces and closing parentheses. tty_nr is field 7.
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let tail = stat.rsplit(|&b| b == b')').next()?;
    Some(std::str::from_utf8(tail).ok()?.split_whitespace().nth(4)? == "0")
}

#[cfg(not(target_os = "linux"))]
fn no_tty(_: u32) -> Option<bool> {
    None
}

pub fn refresh(system: &mut System) {
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .without_tasks()
            .with_cpu()
            .with_memory()
            .with_disk_usage()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );
}

pub fn sample(system: &System) -> impl Iterator<Item = Sample> + '_ {
    system.processes().values().map(|p| {
        let pid = p.pid().as_u32();
        let name = p
            .exe()
            .and_then(|path| path.file_name())
            .unwrap_or(p.name())
            .to_string_lossy()
            .into_owned();
        let interpreter = interpreter(&name);
        let inline_code = interpreter && inline_flag(&name, p.cmd());
        let io = p.disk_usage();
        Sample {
            identity: Identity {
                pid,
                ppid: p.parent().map(|v| v.as_u32()),
                started_unix: p.start_time(),
                name,
                interpreter,
                inline_code,
                no_tty: no_tty(pid),
            },
            cpu: p.cpu_usage() as f64,
            rss: p.memory(),
            read: io.total_read_bytes,
            written: io.total_written_bytes,
        }
    })
}

#[test]
fn recognizes_versioned_interpreters() {
    assert!(interpreter("python3.12"));
    assert!(interpreter("PowerShell.EXE"));
    assert!(!interpreter("python-helper"));
}
