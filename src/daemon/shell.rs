// Shell command construction utilities.
//
// Backend-agnostic helpers for quoting argv, wrapping commands in a shell
// (POSIX sh/bash/zsh, Windows cmd.exe, PowerShell/pwsh), and constructing
// `SessionExecSpec` for each gateway.

use base64::Engine as _;

use crate::config::TargetOs;

/// Shell syntax dialect used when quoting arguments or wrapping commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellDialect {
    Posix,
    Cmd,
    PowerShell,
}

impl ShellDialect {
    /// Infer dialect from a shell name or path (case-insensitive on basename).
    pub fn from_shell_name(shell_name: &str) -> Self {
        match shell_basename(shell_name).to_ascii_lowercase().as_str() {
            "cmd" | "cmd.exe" => Self::Cmd,
            "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => Self::PowerShell,
            _ => Self::Posix,
        }
    }

    /// Resolve the effective dialect from an optional explicit shell and
    /// optional target OS hint. An explicit shell name always determines the
    /// dialect (e.g. `bash` on Windows stays `Posix`); when no shell is set,
    /// `TargetOs::Windows` defaults to `Cmd` (Win32-OpenSSH default shell).
    pub fn for_target(shell: Option<&str>, os: Option<TargetOs>) -> Self {
        if let Some(name) = shell.filter(|s| !s.is_empty()) {
            Self::from_shell_name(name)
        } else if os == Some(TargetOs::Windows) {
            Self::Cmd
        } else {
            Self::Posix
        }
    }
}

/// How an execution request was supplied by the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecCommand {
    /// Explicit argument vector (e.g. `xho exec host -- ls -la`).
    Argv(Vec<String>),
    /// Raw shell command string (e.g. `xho exec host "echo hi && ls"`).
    Shell(String),
}

impl ExecCommand {
    /// Reconstruct from wire `(argv, shell_command)` fields.
    pub fn from_wire(argv: &[String], shell_command: bool) -> Self {
        if shell_command && argv.len() == 1 {
            Self::Shell(argv[0].clone())
        } else {
            Self::Argv(argv.to_vec())
        }
    }
}

/// Terminal-backend execution specification produced by `Gateway::open_exec_session`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionExecSpec {
    /// Command string sent to SSH exec or Jumpserver PTY.
    Command(String),
    /// Execute argv directly without spawning an intermediate shell (Localhost).
    DirectArgv(Vec<String>),
    /// Execute a command string with a specific shell binary (Localhost).
    ShellArgv {
        shell: String,
        flag: String,
        command: String,
    },
}

impl SessionExecSpec {
    /// Render a human-readable command string for review/audit/logging.
    pub fn display_command(&self) -> String {
        match self {
            Self::Command(cmd) => cmd.clone(),
            Self::DirectArgv(argv) => build_remote_command(argv),
            Self::ShellArgv {
                shell,
                flag,
                command,
            } => format!("{shell} {flag} {}", shell_quote(command)),
        }
    }
}

/// Shell-quote a single argument using single-quote wrapping.
/// Empty strings produce `''`. Internal single-quotes are escaped via `'\''`.
pub fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let escaped = arg.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Reduce a shell path/name to its basename (split on `/` and `\`).
/// `/usr/bin/bash` → `bash`; `C:\dir\cmd.exe` → `cmd.exe`; `sh` → `sh`.
pub fn shell_basename(name: &str) -> &str {
    name.rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(name)
}

/// Quote a single argument for Windows `cmd.exe` / Win32 `CommandLineToArgvW`.
///
/// Leaves safe unquoted tokens bare (e.g. `whoami`, `dir`, `C:\Users\a.txt`).
/// Wraps empty arguments or arguments containing whitespace, quotes, or
/// `cmd.exe` metacharacters (`& | < > ( ) ^ % ! ; , =`) in double quotes using
/// CRT backslash-escaping rules so `cmd.exe` treats them as literal text.
pub fn cmd_quote_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quotes = arg.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t'
                | '\n'
                | '\x0b'
                | '"'
                | '&'
                | '|'
                | '<'
                | '>'
                | '('
                | ')'
                | '^'
                | '%'
                | '!'
                | ';'
                | ','
                | '='
        )
    });
    if !needs_quotes {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Quote a single argument using PowerShell single-quote rules (`'` -> `''`).
pub fn powershell_quote_arg(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "''"))
}

/// Encode a PowerShell script as UTF-16LE Base64 for `-EncodedCommand`.
/// The output contains only `[A-Za-z0-9+/=]`, making it completely immune to
/// outer `cmd.exe`, Win32 `CreateProcess`, and PowerShell quoting.
pub fn encode_powershell_command(script: &str) -> String {
    let mut utf16le = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    base64::engine::general_purpose::STANDARD.encode(utf16le)
}

/// Build a remote command string by shell-quoting every argument (POSIX).
pub fn build_remote_command(argv: &[String]) -> String {
    let mut result = String::new();
    for (index, arg) in argv.iter().enumerate() {
        if index > 0 {
            result.push(' ');
        }
        result.push_str(&shell_quote(arg));
    }
    result
}

/// Build a dialect-aware remote command string from an argument vector.
pub fn build_remote_command_for_dialect(argv: &[String], dialect: ShellDialect) -> String {
    match dialect {
        ShellDialect::Posix => build_remote_command(argv),
        ShellDialect::Cmd => argv
            .iter()
            .map(|a| cmd_quote_arg(a))
            .collect::<Vec<_>>()
            .join(" "),
        ShellDialect::PowerShell => {
            if argv.is_empty() {
                return String::new();
            }
            let mut result = String::from("& ");
            for (index, arg) in argv.iter().enumerate() {
                if index > 0 {
                    result.push(' ');
                }
                result.push_str(&powershell_quote_arg(arg));
            }
            result
        }
    }
}

/// Build an interactive shell command where the first word (if "safe") is
/// left unquoted so that shell aliases can expand.
pub fn build_interactive_shell_command(argv: &[String]) -> String {
    let mut result = String::new();
    for (index, arg) in argv.iter().enumerate() {
        if index > 0 {
            result.push(' ');
        }
        if index == 0 && is_safe_shell_command_word(arg) {
            result.push_str(arg);
        } else {
            result.push_str(&shell_quote(arg));
        }
    }
    result
}

fn is_safe_shell_command_word(arg: &str) -> bool {
    !arg.is_empty()
        && arg
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | '+'))
}

/// Determine the flags for a given shell name.
///
/// Only uses `-ic` when `interactive` is true (i.e. a PTY is allocated);
/// non-PTY invocations always use `-c` (or `/c` / `-Command`) so bash/zsh
/// never emit `cannot set terminal process group` or `no job control` errors.
pub fn shell_flags(shell_name: &str, interactive: bool) -> &'static str {
    let basename = shell_basename(shell_name).to_ascii_lowercase();
    match basename.as_str() {
        "cmd.exe" | "cmd" => "/c",
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => "-Command",
        "bash" | "bash.exe" | "zsh" | "zsh.exe" if interactive => "-ic",
        _ => "-c",
    }
}

/// Wrap a command string in the specified shell invocation (POSIX default).
/// Single quotes in the input are escaped using the `'\''` technique.
///
/// Only the shell *basename* is embedded in the wrapped command (e.g. `bash`,
/// not `C:\Program Files\Git\bin\bash.exe`), so the inner shell is resolved via
/// PATH and the embedded path can't break on backslashes/spaces.
pub fn wrap_in_shell(inner_cmd: &str, shell_name: &str, interactive: bool) -> String {
    let escaped = inner_cmd.replace('\'', "'\\''");
    let basename = safe_shell_name(shell_name).unwrap_or_else(|| "sh".to_string());
    let flags = shell_flags(&basename, interactive);
    format!("{basename} {flags} '{escaped}'")
}

/// Wrap a command string in the specified shell using dialect-aware syntax.
///
/// - `Posix`: `{basename} {flags} '{escaped}'`
/// - `Cmd`: `{basename} /d /s /c "{inner_cmd}"` (`/s` strips only the outer
///   quotes while preserving inner double quotes verbatim; `/d` skips AutoRun)
/// - `PowerShell`:
///   - Non-interactive: `{basename} -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand <UTF16LE-B64>`
///     (`-OutputFormat Text` suppresses Windows PowerShell 5.1 `#< CLIXML` stderr noise)
///   - Interactive (`-it`): `{basename} -NoProfile -Command '{ps_escaped}'`
pub fn wrap_in_shell_for_dialect(
    inner_cmd: &str,
    shell_name: &str,
    interactive: bool,
    dialect: ShellDialect,
) -> String {
    match dialect {
        ShellDialect::Posix => wrap_in_shell(inner_cmd, shell_name, interactive),
        ShellDialect::Cmd => {
            let basename = safe_shell_name(shell_name).unwrap_or_else(|| "cmd.exe".to_string());
            format!("{basename} /d /s /c \"{inner_cmd}\"")
        }
        ShellDialect::PowerShell => {
            let basename =
                safe_shell_name(shell_name).unwrap_or_else(|| "powershell.exe".to_string());
            if interactive {
                format!(
                    "{basename} -NoProfile -Command {}",
                    powershell_quote_arg(inner_cmd)
                )
            } else {
                format!(
                    "{basename} -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand {}",
                    encode_powershell_command(inner_cmd)
                )
            }
        }
    }
}

/// Validate a local shell executable path or name without stripping its
/// directory prefix (e.g. `/opt/homebrew/bin/zsh` or `C:\Windows\System32\cmd.exe`).
/// Rejects shell metacharacters and empty basenames.
pub fn safe_local_shell_path(shell_name: &str) -> Option<String> {
    let trimmed = shell_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().any(|ch| {
        matches!(
            ch,
            ';' | '|' | '&' | '$' | '`' | '\n' | '\r' | '\'' | '"' | '<' | '>' | '\0'
        )
    }) {
        return None;
    }
    let basename = shell_basename(trimmed);
    is_safe_shell_basename(basename).then(|| trimmed.to_string())
}

/// Resolve the local shell executable path for `LocalhostGateway` without
/// stripping directory prefixes.
pub fn resolve_local_shell(
    cli_shell: Option<&str>,
    no_shell: bool,
    default_shell: &str,
) -> Option<String> {
    if no_shell {
        return None;
    }
    if let Some(name) = cli_shell {
        if name == "false" {
            return None;
        }
        return safe_local_shell_path(name);
    }
    if default_shell.is_empty() {
        None
    } else {
        safe_local_shell_path(default_shell)
    }
}

fn is_safe_shell_basename(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-' | '+'))
}

/// Return a safe shell basename, or `None` if it contains shell syntax.
pub fn safe_shell_name(shell_name: &str) -> Option<String> {
    if shell_name.chars().any(|ch| {
        matches!(
            ch,
            ';' | '|' | '&' | '$' | '`' | '\n' | '\r' | '\'' | '"' | '<' | '>'
        )
    }) {
        return None;
    }
    let basename = shell_basename(shell_name);
    is_safe_shell_basename(basename).then(|| basename.to_string())
}

/// Build the final remote command for SSH-based gateways and review display
/// (POSIX default).
pub fn build_final_command(
    argv: &[String],
    shell: &str,
    shell_command: bool,
    interactive: bool,
) -> String {
    build_final_command_for_dialect(argv, shell, shell_command, interactive, ShellDialect::Posix)
}

/// Build the final remote command using the target's [`ShellDialect`].
///
/// - When `shell_command` is true (`xho exec host "cmd"`), an empty `shell`
///   returns the raw command string verbatim so sshd's login shell runs it
///   once without double-wrapping; a non-empty `shell` wraps it once using
///   dialect-appropriate syntax.
/// - When `shell_command` is false (`xho exec host -- cmd args`), an empty
///   `shell` quotes argv cleanly for `dialect`; a non-empty `shell` wraps it
///   once (propagating `$LASTEXITCODE` / `$?` for PowerShell non-interactive
///   `-EncodedCommand` invocations).
pub fn build_final_command_for_dialect(
    argv: &[String],
    shell: &str,
    shell_command: bool,
    interactive: bool,
    dialect: ShellDialect,
) -> String {
    match ExecCommand::from_wire(argv, shell_command) {
        ExecCommand::Shell(raw) => {
            if shell.is_empty() {
                raw
            } else {
                wrap_in_shell_for_dialect(&raw, shell, interactive, dialect)
            }
        }
        ExecCommand::Argv(args) => {
            if shell.is_empty() {
                build_remote_command_for_dialect(&args, dialect)
            } else {
                match dialect {
                    ShellDialect::Posix => {
                        let shell_inner = if interactive {
                            build_interactive_shell_command(&args)
                        } else {
                            build_remote_command(&args)
                        };
                        wrap_in_shell_for_dialect(&shell_inner, shell, interactive, dialect)
                    }
                    ShellDialect::Cmd => {
                        let shell_inner = build_remote_command_for_dialect(&args, dialect);
                        wrap_in_shell_for_dialect(&shell_inner, shell, interactive, dialect)
                    }
                    ShellDialect::PowerShell => {
                        let invoke = build_remote_command_for_dialect(&args, dialect);
                        let script = if interactive {
                            invoke
                        } else {
                            format!(
                                "$global:LASTEXITCODE = 0; {invoke}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }} elseif (-not $?) {{ exit 1 }}"
                            )
                        };
                        wrap_in_shell_for_dialect(&script, shell, interactive, dialect)
                    }
                }
            }
        }
    }
}

/// Resolve the effective shell-wrapping decision.
///
/// Priority (highest to lowest):
/// 1. --no-shell or --shell=false → None (disable)
/// 2. --shell <name> → Some(name) (CLI override)
/// 3. server_shell (per-server from server.toml) → Some(name) or None if empty
/// 4. defaults_shell (from server.toml [defaults]) → Some(name) or None if empty
pub fn resolve_shell(
    cli_shell: Option<&str>,
    no_shell: bool,
    server_shell: Option<&str>,
    defaults_shell: &str,
) -> Option<String> {
    if no_shell {
        return None;
    }
    if let Some(name) = cli_shell {
        if name == "false" {
            return None;
        }
        return safe_shell_name(name);
    }
    if let Some(shell) = server_shell {
        if shell.is_empty() {
            return None;
        }
        return safe_shell_name(shell);
    }
    if defaults_shell.is_empty() {
        None
    } else {
        safe_shell_name(defaults_shell)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_final_command, build_interactive_shell_command, build_remote_command, resolve_shell,
        shell_flags, shell_quote, wrap_in_shell,
    };

    #[test]
    fn wrap_in_shell_uses_only_basename() {
        assert_eq!(
            wrap_in_shell("echo hi", r"C:\Program Files\Git\bin\bash.exe", true),
            "bash.exe -ic 'echo hi'"
        );
        assert_eq!(
            wrap_in_shell("echo hi", "/usr/bin/bash", false),
            "bash -c 'echo hi'"
        );
        assert_eq!(wrap_in_shell("echo hi", "sh", false), "sh -c 'echo hi'");
    }

    #[test]
    fn shell_quotes_arguments() {
        assert_eq!(shell_quote("plain"), "'plain'");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn builds_remote_command() {
        let argv = vec!["echo".to_string(), "hello world".to_string()];
        assert_eq!(build_remote_command(&argv), "'echo' 'hello world'");
    }

    #[test]
    fn shell_flags_respects_interactive_flag() {
        assert_eq!(shell_flags("bash", true), "-ic");
        assert_eq!(shell_flags("zsh", true), "-ic");
        assert_eq!(shell_flags("bash", false), "-c");
        assert_eq!(shell_flags("zsh", false), "-c");
        assert_eq!(shell_flags("sh", true), "-c");
        assert_eq!(shell_flags("fish", false), "-c");
        assert_eq!(shell_flags("cmd.exe", false), "/c");
        assert_eq!(shell_flags("powershell.exe", false), "-Command");
    }

    #[test]
    fn wrap_in_shell_basic() {
        assert_eq!(
            wrap_in_shell("echo hello", "bash", true),
            "bash -ic 'echo hello'"
        );
        assert_eq!(
            wrap_in_shell("echo hello", "bash", false),
            "bash -c 'echo hello'"
        );
        assert_eq!(
            wrap_in_shell("echo hello", "zsh", false),
            "zsh -c 'echo hello'"
        );
        assert_eq!(
            wrap_in_shell("echo hello", "sh", false),
            "sh -c 'echo hello'"
        );
    }

    #[test]
    fn wrap_in_shell_escapes_single_quotes() {
        assert_eq!(
            wrap_in_shell("echo 'hi'", "bash", false),
            "bash -c 'echo '\\''hi'\\'''",
        );
    }

    #[test]
    fn build_final_command_with_shell_and_interactive() {
        let argv = vec!["ls".to_string(), "-la".to_string()];
        assert_eq!(
            build_final_command(&argv, "bash", false, true),
            r#"bash -ic 'ls '\''-la'\'''"#
        );
        assert_eq!(
            build_final_command(&argv, "bash", false, false),
            r#"bash -c ''\''ls'\'' '\''-la'\'''"#
        );
    }

    #[test]
    fn build_final_command_shell_string_mode_avoids_double_wrapping() {
        let argv = vec!["echo $HOME && ls".to_string()];
        assert_eq!(
            build_final_command(&argv, "", true, false),
            "echo $HOME && ls"
        );
        assert_eq!(
            build_final_command(&argv, "bash", true, false),
            "bash -c 'echo $HOME && ls'"
        );
    }

    #[test]
    fn build_final_command_quotes_unsafe_argv0() {
        let argv = vec!["my cmd".to_string(), "-la".to_string()];
        let result = build_final_command(&argv, "bash", false, true);
        assert_eq!(result, r#"bash -ic ''\''my cmd'\'' '\''-la'\'''"#);

        let argv2 = vec!["foo;bar".to_string()];
        let result2 = build_final_command(&argv2, "bash", false, true);
        assert_eq!(result2, r#"bash -ic ''\''foo;bar'\'''"#);
    }

    #[test]
    fn interactive_shell_command_quotes_unsafe_words() {
        let argv = vec!["ls".to_string(), "hello world".to_string()];
        assert_eq!(build_interactive_shell_command(&argv), "ls 'hello world'");

        let argv2 = vec!["my cmd".to_string()];
        assert_eq!(build_interactive_shell_command(&argv2), "'my cmd'");

        let argv3 = vec!["/usr/bin/ls".to_string(), "-l".to_string()];
        assert_eq!(build_interactive_shell_command(&argv3), "/usr/bin/ls '-l'");

        let argv4 = vec!["$HOME".to_string()];
        assert_eq!(build_interactive_shell_command(&argv4), "'$HOME'");
    }

    #[test]
    fn build_final_command_without_shell() {
        let argv = vec!["echo".to_string(), "hello".to_string()];
        let result = build_final_command(&argv, "", false, false);
        assert_eq!(result, build_remote_command(&argv));
    }

    #[test]
    fn resolve_shell_no_shell_flag_wins() {
        assert_eq!(resolve_shell(Some("bash"), true, Some("zsh"), "sh"), None);
    }

    #[test]
    fn resolve_shell_cli_shell_wins() {
        assert_eq!(
            resolve_shell(Some("bash"), false, Some("zsh"), "sh"),
            Some("bash".to_string())
        );
    }

    #[test]
    fn resolve_shell_cli_false_disables() {
        assert_eq!(resolve_shell(Some("false"), false, Some("zsh"), "sh"), None);
    }

    #[test]
    fn resolve_shell_server_shell_used() {
        assert_eq!(
            resolve_shell(None, false, Some("zsh"), "bash"),
            Some("zsh".to_string())
        );
    }

    #[test]
    fn resolve_shell_server_empty_disables() {
        assert_eq!(resolve_shell(None, false, Some(""), "bash"), None);
    }

    #[test]
    fn resolve_shell_defaults_used() {
        assert_eq!(
            resolve_shell(None, false, None, "bash"),
            Some("bash".to_string())
        );
    }

    #[test]
    fn resolve_shell_defaults_empty_returns_none() {
        assert_eq!(resolve_shell(None, false, None, ""), None);
    }

    #[test]
    fn unsafe_shell_name_is_disabled() {
        assert_eq!(
            resolve_shell(Some("sh;touch /tmp/pwned"), false, None, "bash"),
            None
        );
        assert_eq!(wrap_in_shell("id", "sh;echo injected", false), "sh -c 'id'");
    }

    #[test]
    fn dialect_inference_handles_windows_and_posix_shells() {
        use super::{ShellDialect, TargetOs};
        assert_eq!(ShellDialect::from_shell_name("cmd.exe"), ShellDialect::Cmd);
        assert_eq!(
            ShellDialect::from_shell_name(r"C:\Windows\System32\cmd.exe"),
            ShellDialect::Cmd
        );
        assert_eq!(
            ShellDialect::from_shell_name("powershell.exe"),
            ShellDialect::PowerShell
        );
        assert_eq!(
            ShellDialect::from_shell_name("pwsh"),
            ShellDialect::PowerShell
        );
        assert_eq!(
            ShellDialect::from_shell_name("/usr/bin/bash"),
            ShellDialect::Posix
        );

        assert_eq!(
            ShellDialect::for_target(None, Some(TargetOs::Windows)),
            ShellDialect::Cmd
        );
        assert_eq!(
            ShellDialect::for_target(Some("bash"), Some(TargetOs::Windows)),
            ShellDialect::Posix
        );
        assert_eq!(
            ShellDialect::for_target(Some("pwsh"), None),
            ShellDialect::PowerShell
        );
        assert_eq!(ShellDialect::for_target(None, None), ShellDialect::Posix);
    }

    #[test]
    fn cmd_dialect_quotes_args_and_wraps_with_d_s_c() {
        use super::{
            ShellDialect, build_final_command_for_dialect, build_remote_command_for_dialect,
            cmd_quote_arg,
        };
        assert_eq!(cmd_quote_arg("whoami"), "whoami");
        assert_eq!(cmd_quote_arg(""), "\"\"");
        assert_eq!(cmd_quote_arg("hello world"), "\"hello world\"");
        assert_eq!(
            cmd_quote_arg(r"C:\Program Files\"),
            r#""C:\Program Files\\""#
        );
        assert_eq!(cmd_quote_arg("a&b|c<d>e^f%g"), "\"a&b|c<d>e^f%g\"");

        let argv = vec!["echo".into(), "hello world".into(), "a&b".into()];
        assert_eq!(
            build_remote_command_for_dialect(&argv, ShellDialect::Cmd),
            "echo \"hello world\" \"a&b\""
        );
        assert_eq!(
            build_final_command_for_dialect(&argv, "", false, false, ShellDialect::Cmd),
            "echo \"hello world\" \"a&b\""
        );
        assert_eq!(
            build_final_command_for_dialect(&argv, "cmd.exe", false, false, ShellDialect::Cmd),
            "cmd.exe /d /s /c \"echo \"hello world\" \"a&b\"\""
        );
        assert_eq!(
            build_final_command_for_dialect(
                &["dir C:\\Users & whoami".into()],
                "",
                true,
                false,
                ShellDialect::Cmd,
            ),
            "dir C:\\Users & whoami"
        );
    }

    #[test]
    fn powershell_dialect_encodes_utf16le_base64_and_handles_interactive() {
        use super::{
            ShellDialect, build_final_command_for_dialect, encode_powershell_command,
            wrap_in_shell_for_dialect,
        };
        use base64::Engine as _;

        let raw = "Write-Output $PSVersionTable.PSVersion; echo 'a & b | c < d > e ^ f %PATH%'";
        let wrapped =
            wrap_in_shell_for_dialect(raw, "powershell.exe", false, ShellDialect::PowerShell);
        let prefix =
            "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand ";
        assert!(wrapped.starts_with(prefix), "got: {wrapped}");
        let b64 = &wrapped[prefix.len()..];
        assert_eq!(b64, encode_powershell_command(raw));
        // Roundtrip UTF-16LE Base64 back to the exact original script.
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        assert_eq!(bytes.len() % 2, 0);
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        assert_eq!(String::from_utf16(&units).unwrap(), raw);

        // Interactive (-it) uses -NoProfile -Command with '' single-quote doubling.
        let interactive =
            wrap_in_shell_for_dialect("echo 'hi'", "pwsh", true, ShellDialect::PowerShell);
        assert_eq!(interactive, "pwsh -NoProfile -Command 'echo ''hi'''");

        // Direct argv wrapped in PowerShell propagates $LASTEXITCODE.
        let argv_cmd = build_final_command_for_dialect(
            &["git".into(), "commit".into(), "-m".into(), "it's ok".into()],
            "pwsh.exe",
            false,
            false,
            ShellDialect::PowerShell,
        );
        let pwsh_prefix = "pwsh.exe -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand ";
        assert!(argv_cmd.starts_with(pwsh_prefix));
        let decoded_bytes = base64::engine::general_purpose::STANDARD
            .decode(&argv_cmd[pwsh_prefix.len()..])
            .unwrap();
        let decoded_units: Vec<u16> = decoded_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let decoded = String::from_utf16(&decoded_units).unwrap();
        assert!(decoded.contains("& 'git' 'commit' '-m' 'it''s ok'"));
        assert!(decoded.contains("exit $LASTEXITCODE"));
    }

    #[test]
    fn resolve_local_shell_preserves_directory_paths_and_rejects_injection() {
        use super::resolve_local_shell;
        assert_eq!(
            resolve_local_shell(None, false, "/opt/homebrew/bin/zsh"),
            Some("/opt/homebrew/bin/zsh".to_string())
        );
        assert_eq!(
            resolve_local_shell(None, false, r"C:\Windows\System32\cmd.exe"),
            Some(r"C:\Windows\System32\cmd.exe".to_string())
        );
        assert_eq!(
            resolve_local_shell(Some(r"C:\Program Files\Git\bin\bash.exe"), false, "cmd.exe"),
            Some(r"C:\Program Files\Git\bin\bash.exe".to_string())
        );
        assert_eq!(
            resolve_local_shell(Some("sh;touch /tmp/pwn"), false, "/bin/sh"),
            None
        );
        assert_eq!(resolve_local_shell(Some("false"), false, "/bin/sh"), None);
        assert_eq!(resolve_local_shell(Some("bash"), true, "/bin/sh"), None);
    }
}
