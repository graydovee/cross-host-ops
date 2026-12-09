// Shell command construction utilities.
//
// Backend-agnostic helpers for quoting argv, wrapping commands in a shell,
// and constructing `SessionExecSpec` for each gateway.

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

/// Build a remote command string by shell-quoting every argument.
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

/// Wrap a command string in the specified shell invocation.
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

/// Build the final remote command for SSH-based gateways and review display.
///
/// - When `shell_command` is true (`xho exec host "cmd"`), an empty `shell`
///   returns the raw command string verbatim so sshd's login shell runs it
///   once without double-wrapping; a non-empty `shell` wraps it once.
/// - When `shell_command` is false (`xho exec host -- cmd args`), an empty
///   `shell` quotes argv cleanly; a non-empty `shell` wraps it once (using
///   `-ic` only when `interactive` is true).
pub fn build_final_command(
    argv: &[String],
    shell: &str,
    shell_command: bool,
    interactive: bool,
) -> String {
    match ExecCommand::from_wire(argv, shell_command) {
        ExecCommand::Shell(raw) => {
            if shell.is_empty() {
                raw
            } else {
                wrap_in_shell(&raw, shell, interactive)
            }
        }
        ExecCommand::Argv(args) => {
            if shell.is_empty() {
                build_remote_command(&args)
            } else {
                let shell_inner = if interactive {
                    build_interactive_shell_command(&args)
                } else {
                    build_remote_command(&args)
                };
                wrap_in_shell(&shell_inner, shell, interactive)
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
}
