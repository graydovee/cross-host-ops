// Jumpserver bastion engine.
//
// A menu-driven bastion is not session-channel-shaped: you connect, navigate an
// interactive asset menu (MFA -> search -> asset selection -> pagination), and
// end up with a PTY shell on the chosen asset. This directory module splits
// that engine by responsibility:
//   - `menu.rs`      — ANSI stripping, prompt detection, asset table parsing,
//                      and pagination helpers.
//   - `sentinel.rs`  — UUID exit-code markers, subshell command isolation, and
//                      the streaming `SentinelScanner`.
//   - `pty_shell.rs` — `PtyShell` wrapper around a russh PTY channel (cooked,
//                      raw/base64, upload, and bidirectional passthrough).
//
// Everything jumpserver-specific lives here, behind the `Gateway`/`TargetSession`
// traits — there is no jumpserver special-casing at any call site.

mod menu;
mod pty_shell;
mod sentinel;

pub(crate) use menu::{
    MFA_PROMPT_CONTAINS, SHELL_PROMPT_SUFFIXES, asset_search_found_nothing, contains_menu_prompt,
    contains_page_prompt, parse_asset_rows, parse_page_status, select_asset_id, strip_ansi,
};
#[cfg(test)]
pub(crate) use menu::{PageStatus, select_exact_asset_id};
pub(crate) use pty_shell::{PtyShell, request_default_pty};
pub(crate) use sentinel::make_marker;
