// Jumpserver bastion menu, prompt, ANSI-stripping, and asset-table helpers.

use anyhow::{Result, bail};

pub(crate) const MENU_PROMPT_CONTAINS: &str = "Opt";
pub(crate) const MFA_PROMPT_CONTAINS: &str = "MFA";
pub(crate) const SHELL_PROMPT_SUFFIXES: &[&str] = &["$ ", "# "];
pub(crate) const PAGE_PROMPT_CONTAINS: &str = "上一页";

// ---------------------------------------------------------------------------
// Prompt detection & ANSI stripping
// ---------------------------------------------------------------------------

pub(super) fn looks_like_prompt(buffer: &[u8], suffixes: &[String]) -> bool {
    let text = String::from_utf8_lossy(buffer);
    let tail = text
        .rsplit('\n')
        .next()
        .unwrap_or(text.as_ref())
        .trim_end_matches('\r');
    suffixes.iter().any(|suffix| tail.ends_with(suffix))
}

/// If `buffer` ends with a prompt, return the index where the prompt begins;
/// the command output is `buffer[..split]`.
pub(super) fn prompt_output_split(buffer: &[u8], suffixes: &[String]) -> Option<usize> {
    if !looks_like_prompt(buffer, suffixes) {
        return None;
    }
    let last_nl = buffer.iter().rposition(|&b| b == b'\n');
    Some(last_nl.map(|p| p + 1).unwrap_or(0))
}

pub(super) fn strip_leading_shell_noise(bytes: &[u8]) -> &[u8] {
    let mut index = 0;
    loop {
        while index < bytes.len() && matches!(bytes[index], b'\r' | b'\n') {
            index += 1;
        }
        if let Some(next) = skip_leading_ansi_escape(bytes, index) {
            index = next;
            continue;
        }
        break;
    }
    &bytes[index..]
}

fn skip_leading_ansi_escape(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&0x1b) {
        return None;
    }
    match bytes.get(start + 1) {
        Some(b'[') => {
            let mut index = start + 2;
            while let Some(byte) = bytes.get(index) {
                if (0x40..=0x7e).contains(byte) {
                    return Some(index + 1);
                }
                index += 1;
            }
            None
        }
        Some(b']') => {
            let mut index = start + 2;
            while let Some(byte) = bytes.get(index) {
                if *byte == 0x07 {
                    return Some(index + 1);
                }
                if *byte == 0x1b && bytes.get(index + 1) == Some(&b'\\') {
                    return Some(index + 2);
                }
                index += 1;
            }
            None
        }
        _ => None,
    }
}

pub(crate) fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == 0x1b {
            index += 1;
            if index >= bytes.len() {
                break;
            }
            match bytes[index] {
                b'[' => {
                    index += 1;
                    while index < bytes.len() {
                        let byte = bytes[index];
                        index += 1;
                        if (0x40..=0x7e).contains(&byte) {
                            break;
                        }
                    }
                }
                b']' => {
                    index += 1;
                    while index < bytes.len() {
                        let byte = bytes[index];
                        index += 1;
                        if byte == 0x07 {
                            break;
                        }
                        if byte == 0x1b && bytes.get(index) == Some(&b'\\') {
                            index += 1;
                            break;
                        }
                    }
                }
                _ => {
                    index += 1;
                }
            }
            continue;
        }
        if let Some(ch) = input[index..].chars().next() {
            output.push(ch);
            index += ch.len_utf8();
        } else {
            break;
        }
    }
    output
}

// ---------------------------------------------------------------------------
// Asset table & pagination parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct JumpserverAssetRow {
    pub id: String,
    pub hostname: String,
    pub ip: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PageStatus {
    pub current: u32,
    pub total: u32,
}

pub(crate) fn parse_asset_rows(text: &str) -> Vec<JumpserverAssetRow> {
    let clean = strip_ansi(text);
    clean
        .lines()
        .filter_map(|line| {
            let columns = line.split('|').map(str::trim).collect::<Vec<_>>();
            if columns.len() < 3 {
                return None;
            }
            let id = columns[0];
            let hostname = columns[1];
            let ip = columns[2];
            if id.chars().all(|ch| ch.is_ascii_digit()) && looks_like_ipv4(ip) {
                Some(JumpserverAssetRow {
                    id: id.to_string(),
                    hostname: hostname.to_string(),
                    ip: ip.to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn select_exact_asset_id(text: &str, ip: &str) -> Result<Option<String>> {
    let matches = parse_asset_rows(text)
        .into_iter()
        .filter(|row| row.ip == ip)
        .collect::<Vec<_>>();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0].id.clone())),
        count => bail!(
            "jumpserver asset search for {} returned {} exact matches",
            ip,
            count
        ),
    }
}

pub(crate) fn select_asset_id(text: &str, target: &str, ip: &str) -> Result<Option<String>> {
    let rows = parse_asset_rows(text);
    let exact_ip = rows.iter().filter(|row| row.ip == ip).collect::<Vec<_>>();
    if exact_ip.len() == 1 {
        return Ok(Some(exact_ip[0].id.clone()));
    }

    let normalized_target = normalize_asset_name(target);
    let hostname_matches = rows
        .iter()
        .filter(|row| normalize_asset_name(&row.hostname).contains(&normalized_target))
        .collect::<Vec<_>>();
    if hostname_matches.len() == 1 {
        return Ok(Some(hostname_matches[0].id.clone()));
    }

    match exact_ip.len() {
        0 if hostname_matches.is_empty() => Ok(None),
        0 => bail!(
            "jumpserver asset search for {} returned {} hostname matches",
            target,
            hostname_matches.len()
        ),
        count => bail!(
            "jumpserver asset search for {} returned {} exact matches",
            ip,
            count
        ),
    }
}

fn normalize_asset_name(value: &str) -> String {
    value.to_ascii_lowercase().replace('.', "-")
}

fn looks_like_ipv4(value: &str) -> bool {
    let parts = value.split('.').collect::<Vec<_>>();
    parts.len() == 4
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()))
}

pub(crate) fn parse_page_status(text: &str) -> Option<PageStatus> {
    let clean = strip_ansi(text);
    let (_, rest) = clean.split_once("页码：")?;
    let current = rest
        .split(|ch: char| !ch.is_ascii_digit())
        .find(|part| !part.is_empty())?
        .parse()
        .ok()?;
    let (_, rest) = clean.split_once("总页数：")?;
    let total = rest
        .split(|ch: char| !ch.is_ascii_digit())
        .find(|part| !part.is_empty())?
        .parse()
        .ok()?;
    Some(PageStatus { current, total })
}

pub(crate) fn contains_menu_prompt(text: &str) -> bool {
    strip_ansi(text).contains(MENU_PROMPT_CONTAINS)
}

pub(crate) fn contains_page_prompt(text: &str) -> bool {
    let clean = strip_ansi(text);
    clean.contains(PAGE_PROMPT_CONTAINS) && clean.trim_end().ends_with(':')
}

/// True when the pending buffer shows a *completed* asset-search render that
/// produced zero candidate rows: the bastion is back at its menu prompt
/// (waiting for input) and no asset table row follows the echoed search term.
/// The echoed input is excluded from the menu-prompt scan so a search term
/// that itself contains the prompt marker (e.g. a host named "Optimus")
/// cannot trigger a false positive while the table is still streaming.
pub(crate) fn asset_search_found_nothing(text: &str, typed_search: &str) -> bool {
    let clean = strip_ansi(text);
    let after_echo = match clean.find(typed_search) {
        Some(pos) => &clean[pos + typed_search.len()..],
        None => clean.as_str(),
    };
    contains_menu_prompt(after_echo) && parse_asset_rows(after_echo).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_asset_table_and_selects_exact_ip() {
        let text = r#"
  ID    | 主机名                                                                             | IP                                       | 备注
+-------+------------------------------------------------------------------------------------+------------------------------------------+------------------------------------------------+
  1     | asset-198.51.100.3                                           | 198.51.100.3                             |
  2     | asset-198.51.100.30                                          | 198.51.100.30                            |
  3     | asset-198.51.100.31                                          | 198.51.100.31                            |
页码：1，每页行数：9，总页数：1，总数量：3
Opt>
"#;
        assert_eq!(
            select_exact_asset_id(text, "198.51.100.3").unwrap(),
            Some("1".to_string())
        );
        assert_eq!(select_exact_asset_id(text, "198.51.100.4").unwrap(), None);
    }

    #[test]
    fn parses_ansi_paginated_asset_table() {
        let text = "\u{1b}[H\u{1b}[2J  \u{1b}[1;32mID\u{1b}[0m | \u{1b}[1;32m主机名\u{1b}[0m | \u{1b}[1;32mIP\u{1b}[0m | 备注\n\
  1  | ass....30 | 198.51.100.30 | \n\
\u{1b}[32m页码：1，每页行数：1，总页数：3，总数量：3\u{1b}[0m\n\
上一页：P/p  下一页：Enter|N/n  返回：B/b\n:";
        assert_eq!(
            select_exact_asset_id(text, "198.51.100.30").unwrap(),
            Some("1".to_string())
        );
        assert_eq!(
            parse_page_status(text),
            Some(PageStatus {
                current: 1,
                total: 3
            })
        );
        assert!(contains_page_prompt(text));
    }

    #[test]
    fn selects_exact_ip_when_jumpserver_returns_prefix_candidates() {
        let text = "\
  1 | seattle-5-a-1-zen-seattle0t-107.151.166.2 | 107.151.166.2 | \n\
  2 | seattle-5-a-1-zen-seattle0t-107.151.166.24 | 107.151.166.24 | \n\
页码：1，每页行数：32，总页数：1，总数量：2\n\
Opt>";
        assert_eq!(
            select_asset_id(text, "zen-seattle0t-107-151-166-2", "107.151.166.2").unwrap(),
            Some("1".to_string())
        );
    }

    #[test]
    fn hostname_disambiguates_duplicate_exact_ips() {
        let text = "\
  1 | asset-a-10.0.0.1 | 10.0.0.1 | \n\
  2 | asset-b-10.0.0.1 | 10.0.0.1 | \n\
页码：1，每页行数：32，总页数：1，总数量：2\n\
Opt>";
        assert_eq!(
            select_asset_id(text, "asset-b-10-0-0-1", "10.0.0.1").unwrap(),
            Some("2".to_string())
        );
    }

    #[test]
    fn duplicate_exact_asset_ids_are_rejected() {
        let text = "\
  1 | host-a | 10.0.0.1 | \n\
  2 | host-b | 10.0.0.1 | \n\
页码：1，每页行数：9，总页数：1，总数量：2\n\
Opt>";
        let error = select_exact_asset_id(text, "10.0.0.1").unwrap_err();
        assert!(error.to_string().contains("returned 2 exact matches"));
    }

    #[test]
    fn no_match_render_back_at_menu_is_detected() {
        let text = "\
xxx\r\n\
  ID    | 主机名 | IP | 备注\n\
+-------+--------+----+----+\n\
页码：1，每页行数：9，总页数：0，总数量：0\n\
Opt>";
        assert!(asset_search_found_nothing(text, "xxx"));
    }

    #[test]
    fn echo_only_mid_render_is_not_no_match() {
        assert!(!asset_search_found_nothing("xxx\r\n", "xxx"));
    }

    #[test]
    fn search_term_containing_prompt_marker_is_not_false_positive() {
        let echo_only = "Optimus\r\n";
        assert!(!asset_search_found_nothing(echo_only, "Optimus"));

        let populated = "\
Optimus\r\n\
  1 | host-a | 10.0.0.1 | \n\
  2 | host-b | 10.0.0.2 | \n\
页码：1，每页行数：9，总页数：1，总数量：2\n\
Opt>";
        assert!(!asset_search_found_nothing(populated, "Optimus"));
    }

    #[test]
    fn populated_search_is_not_no_match() {
        let text = "\
xxx\r\n\
  1 | host-a | 10.0.0.1 | \n\
页码：1，每页行数：9，总页数：1，总数量：1\n\
Opt>";
        assert!(!asset_search_found_nothing(text, "xxx"));
    }
}
