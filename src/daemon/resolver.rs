// Daemon target resolver module.
// Maps CLI targets to Vec<Route> for gateway dispatch.

use std::path::Path;

use anyhow::{Result, anyhow, bail};

use crate::config::{
    AppConfig, FallbackEntry, GatewayConfig, ServerConfigFile, parse_ssh_config,
    resolve_server_entry, resolve_ssh_host,
};
use crate::protocol::{ServerListRow, ServerListSourceStatus};
use crate::types::ServerListSource;

use super::gateway::Route;

// ---------------------------------------------------------------------------
// Resolver — produces Vec<Route> for daemon gateway dispatch
// ---------------------------------------------------------------------------

/// The reserved alias representing the local daemon's own `server.toml`.
const LOCAL_SOURCE_ALIAS: &str = "local";

/// The reserved target for executing on the gateway's own host.
const SELF_TARGET: &str = "_self";

/// Reserved gateway name for local host access via LocalhostGateway.
const SELF_GATEWAY_NAME: &str = "_self";

/// Resolved route candidates plus an optional user-facing warning.
#[derive(Clone, Debug)]
pub struct ResolveResult {
    pub routes: Vec<Route>,
    pub warning: Option<String>,
}

/// Pure resolver that maps a CLI target string into an ordered list of
/// `Route` candidates. Each Route contains a gateway_name and an end_target.
/// The same inputs always produce the same outputs (idempotence, Req 7.1).
pub struct Resolver<'a> {
    config: &'a AppConfig,
    server_config: &'a ServerConfigFile,
    gateways: &'a [GatewayConfig],
    /// Optional pre-computed merged server-list view from the aggregator.
    /// When provided, bare-alias resolution checks all sources for uniqueness
    /// and explicit `<jump_name>:<server_alias>` lookups can verify the alias
    /// exists in sources that successfully reported a list.
    merged_rows: &'a [ServerListRow],
    source_status: &'a [(ServerListSource, ServerListSourceStatus)],
    /// Names of dynamically registered gateways (reverse proxy nodes, `_self`).
    dynamic_gateway_names: &'a [String],
}

impl<'a> Resolver<'a> {
    pub fn new(
        config: &'a AppConfig,
        server_config: &'a ServerConfigFile,
        gateways: &'a [GatewayConfig],
    ) -> Self {
        Self {
            config,
            server_config,
            gateways,
            merged_rows: &[],
            source_status: &[],
            dynamic_gateway_names: &[],
        }
    }

    /// Create a resolver with a pre-computed merged server-list view.
    /// This enables cross-source bare-alias disambiguation.
    pub fn with_merged_view(
        config: &'a AppConfig,
        server_config: &'a ServerConfigFile,
        gateways: &'a [GatewayConfig],
        merged_rows: &'a [ServerListRow],
        source_status: &'a [(ServerListSource, ServerListSourceStatus)],
    ) -> Self {
        Self {
            config,
            server_config,
            gateways,
            merged_rows,
            source_status,
            dynamic_gateway_names: &[],
        }
    }

    /// Set the dynamic gateway names (reverse proxy nodes, `_self`).
    pub fn with_dynamic_gateways(mut self, names: &'a [String]) -> Self {
        self.dynamic_gateway_names = names;
        self
    }

    /// Check if a name matches any gateway (static config or dynamic).
    fn is_any_gateway_name(&self, name: &str) -> bool {
        self.gateways.iter().any(|gc| gc.name() == name)
            || self.dynamic_gateway_names.contains(&name.to_string())
    }

    /// Resolve a CLI target string into candidate `Route`s.
    ///
    /// Parsing rules:
    /// 1. `<jump_name>:<server_alias>` — explicit qualification.
    /// 2. `<server_alias>` — bare, merged-view lookup.
    /// 3. `<host_or_ip>` — legacy SSH-config / IP fallback.
    ///
    /// Candidate ordering:
    /// 1. Server-config matches against the named source.
    /// 2. `ssh.fallback`-driven candidates in declared order.
    /// 3. No implicit fan-out to all `xhod` gateways.
    pub fn resolve(&self, input: &str) -> Result<Vec<Route>> {
        Ok(self.resolve_with_warning(input)?.routes)
    }

    pub fn resolve_with_warning(&self, input: &str) -> Result<ResolveResult> {
        // Handle _self target → route to _self gateway (LocalhostGateway).
        if input == SELF_TARGET {
            if self.is_any_gateway_name(SELF_GATEWAY_NAME) {
                return Ok(ResolveResult {
                    routes: vec![Route {
                        gateway_name: SELF_GATEWAY_NAME.to_string(),
                        end_target: SELF_TARGET.to_string(),
                    }],
                    warning: None,
                });
            }
            // _self gateway not registered; fall through to error.
            bail!("'_self' target is not available on this daemon");
        }

        // Try explicit `<jump_name>:<server_alias>` form first.
        if let Some((jump_name, server_alias)) = parse_explicit_qualified(input) {
            return Ok(ResolveResult {
                routes: self.resolve_explicit(jump_name, server_alias)?,
                warning: None,
            });
        }

        // Handle bare gateway name → route to gateway with _self end_target.
        // This enables `xho exec node-1:node-2 cmd` where "node-2" is a
        // reverse proxy gateway name (no further colon-separated sub-target).
        if self.is_any_gateway_name(input) && input != LOCAL_SOURCE_ALIAS {
            return Ok(ResolveResult {
                routes: vec![Route {
                    gateway_name: input.to_string(),
                    end_target: SELF_TARGET.to_string(),
                }],
                warning: None,
            });
        }

        // Try bare `<server_alias>` against the merged server-list view.
        let mut candidates = Vec::new();

        // If a merged view is available, use it for cross-source disambiguation.
        if !self.merged_rows.is_empty() {
            match self.resolve_bare_from_merged_view(input) {
                Ok(Some(result)) => return Ok(result),
                Ok(None) => {
                    // Not matched by alias in merged view; fall through to
                    // local server.toml host/IP and derived-IP matching.
                }
                Err(e) => return Err(e),
            }
        }

        // Fall back to local server config (alias, host/IP, derived IP).
        self.append_server_config_routes(&mut candidates, input);
        if !candidates.is_empty() {
            return Ok(ResolveResult {
                routes: candidates,
                warning: None,
            });
        }

        // Fall through to `ssh.fallback`-driven candidates (legacy path).
        self.append_fallback_routes(&mut candidates, input)?;

        if candidates.is_empty() {
            bail!(
                "target '{}' does not match any server config entry or ssh.fallback source",
                input
            );
        }
        Ok(ResolveResult {
            routes: candidates,
            warning: None,
        })
    }

    /// Resolve an explicitly qualified `<jump_name>:<server_alias>`.
    fn resolve_explicit(&self, jump_name: &str, server_alias: &str) -> Result<Vec<Route>> {
        if jump_name == LOCAL_SOURCE_ALIAS {
            // Look up in the local server config only.
            if let Some(route) = self.lookup_local_server(server_alias) {
                return Ok(vec![route]);
            }
            bail!(
                "server alias '{}' not found in local server config",
                server_alias
            );
        }

        // Look up the gateway by name in static config.
        let gc = self.gateways.iter().find(|gc| gc.name() == jump_name);

        // If not in static config, check dynamic gateways.
        if gc.is_none() {
            if self.dynamic_gateway_names.contains(&jump_name.to_string()) {
                // Dynamic gateway — create route directly.
                return Ok(vec![Route {
                    gateway_name: jump_name.to_string(),
                    end_target: server_alias.to_string(),
                }]);
            }
            return Err(anyhow!("gateway name '{}' not found", jump_name));
        }

        let gc = gc.unwrap();

        // Validate explicit targets only when the relevant source successfully
        // reported a list. An empty successful list proves absence; an
        // unsupported source such as jumpserver cannot prove absence.
        if self.explicit_source_reported_ok(jump_name, server_alias) {
            let input_display_name = format!("{}:{}", jump_name, server_alias);
            let found = self
                .merged_rows
                .iter()
                .any(|row| full_target_name(&row.source, &row.server.alias) == input_display_name);
            if !found {
                bail!(
                    "target '{}' not found in merged server list",
                    input_display_name
                );
            }
        }

        // Build a route through this gateway to the named server alias.
        let route = Route {
            gateway_name: gc.name().to_string(),
            end_target: server_alias.to_string(),
        };
        Ok(vec![route])
    }

    /// Resolve a bare `<server_alias>` against the merged server-list view.
    ///
    /// Returns:
    /// - `Ok(Some(result))` if the alias is found in one or more sources.
    /// - `Ok(None)` if the alias is not found in any source.
    fn resolve_bare_from_merged_view(&self, alias: &str) -> Result<Option<ResolveResult>> {
        // Collect all sources that contain this server alias.
        let matching_rows: Vec<&ServerListRow> = self
            .merged_rows
            .iter()
            .filter(|row| row.server.alias == alias)
            .collect();

        if matching_rows.is_empty() {
            return Ok(None);
        }

        // Deduplicate by full display name while preserving merged-list order.
        let mut matches: Vec<(String, Route)> = Vec::new();
        for row in &matching_rows {
            let display_name = full_target_name(&row.source, alias);
            if !matches.iter().any(|(name, _)| name == &display_name) {
                matches.push((display_name, route_from_source(&row.source, alias)?));
            }
        }

        let chosen = matches
            .first()
            .ok_or_else(|| anyhow!("no resolved target candidates"))?;
        let warning = if matches.len() > 1 {
            let also_found = matches
                .iter()
                .skip(1)
                .map(|(display_name, _)| user_friendly_target_name(display_name))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!(
                "warning: target '{}' matched multiple sources; using {}; also found {}",
                alias,
                user_friendly_target_name(&chosen.0),
                also_found
            ))
        } else {
            None
        };
        Ok(Some(ResolveResult {
            routes: vec![chosen.1.clone()],
            warning,
        }))
    }

    /// Append routes from the local server config for a bare alias.
    fn append_server_config_routes(&self, candidates: &mut Vec<Route>, input: &str) {
        // Check by alias first.
        if let Some(route) = self.lookup_local_server(input) {
            candidates.push(route);
            return;
        }

        // Check by host match.
        if let Some(route) = self.lookup_local_server_by_host(input) {
            candidates.push(route);
            return;
        }

        // Check by derived IP match.
        let ip = derive_target_ip(input);
        if ip != input
            && let Some(route) = self.lookup_local_server_by_host(&ip)
        {
            candidates.push(route);
        }
    }

    /// Append fallback-driven candidates in the order declared in `ssh.fallback`.
    /// When `ssh.fallback` is empty or all entries are disabled, this contributes
    /// zero candidates.
    fn append_fallback_routes(&self, candidates: &mut Vec<Route>, input: &str) -> Result<()> {
        let ip = derive_target_ip(input);

        for entry in &self.config.ssh.fallback {
            match entry {
                FallbackEntry::Local => {
                    if let Some(route) = self.resolve_ssh_config_route(input, &ip)? {
                        candidates.push(route);
                    }
                }
                FallbackEntry::Gateway(name) => {
                    // Look up the named [[gateways]] entry
                    let gc = self
                        .gateways
                        .iter()
                        .find(|gc| gc.name() == name.as_str())
                        .ok_or_else(|| anyhow!(
                            "ssh.fallback references gateway '{}' which is not defined in [[gateways]]",
                            name
                        ))?;
                    candidates.push(Route {
                        gateway_name: gc.name().to_string(),
                        end_target: input.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Look up a server alias in the local `ServerConfigFile` by alias name.
    fn lookup_local_server(&self, alias: &str) -> Option<Route> {
        let server = self.server_config.servers.get(alias)?;
        let entry = resolve_server_entry(alias, server, &self.server_config.defaults, None).ok()?;
        Some(Route {
            gateway_name: "local".to_string(),
            end_target: entry.alias,
        })
    }

    /// Look up a server in the local `ServerConfigFile` by host field (deterministic order).
    fn lookup_local_server_by_host(&self, host: &str) -> Option<Route> {
        let (alias, server) = self
            .server_config
            .servers
            .iter()
            .filter(|(_, s)| s.host == host)
            .min_by(|(a, _), (b, _)| a.cmp(b))?;
        let entry = resolve_server_entry(alias, server, &self.server_config.defaults, None).ok()?;
        Some(Route {
            gateway_name: "local".to_string(),
            end_target: entry.alias,
        })
    }

    /// Resolve via SSH config as a fallback, producing a direct (local) route.
    fn resolve_ssh_config_route(&self, input: &str, ip: &str) -> Result<Option<Route>> {
        let ssh_path = Path::new(&self.config.ssh.ssh_config_path);
        let entries = parse_ssh_config(ssh_path)?;
        if let Some(entry) = resolve_ssh_host(&entries, ip) {
            if entry.proxy_command.is_some() {
                bail!("ProxyCommand is not supported for direct SSH targets");
            }
            // Verify minimum required fields exist.
            if entry.user.is_none() {
                return Ok(None);
            }
            if entry.identity_file.is_none() {
                return Ok(None);
            }
            return Ok(Some(Route {
                gateway_name: "local".to_string(),
                end_target: input.to_string(),
            }));
        }
        Ok(None)
    }

    fn explicit_source_reported_ok(&self, jump_name: &str, server_alias: &str) -> bool {
        let exact_source = explicit_source_path(jump_name, server_alias);
        if let Some(status) = self.gateway_source_status(&exact_source) {
            return matches!(status, ServerListSourceStatus::Ok);
        }
        if exact_source != jump_name
            && let Some(status) = self.gateway_source_status(jump_name)
        {
            return matches!(status, ServerListSourceStatus::Ok);
        }
        false
    }

    fn gateway_source_status(&self, path: &str) -> Option<&ServerListSourceStatus> {
        self.source_status
            .iter()
            .find_map(|(source, status)| match source {
                ServerListSource::Gateway(source_path) if source_path == path => Some(status),
                _ => None,
            })
    }
}

fn explicit_source_path(jump_name: &str, server_alias: &str) -> String {
    match server_alias.rsplit_once(':') {
        Some((nested_source, _)) => format!("{}:{}", jump_name, nested_source),
        None => jump_name.to_string(),
    }
}

fn full_target_name(source: &ServerListSource, alias: &str) -> String {
    match source {
        ServerListSource::Local => format!("{}:{}", LOCAL_SOURCE_ALIAS, alias),
        ServerListSource::Gateway(path) => format!("{}:{}", path, alias),
    }
}

/// Strip the `local:` prefix for user-facing display.
/// Used in ambiguity warnings so users see bare aliases for local entries.
fn user_friendly_target_name(full_name: &str) -> String {
    full_target_name_strip_local(full_name)
}

fn full_target_name_strip_local(name: &str) -> String {
    name.strip_prefix("local:").unwrap_or(name).to_string()
}

fn route_from_source(source: &ServerListSource, alias: &str) -> Result<Route> {
    match source {
        ServerListSource::Local => Ok(Route {
            gateway_name: LOCAL_SOURCE_ALIAS.to_string(),
            end_target: alias.to_string(),
        }),
        ServerListSource::Gateway(path) => {
            let (gateway_name, rest) = path
                .split_once(':')
                .map_or((path.as_str(), None), |(first, rest)| (first, Some(rest)));
            if gateway_name.is_empty() {
                bail!("invalid empty gateway in server-list source '{}'", path);
            }
            let end_target = match rest {
                Some(rest) if !rest.is_empty() => format!("{}:{}", rest, alias),
                _ => alias.to_string(),
            };
            Ok(Route {
                gateway_name: gateway_name.to_string(),
                end_target,
            })
        }
    }
}

/// Parse an input string as `<gateway_name>:<end_target>`.
/// Splits on the FIRST colon only, so multi-colon targets like
/// `"remote-xhod:sub-gw:server1"` parse as gateway="remote-xhod", end_target="sub-gw:server1".
/// Returns `None` if there is no colon, if either part is empty, or if the
/// part after the first colon is purely numeric (port-like, e.g. "host:22").
fn parse_explicit_qualified(input: &str) -> Option<(&str, &str)> {
    // Bare IPv6 literals (e.g. `2001:db8:85a3::1`) are not gateway-qualified.
    if input.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    // Split on the first colon only.
    let colon_pos = input.find(':')?;
    let gateway_name = &input[..colon_pos];
    let end_target = &input[colon_pos + 1..];

    // Both parts must be non-empty.
    if gateway_name.is_empty() || end_target.is_empty() {
        return None;
    }

    // Reject if end_target starts with ':' (e.g. IPv6 "fe80::1" splits to
    // gateway="fe80", end_target=":1" — the leading colon signals IPv6).
    if end_target.starts_with(':') {
        return None;
    }

    // If the part after the first colon is purely numeric, treat it as a port
    // (e.g. "host:22") rather than an explicit qualification.
    if end_target.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }

    Some((gateway_name, end_target))
}

/// Derive an IP address from a hostname suffix pattern like "foo-192-0-2-163".
pub fn derive_target_ip(input: &str) -> String {
    let parts = input.split('-').collect::<Vec<_>>();
    if parts.len() >= 4 {
        let tail = &parts[parts.len() - 4..];
        if tail.iter().all(|segment| {
            !segment.is_empty()
                && segment.chars().all(|ch| ch.is_ascii_digit())
                && segment.parse::<u8>().is_ok()
        }) {
            return tail.join(".");
        }
    }
    input.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AppConfig, FallbackEntry, GatewayConfig, JumpserverGatewayConfig, ServerConfigFile,
        ServerDefaults, ServerHostConfig, XhodGatewayConfig,
    };
    use std::collections::HashMap;

    #[test]
    fn derives_target_ip_from_suffix() {
        assert_eq!(derive_target_ip("foo-192-0-2-163"), "192.0.2.163");
        assert_eq!(derive_target_ip("192.0.2.163"), "192.0.2.163");
    }

    #[test]
    fn parse_explicit_qualified_valid() {
        assert_eq!(
            parse_explicit_qualified("myjump:myserver"),
            Some(("myjump", "myserver"))
        );
        assert_eq!(
            parse_explicit_qualified("local:web01"),
            Some(("local", "web01"))
        );
    }

    #[test]
    fn parse_explicit_qualified_rejects_port_like() {
        assert_eq!(parse_explicit_qualified("host:22"), None);
    }

    #[test]
    fn parse_explicit_qualified_rejects_empty_parts() {
        assert_eq!(parse_explicit_qualified(":server"), None);
        assert_eq!(parse_explicit_qualified("jump:"), None);
        assert_eq!(parse_explicit_qualified(":"), None);
    }

    #[test]
    fn parse_explicit_qualified_rejects_ipv6() {
        assert_eq!(parse_explicit_qualified("::1"), None);
        assert_eq!(parse_explicit_qualified("fe80::1"), None);
    }

    #[test]
    fn parse_explicit_qualified_rejects_no_colon() {
        assert_eq!(parse_explicit_qualified("bareserver"), None);
    }

    #[test]
    fn parse_explicit_qualified_multi_colon_two_levels() {
        assert_eq!(
            parse_explicit_qualified("remote-xhod:sub-gw:server1"),
            Some(("remote-xhod", "sub-gw:server1"))
        );
    }

    #[test]
    fn parse_explicit_qualified_multi_colon_three_levels() {
        assert_eq!(
            parse_explicit_qualified("gw:sub:deep:server1"),
            Some(("gw", "sub:deep:server1"))
        );
    }

    fn make_server_config_with(entries: Vec<(&str, &str)>) -> ServerConfigFile {
        let mut servers = HashMap::new();
        for (alias, host) in entries {
            servers.insert(
                alias.to_string(),
                ServerHostConfig {
                    host: host.to_string(),
                    port: Some(22),
                    user: "testuser".to_string(),
                    identity_file: Some("/tmp/test_key".to_string()),
                    password: None,
                    shell: None,
                    os: None,
                },
            );
        }
        ServerConfigFile {
            defaults: ServerDefaults {
                identity_file: None,
                shell: String::new(),
            },
            servers,
        }
    }

    #[test]
    fn resolver_explicit_local_found() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let routes = resolver.resolve("local:web01").unwrap();

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "local");
        assert_eq!(routes[0].end_target, "web01");
    }

    #[test]
    fn resolver_explicit_local_not_found() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let result = resolver.resolve("local:nonexistent");

        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("not found"));
    }

    #[test]
    fn resolver_explicit_gateway() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![]);
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let routes = resolver.resolve("remote1:db01").unwrap();

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "remote1");
        assert_eq!(routes[0].end_target, "db01");
    }

    #[test]
    fn resolver_explicit_unknown_gateway() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![]);
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let result = resolver.resolve("unknown:db01");

        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("not found"));
    }

    #[test]
    fn resolver_bare_alias_found_in_server_config() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let routes = resolver.resolve("web01").unwrap();

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "local");
        assert_eq!(routes[0].end_target, "web01");
    }

    #[test]
    fn resolver_bare_host_found_in_server_config() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let routes = resolver.resolve("10.0.0.1").unwrap();

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "local");
        assert_eq!(routes[0].end_target, "web01");
    }

    #[test]
    fn resolver_fallback_jumpserver_enabled() {
        let mut config = AppConfig::default();
        config.ssh.fallback = vec![FallbackEntry::Gateway("test-jump".to_string())];
        config.ssh.server_config_path = "/tmp/nonexistent_server.toml".to_string();
        config.ssh.ssh_config_path = "/tmp/nonexistent_ssh_config".to_string();

        let server_config = ServerConfigFile::default();
        let gateways = vec![GatewayConfig::Jumpserver(JumpserverGatewayConfig {
            name: "test-jump".to_string(),
            host: "jump.example.com".to_string(),
            port: 22,
            user: "admin".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
            pubkey_accepted_algorithms: None,
            totp_secret_base32: String::new(),
            totp_digits: 6,
            totp_period: 30,
            max_cached_sessions: None,
            session_idle_timeout: std::time::Duration::from_secs(300),
            suppress_history: true,
        })];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let routes = resolver.resolve("somehost").unwrap();

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "test-jump");
        assert_eq!(routes[0].end_target, "somehost");
    }

    #[test]
    fn resolver_fallback_jumpserver_disabled() {
        let mut config = AppConfig::default();
        config.ssh.fallback = vec![FallbackEntry::Gateway("nonexistent-jump".to_string())];
        config.ssh.server_config_path = "/tmp/nonexistent_server.toml".to_string();
        config.ssh.ssh_config_path = "/tmp/nonexistent_ssh_config".to_string();

        let server_config = ServerConfigFile::default();
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let result = resolver.resolve("somehost");

        assert!(result.is_err());
    }

    #[test]
    fn resolver_empty_fallback_contributes_zero_candidates() {
        let mut config = AppConfig::default();
        config.ssh.fallback = vec![];
        config.ssh.server_config_path = "/tmp/nonexistent_server.toml".to_string();
        config.ssh.ssh_config_path = "/tmp/nonexistent_ssh_config".to_string();

        let server_config = ServerConfigFile::default();
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let result = resolver.resolve("somehost");

        assert!(result.is_err());
    }

    #[test]
    fn resolver_server_config_takes_priority_over_fallback() {
        let mut config = AppConfig::default();
        config.ssh.fallback = vec![FallbackEntry::Gateway("test-jump".to_string())];
        config.ssh.server_config_path = "/tmp/nonexistent_server.toml".to_string();
        config.ssh.ssh_config_path = "/tmp/nonexistent_ssh_config".to_string();

        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways = vec![GatewayConfig::Jumpserver(JumpserverGatewayConfig {
            name: "test-jump".to_string(),
            host: "jump.example.com".to_string(),
            port: 22,
            user: "admin".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
            pubkey_accepted_algorithms: None,
            totp_secret_base32: String::new(),
            totp_digits: 6,
            totp_period: 30,
            max_cached_sessions: None,
            session_idle_timeout: std::time::Duration::from_secs(300),
            suppress_history: true,
        })];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let routes = resolver.resolve("web01").unwrap();

        // Server config match should be returned, not the jumpserver fallback
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "local");
        assert_eq!(routes[0].end_target, "web01");
    }

    #[test]
    fn resolver_idempotent() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let routes1 = resolver.resolve("web01").unwrap();
        let routes2 = resolver.resolve("web01").unwrap();

        assert_eq!(routes1.len(), routes2.len());
        for (r1, r2) in routes1.iter().zip(routes2.iter()) {
            assert_eq!(r1.gateway_name, r2.gateway_name);
            assert_eq!(r1.end_target, r2.end_target);
        }
    }

    #[test]
    fn resolver_derived_ip_matches_server_host() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "192.0.2.163")]);
        let gateways: Vec<GatewayConfig> = vec![];

        let resolver = Resolver::new(&config, &server_config, &gateways);
        let routes = resolver.resolve("foo-192-0-2-163").unwrap();

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "local");
        assert_eq!(routes[0].end_target, "web01");
    }

    // --- Tests for merged-view resolution ---

    fn make_merged_rows() -> Vec<ServerListRow> {
        use crate::config::{DirectAuth, ServerEntry};
        vec![
            ServerListRow {
                source: ServerListSource::Local,
                server: ServerEntry {
                    alias: "web01".to_string(),
                    host: "10.0.0.1".to_string(),
                    port: 22,
                    user: "deploy".to_string(),
                    auth: DirectAuth::Key {
                        identity_file: "/tmp/key".to_string(),
                    },
                },
            },
            ServerListRow {
                source: ServerListSource::Gateway("remote1".to_string()),
                server: ServerEntry {
                    alias: "db01".to_string(),
                    host: "192.168.1.10".to_string(),
                    port: 22,
                    user: "admin".to_string(),
                    auth: DirectAuth::Key {
                        identity_file: "/tmp/key".to_string(),
                    },
                },
            },
            ServerListRow {
                source: ServerListSource::Local,
                server: ServerEntry {
                    alias: "shared".to_string(),
                    host: "10.0.0.5".to_string(),
                    port: 22,
                    user: "deploy".to_string(),
                    auth: DirectAuth::Key {
                        identity_file: "/tmp/key".to_string(),
                    },
                },
            },
            ServerListRow {
                source: ServerListSource::Gateway("remote1".to_string()),
                server: ServerEntry {
                    alias: "shared".to_string(),
                    host: "192.168.1.5".to_string(),
                    port: 22,
                    user: "admin".to_string(),
                    auth: DirectAuth::Key {
                        identity_file: "/tmp/key".to_string(),
                    },
                },
            },
            ServerListRow {
                source: ServerListSource::Gateway("remote1:nested-xhod".to_string()),
                server: ServerEntry {
                    alias: "deep01".to_string(),
                    host: "172.16.1.20".to_string(),
                    port: 22,
                    user: "admin".to_string(),
                    auth: DirectAuth::Key {
                        identity_file: "/tmp/key".to_string(),
                    },
                },
            },
            ServerListRow {
                source: ServerListSource::Gateway("remote1:nested-xhod".to_string()),
                server: ServerEntry {
                    alias: "shared".to_string(),
                    host: "172.16.1.21".to_string(),
                    port: 22,
                    user: "admin".to_string(),
                    auth: DirectAuth::Key {
                        identity_file: "/tmp/key".to_string(),
                    },
                },
            },
        ]
    }

    fn make_source_status() -> Vec<(ServerListSource, ServerListSourceStatus)> {
        vec![
            (ServerListSource::Local, ServerListSourceStatus::Ok),
            (
                ServerListSource::Gateway("remote1".to_string()),
                ServerListSourceStatus::Ok,
            ),
            (
                ServerListSource::Gateway("remote1:nested-xhod".to_string()),
                ServerListSourceStatus::Ok,
            ),
        ]
    }

    #[test]
    fn resolver_merged_view_bare_alias_unique() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let merged_rows = make_merged_rows();
        let source_status = vec![(
            ServerListSource::Gateway("corp-jump".to_string()),
            ServerListSourceStatus::Unsupported,
        )];

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        // "db01" is unique (only in remote1)
        let routes = resolver.resolve("db01").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "remote1");
        assert_eq!(routes[0].end_target, "db01");
    }

    #[test]
    fn resolver_merged_view_bare_alias_unique_local() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let merged_rows = make_merged_rows();
        let source_status = vec![(
            ServerListSource::Gateway("corp-jump".to_string()),
            ServerListSourceStatus::Unsupported,
        )];

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        // "web01" is unique (only in local)
        let routes = resolver.resolve("web01").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "local");
        assert_eq!(routes[0].end_target, "web01");
    }

    #[test]
    fn resolver_merged_view_bare_alias_ambiguous_uses_first_with_warning() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("shared", "10.0.0.5")]);
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let merged_rows = make_merged_rows();
        let source_status = make_source_status();

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        // "shared" exists in multiple sources — choose the first merged row.
        let result = resolver.resolve_with_warning("shared").unwrap();
        assert_eq!(result.routes.len(), 1);
        assert_eq!(result.routes[0].gateway_name, "local");
        assert_eq!(result.routes[0].end_target, "shared");
        let warning = result.warning.expect("ambiguous match should warn");
        assert!(
            warning.contains("using shared"),
            "warning should mention chosen target: {}",
            warning
        );
        assert!(
            warning.contains("remote1:shared") && warning.contains("remote1:nested-xhod:shared"),
            "warning should mention other targets: {}",
            warning
        );
    }

    #[test]
    fn resolver_merged_view_bare_alias_multi_level_source() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![]);
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let merged_rows = make_merged_rows();
        let source_status = make_source_status();

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        let result = resolver.resolve_with_warning("deep01").unwrap();
        assert_eq!(result.routes.len(), 1);
        assert_eq!(result.routes[0].gateway_name, "remote1");
        assert_eq!(result.routes[0].end_target, "nested-xhod:deep01");
        assert!(result.warning.is_none());
    }

    #[test]
    fn resolver_merged_view_explicit_gateway_found() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let merged_rows = make_merged_rows();
        let source_status = make_source_status();

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        // Explicit "remote1:db01" should work
        let routes = resolver.resolve("remote1:db01").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "remote1");
        assert_eq!(routes[0].end_target, "db01");
    }

    #[test]
    fn resolver_merged_view_explicit_multi_level_gateway_found() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![]);
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let merged_rows = make_merged_rows();
        let source_status = make_source_status();

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        let routes = resolver.resolve("remote1:nested-xhod:deep01").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "remote1");
        assert_eq!(routes[0].end_target, "nested-xhod:deep01");
    }

    #[test]
    fn resolver_merged_view_explicit_gateway_not_found() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let merged_rows = make_merged_rows();
        let source_status = make_source_status();

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        // Explicit "remote1:nonexistent" should fail
        let result = resolver.resolve("remote1:nonexistent");
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("not found"),
            "error should mention not found: {}",
            msg
        );
    }

    #[test]
    fn resolver_merged_view_explicit_jumpserver_bypasses_list_validation() {
        let config = AppConfig::default();
        let server_config = ServerConfigFile::default();
        let gateways = vec![GatewayConfig::Jumpserver(JumpserverGatewayConfig {
            name: "corp-jump".to_string(),
            host: "jump.example.com".to_string(),
            port: 22,
            user: "admin".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
            pubkey_accepted_algorithms: None,
            totp_secret_base32: String::new(),
            totp_digits: 6,
            totp_period: 30,
            max_cached_sessions: None,
            session_idle_timeout: std::time::Duration::from_secs(300),
            suppress_history: true,
        })];
        let merged_rows = make_merged_rows();
        let source_status = make_source_status();

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        let routes = resolver.resolve("corp-jump:asset-198-51-100-22").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "corp-jump");
        assert_eq!(routes[0].end_target, "asset-198-51-100-22");
    }

    #[test]
    fn resolver_merged_view_explicit_empty_ok_source_rejects_missing_target() {
        let config = AppConfig::default();
        let server_config = ServerConfigFile::default();
        let gateways = vec![GatewayConfig::Xhod(XhodGatewayConfig {
            name: "remote1".to_string(),
            address: "10.0.0.99:2222".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
        })];
        let merged_rows = Vec::new();
        let source_status = vec![(
            ServerListSource::Gateway("remote1".to_string()),
            ServerListSourceStatus::Ok,
        )];

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        let result = resolver.resolve("remote1:db01");
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("not found in merged server list"),
            "error should mention merged-list absence: {}",
            msg
        );
    }

    #[test]
    fn resolver_merged_view_explicit_local_found() {
        let config = AppConfig::default();
        let server_config = make_server_config_with(vec![("web01", "10.0.0.1")]);
        let gateways: Vec<GatewayConfig> = vec![];
        let merged_rows = make_merged_rows();
        let source_status = make_source_status();

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        // Explicit "local:web01" should work
        let routes = resolver.resolve("local:web01").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "local");
        assert_eq!(routes[0].end_target, "web01");
    }

    #[test]
    fn resolver_merged_view_bare_not_found_falls_through() {
        let mut config = AppConfig::default();
        config.ssh.fallback = vec![FallbackEntry::Gateway("test-jump".to_string())];
        config.ssh.server_config_path = "/tmp/nonexistent_server.toml".to_string();
        config.ssh.ssh_config_path = "/tmp/nonexistent_ssh_config".to_string();

        let server_config = ServerConfigFile::default();
        let gateways = vec![GatewayConfig::Jumpserver(JumpserverGatewayConfig {
            name: "test-jump".to_string(),
            host: "jump.example.com".to_string(),
            port: 22,
            user: "admin".to_string(),
            identity_file: String::new(),
            known_hosts_path: String::new(),
            pubkey_accepted_algorithms: None,
            totp_secret_base32: String::new(),
            totp_digits: 6,
            totp_period: 30,
            max_cached_sessions: None,
            session_idle_timeout: std::time::Duration::from_secs(300),
            suppress_history: true,
        })];
        let merged_rows = make_merged_rows();
        let source_status = make_source_status();

        let resolver = Resolver::with_merged_view(
            &config,
            &server_config,
            &gateways,
            &merged_rows,
            &source_status,
        );

        // "unknown_host" is not in the merged view — should fall through to fallback
        let routes = resolver.resolve("unknown_host").unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].gateway_name, "test-jump");
        assert_eq!(routes[0].end_target, "unknown_host");
    }
}
