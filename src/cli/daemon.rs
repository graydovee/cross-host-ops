use std::env;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::time::sleep;

use crate::config::{ClientConfig, default_config_path};
use crate::protocol::rpc;

use super::args::{DaemonCommand, OutputFormat};
use super::local_conn::{
    ConnectError, LocalEndpoint, LocalRpcClient, acquire_spawn_lock, connect, is_lock_file_held,
    is_process_alive, read_known_daemon_pid, wait_for_ready_with_child,
};

pub(crate) async fn run_daemon_command(
    command: DaemonCommand,
    output_format: OutputFormat,
) -> Result<i32> {
    match command {
        DaemonCommand::Start { config, log_level } => {
            daemon_start(CliDaemonStartOptions { config, log_level }, output_format).await
        }
        DaemonCommand::Stop => daemon_stop(output_format).await,
        DaemonCommand::Restart => daemon_restart(output_format).await,
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct CliDaemonStartOptions {
    config: Option<PathBuf>,
    log_level: Option<String>,
}

async fn daemon_start(options: CliDaemonStartOptions, output_format: OutputFormat) -> Result<i32> {
    let client_config = ClientConfig::load()?;
    let endpoint = LocalEndpoint::resolve(&client_config, options.config.as_deref())?;

    let _spawn_lock = acquire_spawn_lock(endpoint.spawn_lock_path()).await?;
    match connect(&endpoint).await {
        Ok(_) => {
            if matches!(output_format, OutputFormat::Json) {
                println!(
                    "{}",
                    serde_json::json!({ "action": "start", "status": "already_running" })
                );
            } else {
                println!("xhod is already running");
            }
            return Ok(0);
        }
        Err(ConnectError::Other(err)) => {
            return Err(err).with_context(|| {
                format!(
                    "daemon appears unreachable (not cleanly stopped) at {}",
                    endpoint.describe_internal()
                )
            });
        }
        Err(ConnectError::DaemonNotRunning(_)) => {}
    }

    let mut child = spawn_daemon_child(&options)?;
    let _client = wait_for_ready_with_child(&endpoint, Some(&mut child)).await?;
    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({ "action": "start", "status": "started" })
        );
    } else {
        println!("daemon started");
    }
    Ok(0)
}

/// Ensure a local daemon is running for `endpoint` under a cross-process spawn
/// lock, double-checking connectivity before spawning, and return the ready
/// client directly.
pub(crate) async fn start_and_connect(
    endpoint: &LocalEndpoint,
    options: &CliDaemonStartOptions,
) -> Result<LocalRpcClient> {
    let _spawn_lock = acquire_spawn_lock(endpoint.spawn_lock_path()).await?;

    // Double-check after acquiring the lock: a peer CLI may have just started
    // the daemon while we waited.
    match connect(endpoint).await {
        Ok(client) => return Ok(client),
        Err(ConnectError::Other(err)) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to connect to local daemon via {}",
                    endpoint.describe_internal()
                )
            });
        }
        Err(ConnectError::DaemonNotRunning(_)) => {}
    }

    let mut child = spawn_daemon_child(options)?;
    wait_for_ready_with_child(endpoint, Some(&mut child)).await
}

async fn daemon_stop(output_format: OutputFormat) -> Result<i32> {
    let endpoint = local_endpoint(None)?;
    let daemon_pid = read_known_daemon_pid(&endpoint);
    let mut client = match connect(&endpoint).await {
        Ok(client) => client,
        Err(err) => {
            // Distinguish "endpoint file doesn't exist" (daemon really not
            // running) from "exists but connection failed" (crashed/stale/busy).
            if matches!(output_format, OutputFormat::Json) {
                let status = if endpoint.path().exists() {
                    "unreachable"
                } else {
                    "not_running"
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "action": "stop",
                        "status": status,
                        "error": err.to_string(),
                    })
                );
            } else if endpoint.path().exists() {
                eprintln!(
                    "error: failed to connect to daemon {}: {err}",
                    endpoint.describe_internal()
                );
                if err.is_daemon_not_running() {
                    eprintln!(
                        "hint: the endpoint file exists but the daemon may have crashed; \
                         try removing it: rm {}",
                        endpoint.path().display()
                    );
                }
            } else {
                eprintln!("xhod is not running");
            }
            return Ok(1);
        }
    };
    let response = client.shutdown(rpc::ShutdownRequest {}).await?;
    let message = response.into_inner().message;
    // Drop client before polling so any local HTTP/2 stream closes promptly.
    drop(client);
    wait_for_daemon_exit(&endpoint, daemon_pid).await?;
    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({ "action": "stop", "status": "stopped", "message": message })
        );
    } else {
        println!("{message}");
    }
    Ok(0)
}

async fn daemon_restart(output_format: OutputFormat) -> Result<i32> {
    let options = current_cli_start_options().await?;
    let stop_code = daemon_stop(OutputFormat::Text).await?;
    if stop_code != 0 {
        return Ok(stop_code);
    }
    let endpoint = local_endpoint(options.config.as_deref())?;
    let _client = start_and_connect(&endpoint, &options).await?;
    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({ "action": "restart", "status": "restarted" })
        );
    } else {
        println!("daemon restarted");
    }
    Ok(0)
}

fn spawn_daemon_child(options: &CliDaemonStartOptions) -> Result<Child> {
    let daemon = daemon_path()?;
    let mut command = Command::new(&daemon);
    command.arg("--daemon");
    command.arg("--origin").arg("cli_spawned");
    if let Some(config_path) = &options.config {
        command.arg("--config").arg(config_path);
    } else if let Some(config_path) = local_config_path_if_exists()? {
        command.arg("--config").arg(config_path);
    }
    if let Some(log_level) = &options.log_level {
        command.arg("--log-level").arg(log_level);
    }
    // On Windows, run without a visible console window and in a new process
    // group so parent Ctrl-C does not terminate the daemon. Do not combine
    // CREATE_NO_WINDOW with DETACHED_PROCESS (mutually exclusive in Win32).
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        const WINDOWS_DETACH_FLAGS: u32 = 0x0800_0000 | 0x0000_0200;
        command.creation_flags(WINDOWS_DETACH_FLAGS);
    }
    // Pipe stderr of the short-lived `--daemon` launcher so immediate startup
    // failures (bad config, exec error) are surfaced instead of swallowed.
    // The background grandchild redirects its own stdio to null.
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {}", daemon.display()))
}

/// Wait until the daemon has both removed its endpoint marker AND exited
/// (verified by releasing `xhod.lock` and PID liveness when known).
async fn wait_for_daemon_exit(endpoint: &LocalEndpoint, known_pid: Option<u32>) -> Result<()> {
    let marker = endpoint.path();
    let instance_lock = endpoint.daemon_lock_path();

    for _ in 0..100 {
        let marker_gone = !marker.exists();
        let lock_released = !is_lock_file_held(&instance_lock);
        let pid_gone = known_pid.map(|pid| !is_process_alive(pid)).unwrap_or(true);

        if marker_gone && lock_released && pid_gone {
            return Ok(());
        }
        sleep(Duration::from_millis(100)).await;
    }

    bail!(
        "timed out waiting for daemon at {} to exit cleanly",
        endpoint.describe_internal()
    );
}

fn daemon_path() -> Result<PathBuf> {
    let current = env::current_exe()?;
    let directory = current
        .parent()
        .ok_or_else(|| anyhow!("failed to resolve binary directory"))?;
    Ok(directory.join(format!("xhod{}", env::consts::EXE_SUFFIX)))
}

fn local_endpoint(config_override: Option<&std::path::Path>) -> Result<LocalEndpoint> {
    let client_config = ClientConfig::load()?;
    LocalEndpoint::resolve(&client_config, config_override)
}

fn local_config_path_if_exists() -> Result<Option<PathBuf>> {
    let path = default_config_path();
    if path.exists() {
        Ok(Some(path))
    } else {
        Ok(None)
    }
}

async fn current_cli_start_options() -> Result<CliDaemonStartOptions> {
    let endpoint = local_endpoint(None)?;
    let mut client = connect(&endpoint)
        .await
        .map_err(ConnectError::into_anyhow)
        .with_context(|| format!("failed to connect to {}", endpoint.describe_internal()))?;
    let response = client.status(rpc::StatusRequest {}).await?.into_inner();
    Ok(CliDaemonStartOptions {
        config: (!response.cli_start_config_path.is_empty())
            .then(|| PathBuf::from(response.cli_start_config_path)),
        log_level: (!response.cli_start_log_level.is_empty())
            .then_some(response.cli_start_log_level),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_path_includes_platform_exe_suffix() {
        let path = daemon_path().unwrap();
        let expected = format!("xhod{}", env::consts::EXE_SUFFIX);
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some(expected.as_str())
        );
    }
}
