// Reverse proxy client — connects a node xhod (without a public IP) to a
// server xhod (with a public IP) and serves gRPC directly over the SSH channel.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use rand::Rng;
use russh::ChannelStream;
use russh::client;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tonic::transport::server::Connected;
use tracing::{debug, info, warn};

use crate::config::ReverseProxyClientConfig;
use crate::daemon::gateway::auth::{HostKeyRejection, normalize_paths, parse_remote_target};
use crate::daemon::ssh_transport::{
    DEFAULT_SSH_KEEPALIVE_MAX, SshConnectOptions, TcpKeepaliveConfig,
    authenticate_publickey_timeout, connect_ssh, open_session_channel_timeout,
    request_subsystem_timeout,
};
use crate::daemon::supervisor::{ReverseClientState, RuntimeStatus};
use crate::protocol::rpc as proto_rpc;

use super::ssh_server::RemoteConnectInfo;
use super::{DaemonState, XhoRpcService};

/// Maximum reconnect backoff ceiling (5 minutes).
const MAX_BACKOFF_DELAY: Duration = Duration::from_secs(300);
/// Minimum floor for permanent/configuration/conflict errors (60 seconds).
const PERMANENT_ERROR_MIN_BACKOFF: Duration = Duration::from_secs(60);
/// A session must stay alive at least this long before resetting backoff.
const HEALTHY_SESSION_THRESHOLD: Duration = Duration::from_secs(60);
/// Per-phase timeout for auth, channel open, and subsystem requests.
const PHASE_TIMEOUT_FLOOR: Duration = Duration::from_secs(10);
/// Repeat-log cadence for identical permanent errors.
const PERMANENT_LOG_EVERY: u32 = 10;

/// Direct tonic transport wrapping an SSH `ChannelStream` (no extra duplex
/// buffer or `copy_bidirectional` task). Signals `eof_signal` as soon as the
/// SSH channel reaches EOF, errors, or is dropped.
pub(super) struct ReverseHubConn {
    stream: ChannelStream<client::Msg>,
    peer_addr: Option<SocketAddr>,
    eof_signal: CancellationToken,
}

impl ReverseHubConn {
    fn new(
        stream: ChannelStream<client::Msg>,
        peer_addr: Option<SocketAddr>,
        eof_signal: CancellationToken,
    ) -> Self {
        Self {
            stream,
            peer_addr,
            eof_signal,
        }
    }
}

impl Drop for ReverseHubConn {
    fn drop(&mut self) {
        self.eof_signal.cancel();
    }
}

impl Connected for ReverseHubConn {
    type ConnectInfo = Option<RemoteConnectInfo>;

    fn connect_info(&self) -> Self::ConnectInfo {
        Some(RemoteConnectInfo {
            peer_addr: self.peer_addr,
            ssh_user: "reverse-hub".to_string(),
            public_key_fingerprint: "reverse-hub".to_string(),
            via_token: false,
        })
    }
}

impl AsyncRead for ReverseHubConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.stream).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() == before {
                    self.eof_signal.cancel();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                self.eof_signal.cancel();
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ReverseHubConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.stream).poll_write(cx, buf) {
            Poll::Ready(Err(err)) => {
                self.eof_signal.cancel();
                Poll::Ready(Err(err))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.eof_signal.cancel();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Classification of a reverse proxy disconnect/error to steer backoff & log rate.
#[derive(Debug)]
enum SessionOutcome {
    /// Connected cleanly and later closed after `uptime`.
    Closed { uptime: Duration },
    /// Transient transport/network failure.
    Transient { message: String, uptime: Duration },
    /// Permanent or likely-persistent failure (host key rejected, auth failed,
    /// subsystem rejected due to conflict/config, invalid address/key).
    Permanent { message: String },
}

/// Truncated exponential backoff with full jitter (`min(base * 2^attempt, 300s)`).
struct BackoffState {
    base: Duration,
    attempt: u32,
    last_permanent_msg: Option<String>,
    permanent_repeats: u32,
}

impl BackoffState {
    fn new(base: Duration) -> Self {
        Self {
            base: base.max(Duration::from_secs(1)),
            attempt: 0,
            last_permanent_msg: None,
            permanent_repeats: 0,
        }
    }

    fn reset(&mut self) {
        self.attempt = 0;
        self.last_permanent_msg = None;
        self.permanent_repeats = 0;
    }

    fn next_delay(&mut self, permanent: bool) -> Duration {
        let ceiling = self.compute_ceiling(permanent);
        self.attempt = self.attempt.saturating_add(1);
        let ceiling_ms = ceiling.as_millis().clamp(1_000, u128::from(u64::MAX)) as u64;
        let jittered_ms = rand::thread_rng().gen_range(1_000..=ceiling_ms);
        Duration::from_millis(jittered_ms)
    }

    fn compute_ceiling(&self, permanent: bool) -> Duration {
        let shift = self.attempt.min(16);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let exp = self.base.saturating_mul(mult);
        let floored = if permanent {
            exp.max(PERMANENT_ERROR_MIN_BACKOFF)
        } else {
            exp
        };
        floored.min(MAX_BACKOFF_DELAY)
    }

    fn should_warn_permanent(&mut self, message: &str) -> bool {
        if self.last_permanent_msg.as_deref() == Some(message) {
            self.permanent_repeats = self.permanent_repeats.saturating_add(1);
            self.permanent_repeats.is_multiple_of(PERMANENT_LOG_EVERY)
        } else {
            self.last_permanent_msg = Some(message.to_string());
            self.permanent_repeats = 0;
            true
        }
    }
}

/// Run the reverse proxy client loop: connect -> serve -> jittered exponential
/// backoff -> reconnect, updating [`RuntimeStatus`] live and shutting down
/// cleanly when `cancel` fires.
pub async fn run_reverse_proxy_client(
    config: ReverseProxyClientConfig,
    state: DaemonState,
    runtime_status: Arc<RuntimeStatus>,
    cancel: CancellationToken,
) {
    let node_name = config.node_name.clone();
    let target_label = config.server_address.clone();
    let mut backoff = BackoffState::new(config.reconnect_delay);

    info!(node = %node_name, target = %target_label, "reverse proxy client starting");

    loop {
        if cancel.is_cancelled() {
            break;
        }

        runtime_status.set_reverse_client_state(ReverseClientState::Connecting {
            target: target_label.clone(),
        });

        let session_cancel = cancel.child_token();
        let outcome = connect_and_serve(
            &config,
            &state,
            &runtime_status,
            &target_label,
            session_cancel,
        )
        .await;

        if cancel.is_cancelled() {
            break;
        }

        let (permanent, last_error) = match outcome {
            SessionOutcome::Closed { uptime } => {
                if uptime >= HEALTHY_SESSION_THRESHOLD {
                    backoff.reset();
                    info!(
                        node = %node_name,
                        uptime_secs = uptime.as_secs(),
                        "reverse proxy connection closed"
                    );
                    (false, String::new())
                } else {
                    warn!(
                        node = %node_name,
                        uptime_ms = uptime.as_millis() as u64,
                        "reverse proxy connection closed immediately after accept; backing off"
                    );
                    (false, "closed shortly after connect".to_string())
                }
            }
            SessionOutcome::Transient { message, uptime } => {
                if uptime >= HEALTHY_SESSION_THRESHOLD {
                    backoff.reset();
                }
                warn!(
                    node = %node_name,
                    error = %message,
                    "reverse proxy connection error"
                );
                (false, message)
            }
            SessionOutcome::Permanent { message } => {
                if backoff.should_warn_permanent(&message) {
                    warn!(
                        node = %node_name,
                        error = %message,
                        "reverse proxy persistent error (backing off)"
                    );
                } else {
                    debug!(
                        node = %node_name,
                        error = %message,
                        "reverse proxy persistent error (rate-limited)"
                    );
                }
                (true, message)
            }
        };

        let delay = backoff.next_delay(permanent);
        runtime_status.set_reverse_client_state(ReverseClientState::Reconnecting {
            target: target_label.clone(),
            last_error,
        });
        debug!(
            node = %node_name,
            retry_in_ms = delay.as_millis() as u64,
            permanent,
            "scheduling reverse proxy reconnect"
        );

        tokio::select! {
            _ = sleep(delay) => {}
            _ = cancel.cancelled() => break,
        }
    }

    runtime_status.set_reverse_client_state(ReverseClientState::Stopped);
    info!(node = %node_name, "reverse proxy client stopped");
}

/// Connect to the server xhod, request the `xho-reverse:<node>` subsystem, and
/// serve gRPC directly over the SSH channel until EOF or `cancel`.
async fn connect_and_serve(
    config: &ReverseProxyClientConfig,
    state: &DaemonState,
    runtime_status: &Arc<RuntimeStatus>,
    target_label: &str,
    cancel: CancellationToken,
) -> SessionOutcome {
    let target = match parse_remote_target(&config.server_address) {
        Ok(t) => t,
        Err(e) => {
            return SessionOutcome::Permanent {
                message: format!("failed to parse server_address: {e}"),
            };
        }
    };

    let (identity_file, known_hosts_path) =
        match normalize_paths(Some(&config.identity_file), Some(&config.known_hosts_path)) {
            Ok(paths) => paths,
            Err(e) => {
                return SessionOutcome::Permanent {
                    message: format!("failed to normalize paths: {e}"),
                };
            }
        };

    let (host_key_policy, connect_timeout, inactivity_timeout) = {
        let cfg = state.config.read().await;
        (
            cfg.ssh.host_key_policy,
            cfg.ssh.connect_timeout,
            cfg.ssh.inactivity_timeout,
        )
    };
    let phase_timeout = connect_timeout.max(PHASE_TIMEOUT_FLOOR);

    info!(
        host = %target.host,
        port = %target.port,
        user = %target.user,
        node = %config.node_name,
        "connecting reverse proxy to server xhod"
    );

    let opts = SshConnectOptions {
        host: target.host.clone(),
        port: target.port,
        connect_timeout,
        keepalive_interval: Some(config.keepalive_interval),
        keepalive_max: DEFAULT_SSH_KEEPALIVE_MAX,
        inactivity_timeout,
        tcp_keepalive: TcpKeepaliveConfig {
            idle: config.keepalive_interval,
            ..TcpKeepaliveConfig::default()
        },
        known_hosts_path: PathBuf::from(&known_hosts_path),
        host_key_policy,
    };

    let mut conn = match tokio::select! {
        _ = cancel.cancelled() => return SessionOutcome::Closed { uptime: Duration::ZERO },
        res = connect_ssh(&opts) => res,
    } {
        Ok(conn) => conn,
        Err(err) => {
            if let Some(rej) = err.downcast_ref::<HostKeyRejection>() {
                return SessionOutcome::Permanent {
                    message: rej
                        .user_message(Some(&format!("xho host trust {}", config.server_address))),
                };
            }
            return SessionOutcome::Transient {
                message: format!("{err:#}"),
                uptime: Duration::ZERO,
            };
        }
    };

    // Authenticate with public key (bounded by phase_timeout).
    let auth_res = tokio::select! {
        _ = cancel.cancelled() => {
            conn.disconnect_best_effort().await;
            return SessionOutcome::Closed { uptime: Duration::ZERO };
        }
        res = authenticate_publickey_timeout(
            &mut conn,
            &target.user,
            &identity_file,
            &config.node_name,
            None,
            None,
            None,
            phase_timeout,
        ) => res,
    };
    if let Err(err) = auth_res {
        conn.disconnect_best_effort().await;
        let msg = format!("{err:#}");
        if is_permanent_auth_error(&msg) {
            return SessionOutcome::Permanent { message: msg };
        }
        return SessionOutcome::Transient {
            message: msg,
            uptime: Duration::ZERO,
        };
    }

    // Open session channel and request `xho-reverse:<node_name>` subsystem.
    let mut channel = match tokio::select! {
        _ = cancel.cancelled() => {
            conn.disconnect_best_effort().await;
            return SessionOutcome::Closed { uptime: Duration::ZERO };
        }
        res = open_session_channel_timeout(&conn, phase_timeout) => res,
    } {
        Ok(ch) => ch,
        Err(err) => {
            conn.disconnect_best_effort().await;
            return SessionOutcome::Transient {
                message: format!("{err:#}"),
                uptime: Duration::ZERO,
            };
        }
    };

    let subsystem = format!(
        "{}:{}",
        super::reverse_proxy::REVERSE_SUBSYSTEM_NAME,
        config.node_name
    );
    let sub_res = tokio::select! {
        _ = cancel.cancelled() => {
            conn.disconnect_best_effort().await;
            return SessionOutcome::Closed { uptime: Duration::ZERO };
        }
        res = request_subsystem_timeout(&mut channel, &subsystem, phase_timeout) => res,
    };
    if let Err(err) = sub_res {
        conn.disconnect_best_effort().await;
        let msg = format!("{err:#}");
        // Server rejects duplicate/invalid node names with channel_failure before
        // channel_success — treat as persistent so we back off cleanly.
        if msg.contains("ChannelFailure") || msg.contains("RequestDenied") {
            return SessionOutcome::Permanent {
                message: format!(
                    "hub rejected reverse proxy subsystem '{subsystem}' (node name conflict or disabled): {msg}"
                ),
            };
        }
        return SessionOutcome::Transient {
            message: msg,
            uptime: Duration::ZERO,
        };
    }

    let connected_instant = Instant::now();
    runtime_status.set_reverse_client_state(ReverseClientState::Connected {
        target: target_label.to_string(),
        connected_at: SystemTime::now(),
    });
    info!(node = %config.node_name, "reverse proxy subsystem accepted");

    let eof_signal = CancellationToken::new();
    let hub_conn = ReverseHubConn::new(channel.into_stream(), None, eof_signal.clone());

    // Use mpsc channel (not once) so the incoming stream stays open until EOF
    // or shutdown.
    let (stream_tx, stream_rx) = tokio::sync::mpsc::channel::<io::Result<ReverseHubConn>>(1);
    let _ = stream_tx.send(Ok(hub_conn)).await;
    let incoming = tokio_stream::wrappers::ReceiverStream::new(stream_rx);

    let svc = proto_rpc::xho_rpc_server::XhoRpcServer::new(XhoRpcService {
        state: state.clone(),
    });

    let keepalive = config.keepalive_interval;
    let shutdown_cancel = cancel.clone();
    let shutdown_eof = eof_signal.clone();
    let shutdown_fut = async move {
        tokio::select! {
            _ = shutdown_cancel.cancelled() => {}
            _ = shutdown_eof.cancelled() => {}
        }
    };

    let serve_res = tonic::transport::Server::builder()
        .http2_keepalive_interval(Some(keepalive))
        .http2_keepalive_timeout(Some(keepalive.saturating_mul(2)))
        .add_service(svc)
        .serve_with_incoming_shutdown(incoming, shutdown_fut)
        .await;

    drop(stream_tx);
    conn.disconnect_best_effort().await;

    let uptime = connected_instant.elapsed();
    info!(
        node = %config.node_name,
        uptime_secs = uptime.as_secs(),
        "gRPC connection closed"
    );

    match serve_res {
        Ok(()) => SessionOutcome::Closed { uptime },
        Err(err) => SessionOutcome::Transient {
            message: format!("gRPC server error: {err}"),
            uptime,
        },
    }
}

fn is_permanent_auth_error(msg: &str) -> bool {
    msg.contains("failed to load key")
        || msg.contains("publickey authentication failed")
        || msg.contains("host key")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_exponential_capped_and_resets() {
        let mut backoff = BackoffState::new(Duration::from_secs(10));
        assert_eq!(backoff.compute_ceiling(false), Duration::from_secs(10));
        let d0 = backoff.next_delay(false);
        assert!(d0 >= Duration::from_secs(1) && d0 <= Duration::from_secs(10));

        assert_eq!(backoff.compute_ceiling(false), Duration::from_secs(20));
        let _ = backoff.next_delay(false);
        assert_eq!(backoff.compute_ceiling(false), Duration::from_secs(40));

        // Drive past cap.
        for _ in 0..10 {
            let d = backoff.next_delay(false);
            assert!(d >= Duration::from_secs(1) && d <= MAX_BACKOFF_DELAY);
        }
        assert_eq!(backoff.compute_ceiling(false), MAX_BACKOFF_DELAY);

        // Permanent errors start at >= PERMANENT_ERROR_MIN_BACKOFF.
        backoff.reset();
        assert_eq!(backoff.compute_ceiling(true), PERMANENT_ERROR_MIN_BACKOFF);
    }

    #[test]
    fn permanent_error_logging_is_rate_limited() {
        let mut backoff = BackoffState::new(Duration::from_secs(10));
        assert!(backoff.should_warn_permanent("auth failed"));
        for _ in 1..PERMANENT_LOG_EVERY {
            assert!(!backoff.should_warn_permanent("auth failed"));
        }
        assert!(backoff.should_warn_permanent("auth failed"));
        // Different error resets rate limiter and logs immediately.
        assert!(backoff.should_warn_permanent("host key changed"));
    }
}
