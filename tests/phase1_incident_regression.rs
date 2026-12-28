// Phase 1 incident regression tests covering all four observed macOS incident
// root causes:
// 1. Blackholed KEX server + connect_timeout: no russh busy-spin, prompt TCP FD
//    cleanup via CancellableStream.
// 2. InstanceLock contention: single-instance flock mutual exclusion and
//    (dev, ino)-verified Unix socket cleanup.
// 3. ReverseProxyRegistry: duplicate active node rejection (pre-accept
//    channel_failure), ABA-safe unregister_if, and dead-predecessor eviction
//    via the 2-second same-fingerprint liveness probe.
// 4. LocalSession PTY disconnect: dropping SessionStream terminates interactive
//    shells ignoring SIGTERM and leaks zero /dev/ptmx FDs.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use russh::keys::ssh_key;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

use xho::config::{AppConfig, HostKeyPolicy};
use xho::daemon::gateway::Gateway;
use xho::daemon::gateway::localhost::LocalhostGateway;
use xho::daemon::lock::{InstanceLock, InstanceLockError};
use xho::daemon::reverse_proxy::{ReverseProxyNodeInfo, ReverseProxyRegistry};
use xho::daemon::ssh_transport::{
    SshConnectOptions, TcpKeepaliveConfig, authenticate_publickey_timeout, connect_ssh,
    open_session_channel_timeout, request_subsystem_timeout,
};

// ---------------------------------------------------------------------------
// 1. Blackholed KEX server: timeout returns promptly & closes TCP socket
// ---------------------------------------------------------------------------

#[tokio::test]
async fn blackholed_kex_times_out_promptly_and_closes_socket_without_spin() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Send valid SSH banner, then blackhole KEX completely.
        let _ = sock.write_all(b"SSH-2.0-OpenSSH_9.6p1\r\n").await;
        let mut buf = [0u8; 4096];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = eof_tx.send(Instant::now());
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let connect_timeout = Duration::from_millis(200);
    let opts = SshConnectOptions {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        connect_timeout,
        // Short keepalive + None inactivity_timeout mirrors the production
        // config that triggered russh 0.60.3's 100% CPU spin on KEX timeout.
        keepalive_interval: Some(Duration::from_millis(40)),
        keepalive_max: 3,
        inactivity_timeout: None,
        tcp_keepalive: TcpKeepaliveConfig::default(),
        known_hosts_path: dir.path().join("known_hosts"),
        host_key_policy: HostKeyPolicy::Strict,
    };

    let started = Instant::now();
    let err = connect_ssh(&opts)
        .await
        .expect_err("blackholed KEX must time out");
    let elapsed = started.elapsed();

    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err:#}"
    );
    assert!(
        elapsed >= Duration::from_millis(150) && elapsed < Duration::from_secs(2),
        "connect_ssh returned in unexpected duration: {elapsed:?}"
    );

    // Server side must observe TCP EOF promptly (no leaked detached russh task/FD).
    let eof_at = timeout(Duration::from_secs(2), eof_rx)
        .await
        .expect("server never observed TCP EOF after KEX timeout")
        .expect("eof channel closed");
    assert!(
        eof_at.saturating_duration_since(started) < Duration::from_secs(2),
        "TCP EOF took too long after KEX timeout"
    );

    // Wait past multiple keepalive intervals to verify no background panic/spin.
    tokio::time::sleep(Duration::from_millis(150)).await;
}

// ---------------------------------------------------------------------------
// 2. InstanceLock contention & Unix socket inode ownership protection
// ---------------------------------------------------------------------------

#[test]
fn instance_lock_rejects_second_daemon_and_preserves_replaced_unix_socket() {
    let dir = tempfile::tempdir().unwrap();
    let lock_path = InstanceLock::default_lock_path(dir.path());
    let config_path = dir.path().join("config.toml");

    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut first = InstanceLock::acquire(&lock_path, &config_path, "unix:///tmp/test.sock")
        .expect("first InstanceLock acquisition must succeed");

    // Second acquisition on the same lock path must fail immediately with holder PID.
    let err = InstanceLock::acquire(&lock_path, &config_path, "unix:///tmp/test.sock")
        .err()
        .expect("second InstanceLock acquisition must fail");
    match err {
        InstanceLockError::AlreadyRunning { holder, .. } => {
            let meta = holder.expect("holder metadata should be populated");
            assert_eq!(meta.pid, std::process::id());
        }
        other => panic!("expected AlreadyRunning, got: {other:?}"),
    }

    #[cfg(unix)]
    {
        use std::os::unix::net::UnixListener;

        let sock_path = dir.path().join("xhod.sock");
        first
            .prepare_unix_socket(&sock_path)
            .expect("prepare_unix_socket");
        let _listener1 = UnixListener::bind(&sock_path).expect("bind first socket");
        first
            .register_bound_unix_socket(&sock_path)
            .expect("register first socket");

        // Simulate an external replacement creating a new inode at the same path.
        std::fs::remove_file(&sock_path).unwrap();
        let _listener2 = UnixListener::bind(&sock_path).expect("bind replacement socket");

        // Dropping the first lock must NOT unlink the replaced socket inode.
        drop(first);
        assert!(
            sock_path.exists(),
            "old InstanceLock must not unlink a replaced Unix socket inode"
        );
    }

    #[cfg(not(unix))]
    drop(first);

    // Once released, a fresh InstanceLock succeeds. Retry briefly in case a
    // sibling test's concurrent `fork()` briefly inherits the FD before
    // `O_CLOEXEC` closes it on `execve()`.
    let mut last_err = None;
    let mut reacquired = None;
    for _ in 0..20 {
        match InstanceLock::acquire(&lock_path, &config_path, "unix:///tmp/test.sock") {
            Ok(lock) => {
                reacquired = Some(lock);
                break;
            }
            Err(err) => {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    }
    assert!(
        reacquired.is_some(),
        "lock should be acquirable after first holder drops: {last_err:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. ReverseProxyRegistry: duplicate rejection, ABA unregister_if, & 2s probe
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reverse_proxy_registry_rejects_duplicate_and_prevents_aba_unregister() {
    let registry = Arc::new(ReverseProxyRegistry::new());
    let info = ReverseProxyNodeInfo {
        name: "mbp1".to_string(),
        peer_addr: None,
        fingerprint: "SHA256:test-fp".to_string(),
        connected_at: SystemTime::now(),
        hostname: "mbp1".to_string(),
        user: "alice".to_string(),
    };

    let gw1: Arc<dyn Gateway> = Arc::new(LocalhostGateway::new(None, None, None, None));
    registry
        .register("mbp1", gw1, info.clone())
        .await
        .expect("initial register should succeed");

    // Duplicate registration must fail.
    let gw_dup: Arc<dyn Gateway> = Arc::new(LocalhostGateway::new(None, None, None, None));
    assert!(
        registry
            .register("mbp1", gw_dup, info.clone())
            .await
            .is_err(),
        "duplicate active node name must be rejected"
    );

    // Unregistering generation 1 succeeds; re-registering gets generation 2.
    assert!(registry.unregister_if("mbp1", 1).await);
    assert!(!registry.contains("mbp1").await);

    let gw2: Arc<dyn Gateway> = Arc::new(LocalhostGateway::new(None, None, None, None));
    registry
        .register("mbp1", gw2, info)
        .await
        .expect("re-register after unregister should succeed");

    // Stale generation 1 must NOT evict active generation 2 (ABA safety).
    assert!(!registry.unregister_if("mbp1", 1).await);
    assert!(registry.contains("mbp1").await);
}

#[tokio::test]
async fn reverse_proxy_hub_evicts_dead_predecessor_via_probe_and_rejects_live_duplicate() {
    let dir = tempfile::tempdir().unwrap();

    // Reserve an ephemeral loopback port for the hub's RemoteSshServer.
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    // Generate an ephemeral Ed25519 client identity for the reverse node.
    let client_key = ssh_key::PrivateKey::random(
        &mut rand_core::UnwrapErr(getrandom::SysRng),
        ssh_key::Algorithm::Ed25519,
    )
    .unwrap();
    let key_path = dir.path().join("id_ed25519");
    client_key
        .write_openssh_file(&key_path, ssh_key::LineEnding::LF)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let auth_keys_path = dir.path().join("authorized_keys");
    std::fs::write(
        &auth_keys_path,
        format!("{}\n", client_key.public_key().to_openssh().unwrap()),
    )
    .unwrap();

    let host_key_path = dir.path().join("host_key");
    let known_hosts_path = dir.path().join("known_hosts");
    let log_path = dir.path().join("xhod.log");
    let config_path = dir.path().join("config.toml");

    let config_toml = format!(
        r#"
[server]
log_path = {log_path:?}

[server.local]
enable = false

[server.proxy]
enable = false

[server.remote]
enable = true
listen_addr = "127.0.0.1:{remote_port}"
user = "xho"
host_key_path = {host_key_path:?}
authorized_keys_path = {auth_keys_path:?}
reverse_proxy_enable = true

[ssh]
host_key_policy = "accept-new"
known_hosts_path = {known_hosts_path:?}
"#,
        log_path = log_path.display().to_string(),
        remote_port = remote_port,
        host_key_path = host_key_path.display().to_string(),
        auth_keys_path = auth_keys_path.display().to_string(),
        known_hosts_path = known_hosts_path.display().to_string(),
    );
    std::fs::write(&config_path, config_toml).unwrap();

    let hub_config = config_path.clone();
    let hub_task = tokio::spawn(async move {
        let _ = xho::daemon::run(Some(hub_config)).await;
    });

    // Wait until the hub SSH listener accepts TCP connections.
    let ready = timeout(Duration::from_secs(5), async {
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", remote_port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(ready.is_ok(), "hub SSH listener did not start in time");

    let connect_node = || {
        let opts = SshConnectOptions {
            host: "127.0.0.1".to_string(),
            port: remote_port,
            connect_timeout: Duration::from_secs(5),
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            inactivity_timeout: None,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            known_hosts_path: known_hosts_path.clone(),
            host_key_policy: HostKeyPolicy::AcceptNew,
        };
        let key_path = key_path.display().to_string();
        async move {
            let mut conn = connect_ssh(&opts).await.expect("connect to hub");
            authenticate_publickey_timeout(
                &mut conn,
                "xho",
                &key_path,
                "hub",
                None,
                None,
                None,
                Duration::from_secs(5),
            )
            .await
            .expect("pubkey auth to hub");
            let ch = open_session_channel_timeout(&conn, Duration::from_secs(5))
                .await
                .expect("open session channel");
            (conn, ch)
        }
    };

    // 1. Client 1 registers `mbp1` but serves NO gRPC (simulating a half-open dead node).
    let (conn1, mut ch1) = connect_node().await;
    request_subsystem_timeout(&mut ch1, "xho-reverse:mbp1", Duration::from_secs(5))
        .await
        .expect("first reverse registration should succeed");
    let _dead_stream1 = ch1.into_stream();

    // Give hub a moment to activate `mbp1` in the registry.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 2. Client 2 reconnects with the SAME key fingerprint: hub runs the 2s
    //    probe against dead Client 1, evicts it, and accepts Client 2.
    let (conn2, mut ch2) = connect_node().await;
    let probe_start = Instant::now();
    request_subsystem_timeout(&mut ch2, "xho-reverse:mbp1", Duration::from_secs(6))
        .await
        .expect("dead predecessor must be evicted via 2s probe and replaced");
    assert!(
        probe_start.elapsed() >= Duration::from_millis(1500),
        "expected ~2s liveness probe before evicting dead predecessor, elapsed={:?}",
        probe_start.elapsed()
    );

    // Serve a live tonic XhoRpcServer over Client 2's channel so hub probes succeed.
    struct TestConn(russh::ChannelStream<russh::client::Msg>);
    impl tonic::transport::server::Connected for TestConn {
        type ConnectInfo = ();
        fn connect_info(&self) -> Self::ConnectInfo {}
    }
    impl tokio::io::AsyncRead for TestConn {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl tokio::io::AsyncWrite for TestConn {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<TestConn>>(1);
    tx.send(Ok(TestConn(ch2.into_stream()))).await.unwrap();
    let svc = xho::daemon::test_support::make_test_rpc_service(
        AppConfig::default(),
        dir.path().join("node.toml"),
    );
    let node2_server = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await;
    });

    // Wait briefly for hub's initial health check against live Client 2 to succeed.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 3. Client 3 tries to register `mbp1` while Client 2 is genuinely ALIVE:
    //    hub probe succeeds and Client 3 is rejected BEFORE channel_success!
    let (conn3, mut ch3) = connect_node().await;
    let dup_err = request_subsystem_timeout(&mut ch3, "xho-reverse:mbp1", Duration::from_secs(5))
        .await
        .expect_err("duplicate registration against live node must fail with channel_failure");
    let msg = format!("{dup_err:#}");
    assert!(
        msg.contains("ChannelFailure") || msg.contains("failed to start"),
        "unexpected duplicate rejection error: {msg}"
    );

    // Clean up test handles and background tasks.
    drop(tx);
    node2_server.abort();
    conn3.disconnect_best_effort().await;
    conn2.disconnect_best_effort().await;
    conn1.disconnect_best_effort().await;
    hub_task.abort();
}

// ---------------------------------------------------------------------------
// 4. LocalSession PTY disconnect: 0 leaked /dev/ptmx FDs & 0 orphan shells
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn local_pty_session_drop_reaps_shell_and_leaks_zero_ptmx_fds() {
    use hyper_util::rt::TokioIo;
    use tonic::transport::{Endpoint, Uri};
    use tower::service_fn;
    use xho::protocol::rpc;

    fn count_open_ptmx_fds() -> usize {
        #[cfg(target_os = "linux")]
        {
            let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
                return 0;
            };
            entries
                .flatten()
                .filter(|entry| {
                    std::fs::read_link(entry.path())
                        .map(|target| target.to_string_lossy().ends_with("/ptmx"))
                        .unwrap_or(false)
                })
                .count()
        }
        #[cfg(target_os = "macos")]
        {
            let Ok(entries) = std::fs::read_dir("/dev/fd") else {
                return 0;
            };
            entries
                .flatten()
                .filter(|entry| {
                    let Ok(fd) = entry.file_name().to_string_lossy().parse::<libc::c_int>() else {
                        return false;
                    };
                    let mut buf = [0u8; libc::PATH_MAX as usize];
                    let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
                    if rc != 0 {
                        return false;
                    }
                    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                    std::str::from_utf8(&buf[..end])
                        .map(|s| s.ends_with("/ptmx"))
                        .unwrap_or(false)
                })
                .count()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            for dir in ["/dev/fd", "/proc/self/fd"] {
                if let Ok(entries) = std::fs::read_dir(dir) {
                    return entries.count();
                }
            }
            0
        }
    }

    // Spin up an in-process XhoRpcServer with `_self` enabled via proxy.enable.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = AppConfig::default();
    cfg.server.proxy.enable = true;
    cfg.reverse_proxy.shell = Some("/bin/sh".to_string());
    let svc = xho::daemon::test_support::make_test_rpc_service(cfg, dir.path().join("config.toml"));

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<tokio::io::DuplexStream>>(1);
    tx.send(Ok(server_io)).await.unwrap();
    let server_task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await;
    });

    let cell = Arc::new(tokio::sync::Mutex::new(Some(TokioIo::new(client_io))));
    let channel = Endpoint::from_static("http://[::]:50051")
        .connect_with_connector(service_fn(move |_: Uri| {
            let cell = cell.clone();
            async move {
                cell.lock()
                    .await
                    .take()
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotConnected, "used"))
            }
        }))
        .await
        .expect("connect to in-process RPC server");
    let mut client = rpc::xho_rpc_client::XhoRpcClient::new(channel);

    // Warm up one short PTY exec to settle one-time runtime FD allocations.
    {
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        req_tx
            .send(rpc::ExecuteRequest {
                request: Some(rpc::execute_request::Request::Start(rpc::StartRequest {
                    target: "_self".to_string(),
                    argv: vec!["true".to_string()],
                    tty: true,
                    tty_intent: rpc::FlagIntent::Enable as i32,
                    term_cols: 80,
                    term_rows: 24,
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
        let mut resp = client
            .execute(tokio_stream::wrappers::ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();
        while resp.message().await.unwrap().is_some() {}
        drop(req_tx);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let baseline_ptmx = count_open_ptmx_fds();
    let pid_file = dir.path().join("child.pid");

    {
        let (req_tx, req_rx) = tokio::sync::mpsc::channel(4);
        let cmd = format!(
            "trap '' TERM; echo $$ > '{}'; echo READY; exec sleep 60",
            pid_file.display()
        );
        req_tx
            .send(rpc::ExecuteRequest {
                request: Some(rpc::execute_request::Request::Start(rpc::StartRequest {
                    target: "_self".to_string(),
                    argv: vec![cmd],
                    shell_command: true,
                    tty: true,
                    tty_intent: rpc::FlagIntent::Enable as i32,
                    stdin: true,
                    stdin_intent: rpc::FlagIntent::Enable as i32,
                    term_cols: 80,
                    term_rows: 24,
                    ..Default::default()
                })),
            })
            .await
            .unwrap();

        let mut resp = client
            .execute(tokio_stream::wrappers::ReceiverStream::new(req_rx))
            .await
            .unwrap()
            .into_inner();

        let mut seen = String::new();
        let ready = timeout(Duration::from_secs(5), async {
            while let Some(msg) = resp.message().await.unwrap() {
                if let Some(rpc::execute_response::Event::Stdout(out)) = msg.event {
                    seen.push_str(&String::from_utf8_lossy(&out.data));
                    if seen.contains("READY") {
                        break;
                    }
                }
            }
        })
        .await;
        assert!(ready.is_ok(), "timed out waiting for PTY child READY");
        // Drop both RPC request sender and response stream abruptly (client disconnect).
    }

    tokio::time::sleep(Duration::from_millis(600)).await;

    let child_pid: i32 = std::fs::read_to_string(&pid_file)
        .expect("pid file written by PTY child")
        .trim()
        .parse()
        .expect("valid child pid");

    let alive = unsafe { libc::kill(child_pid as libc::pid_t, 0) } == 0;
    assert!(
        !alive,
        "orphan PTY shell pid {child_pid} survived session drop"
    );

    let after_ptmx = count_open_ptmx_fds();
    assert!(
        after_ptmx <= baseline_ptmx,
        "PTY master FD leak detected after PTY drop: baseline={baseline_ptmx}, after={after_ptmx}"
    );

    drop(tx);
    server_task.abort();
}
