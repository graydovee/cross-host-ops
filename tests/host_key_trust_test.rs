//! Integration tests: SSH host-key trust against a real SSH server.
//!
//! Drives the `TrustHostKey` RPC end to end against `mock_bastion` (a russh
//! SSH server presenting a fixed host key), covering the query → record →
//! known flow, changed-key detection, `--replace` semantics, and pinned
//! fingerprint enforcement. Unix-only: the mock drives a local SSH server.

#![cfg(unix)]

mod support;

use std::path::PathBuf;

use russh::keys::ssh_key;
use tonic::transport::{Channel, Endpoint, Server, Uri};
use tower::service_fn;

use xho::config::{AppConfig, HostKeyPolicy};
use xho::daemon::gateway::auth::trust_known_host;
use xho::daemon::test_support::make_test_rpc_service;
use xho::protocol::rpc;
use xho::protocol::rpc::xho_rpc_client::XhoRpcClient;
use xho::protocol::{TrustState, trust_outcome_from_rpc};

use support::mock_bastion::{MOCK_BASTION_KEY, MockBastion};

use hyper_util::rt::TokioIo;

const DUPLEX_BUFFER_SIZE: usize = 1024 * 1024;

/// A daemon wired over an in-process duplex, with `[ssh]` pointing at a
/// throwaway known_hosts file and the `ask` policy.
struct Harness {
    client: XhoRpcClient<Channel>,
    known_hosts_path: PathBuf,
    _tempdir: tempfile::TempDir,
}

async fn setup() -> (Harness, MockBastion, ssh_key::PublicKey) {
    let tempdir = tempfile::tempdir().expect("tempdir");

    // Write the mock bastion key (host key for the mock SSH server).
    let key_path = tempdir.path().join("id_ed25519");
    std::fs::write(&key_path, MOCK_BASTION_KEY).unwrap();

    let bastion = MockBastion::start("10.0.0.1", &key_path)
        .await
        .expect("mock bastion start");
    let bastion_key = ssh_key::PrivateKey::read_openssh_file(&key_path)
        .expect("read mock bastion key")
        .public_key()
        .clone();

    let known_hosts_path = tempdir.path().join("known_hosts");
    let mut config = AppConfig::default();
    config.ssh.known_hosts_path = known_hosts_path.display().to_string();
    config.ssh.host_key_policy = HostKeyPolicy::Ask;
    config.server.local.enable = false;
    config.server.remote.enable = false;
    config.review.exec.enable = false;

    let service = make_test_rpc_service(config, tempdir.path().join("config.toml"));
    let (client_io, server_io) = tokio::io::duplex(DUPLEX_BUFFER_SIZE);
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(service)
            .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server_io)))
            .await;
    });
    let client = connect_client(client_io).await;

    (
        Harness {
            client,
            known_hosts_path,
            _tempdir: tempdir,
        },
        bastion,
        bastion_key,
    )
}

async fn connect_client(io: tokio::io::DuplexStream) -> XhoRpcClient<Channel> {
    let io = std::sync::Mutex::new(Some(io));
    let channel = Endpoint::from_static("http://[::]:50051")
        .connect_with_connector(service_fn(move |_: Uri| {
            let stream = io
                .lock()
                .unwrap()
                .take()
                .expect("duplex stream already consumed");
            async move { Ok::<_, std::io::Error>(TokioIo::new(stream)) }
        }))
        .await
        .expect("connect gRPC client");
    XhoRpcClient::new(channel)
}

fn random_ed25519_key() -> ssh_key::PublicKey {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .expect("generate key")
        .public_key()
        .clone()
}

async fn trust(
    client: &mut XhoRpcClient<Channel>,
    port: u16,
    fingerprint: &str,
    accept_new: bool,
    replace: bool,
) -> Result<xho::protocol::TrustOutcome, tonic::Status> {
    let response = client
        .trust_host_key(rpc::TrustHostKeyRequest {
            target: format!("root@127.0.0.1:{port}"),
            fingerprint: fingerprint.to_string(),
            accept_new,
            replace,
        })
        .await?
        .into_inner();
    Ok(trust_outcome_from_rpc(response))
}

#[tokio::test]
async fn trust_flow_query_record_then_known() {
    let (mut harness, bastion, bastion_key) = setup().await;
    let port = bastion.addr.port();

    // Query an untrusted endpoint.
    let outcome = trust(&mut harness.client, port, "", false, false)
        .await
        .expect("query must succeed");
    assert_eq!(outcome.state, TrustState::Unknown);
    assert_eq!(outcome.host, "127.0.0.1");
    assert_eq!(outcome.port, port);
    assert_eq!(
        outcome.fingerprint,
        bastion_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string()
    );
    assert_eq!(
        outcome.known_hosts_path,
        harness.known_hosts_path.display().to_string()
    );

    // Record with the pinned fingerprint.
    let pinned = bastion_key
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let outcome = trust(&mut harness.client, port, &pinned, true, false)
        .await
        .expect("record must succeed");
    assert_eq!(outcome.state, TrustState::Added);

    // The known_hosts file now carries a bracketed entry for the port.
    let content = std::fs::read_to_string(&harness.known_hosts_path).unwrap();
    assert!(content.contains(&format!("[127.0.0.1]:{port}")));

    // Query again: known.
    let outcome = trust(&mut harness.client, port, "", false, false)
        .await
        .expect("second query must succeed");
    assert_eq!(outcome.state, TrustState::Known);
}

#[tokio::test]
async fn changed_key_is_detected_and_replace_rewrites_it() {
    let (mut harness, bastion, bastion_key) = setup().await;
    let port = bastion.addr.port();

    // Pre-record a bogus key for the bastion's endpoint.
    let bogus_key = random_ed25519_key();
    trust_known_host("127.0.0.1", port, &bogus_key, &harness.known_hosts_path)
        .expect("record bogus key");

    // Query: changed, with the recorded fingerprint surfaced.
    let outcome = trust(&mut harness.client, port, "", false, false)
        .await
        .expect("query must succeed");
    assert_eq!(outcome.state, TrustState::Changed);
    assert_eq!(
        outcome.known_fingerprint,
        bogus_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string()
    );
    assert_eq!(
        outcome.fingerprint,
        bastion_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string()
    );

    // Replace with the pinned real key.
    let pinned = bastion_key
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let outcome = trust(&mut harness.client, port, &pinned, false, true)
        .await
        .expect("replace must succeed");
    assert_eq!(outcome.state, TrustState::Replaced);

    // The bogus key is gone and the endpoint is known.
    let content = std::fs::read_to_string(&harness.known_hosts_path).unwrap();
    assert!(!content.contains(&bogus_key.to_openssh().unwrap()));
    let outcome = trust(&mut harness.client, port, "", false, false)
        .await
        .expect("post-replace query must succeed");
    assert_eq!(outcome.state, TrustState::Known);
}

#[tokio::test]
async fn pinned_fingerprint_mismatch_is_refused() {
    let (mut harness, bastion, _bastion_key) = setup().await;
    let port = bastion.addr.port();

    let wrong = random_ed25519_key()
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let error = trust(&mut harness.client, port, &wrong, true, false)
        .await
        .expect_err("mismatched fingerprint must be refused");
    assert!(
        error.message().contains("fingerprint mismatch"),
        "unexpected error: {error:?}"
    );
    // Nothing was recorded.
    let outcome = trust(&mut harness.client, port, "", false, false)
        .await
        .expect("follow-up query must succeed");
    assert_eq!(outcome.state, TrustState::Unknown);
}
