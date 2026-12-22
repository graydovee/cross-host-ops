//! Caller-scoped authorization for the daemon control-plane RPC service.

use subtle::ConstantTimeEq;
use tonic::{Request, Status};
use tracing::warn;

use super::lock::LOCAL_TOKEN_HEADER;
use super::ssh_server::RemoteConnectInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallerScope {
    Local,
    RemoteKey,
    Token,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RpcClass {
    Business,
    Admin,
    Bootstrap,
}

pub(crate) fn caller_scope<T>(request: &Request<T>) -> CallerScope {
    let info = request
        .extensions()
        .get::<Option<RemoteConnectInfo>>()
        .and_then(Option::as_ref);

    match info {
        None => CallerScope::Local,
        Some(info) if info.via_token => CallerScope::Token,
        Some(_) => CallerScope::RemoteKey,
    }
}

/// Authorize a control-plane RPC request against the caller scope matrix and
/// (when the daemon's local control channel uses authenticated TCP IPC) verify
/// the per-instance `x-xho-local-token` header in constant time.
pub(crate) fn authorize<T>(
    request: &Request<T>,
    class: RpcClass,
    expected_local_token: Option<&str>,
) -> Result<(), Status> {
    let scope = caller_scope(request);

    if scope == CallerScope::Local
        && let Some(expected) = expected_local_token
    {
        let provided = request
            .metadata()
            .get(LOCAL_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let valid =
            !expected.is_empty() && bool::from(provided.as_bytes().ct_eq(expected.as_bytes()));
        if !valid {
            warn!(
                rpc_class = ?class,
                "local TCP control-plane RPC rejected: missing or invalid bearer token"
            );
            return Err(Status::unauthenticated(
                "invalid or missing local control token",
            ));
        }
    }

    let allowed = match scope {
        CallerScope::Local => true,
        CallerScope::RemoteKey => matches!(class, RpcClass::Business),
        CallerScope::Token => matches!(class, RpcClass::Bootstrap),
    };

    if allowed {
        return Ok(());
    }

    warn!(
        caller_scope = ?scope,
        rpc_class = ?class,
        "control-plane RPC authorization denied"
    );
    Err(Status::permission_denied(format!(
        "{class:?} RPCs are not allowed for {scope:?} callers"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn request(scope: CallerScope) -> Request<()> {
        let mut request = Request::new(());
        match scope {
            CallerScope::Local => {}
            CallerScope::RemoteKey | CallerScope::Token => {
                request.extensions_mut().insert(Some(RemoteConnectInfo {
                    peer_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12222)),
                    ssh_user: "xho".to_string(),
                    public_key_fingerprint: "SHA256:test".to_string(),
                    via_token: scope == CallerScope::Token,
                }));
            }
        }
        request
    }

    #[test]
    fn caller_scope_reads_connection_extension() {
        assert_eq!(
            caller_scope(&request(CallerScope::Local)),
            CallerScope::Local
        );
        assert_eq!(
            caller_scope(&request(CallerScope::RemoteKey)),
            CallerScope::RemoteKey
        );
        assert_eq!(
            caller_scope(&request(CallerScope::Token)),
            CallerScope::Token
        );
    }

    #[test]
    fn authorization_matrix_is_enforced() {
        for class in [RpcClass::Business, RpcClass::Admin, RpcClass::Bootstrap] {
            assert!(authorize(&request(CallerScope::Local), class, None).is_ok());
        }

        assert!(authorize(&request(CallerScope::RemoteKey), RpcClass::Business, None).is_ok());
        assert!(authorize(&request(CallerScope::RemoteKey), RpcClass::Admin, None).is_err());
        assert!(authorize(&request(CallerScope::RemoteKey), RpcClass::Bootstrap, None).is_err());

        assert!(authorize(&request(CallerScope::Token), RpcClass::Business, None).is_err());
        assert!(authorize(&request(CallerScope::Token), RpcClass::Admin, None).is_err());
        assert!(authorize(&request(CallerScope::Token), RpcClass::Bootstrap, None).is_ok());
    }

    #[test]
    fn local_tcp_token_is_enforced_in_constant_time() {
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // Missing header rejected.
        let req_missing = request(CallerScope::Local);
        let err = authorize(&req_missing, RpcClass::Admin, Some(token)).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);

        // Wrong header rejected.
        let mut req_wrong = request(CallerScope::Local);
        req_wrong
            .metadata_mut()
            .insert(LOCAL_TOKEN_HEADER, "wrong".parse().unwrap());
        let err = authorize(&req_wrong, RpcClass::Admin, Some(token)).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);

        // Matching header accepted.
        let mut req_ok = request(CallerScope::Local);
        req_ok
            .metadata_mut()
            .insert(LOCAL_TOKEN_HEADER, token.parse().unwrap());
        assert!(authorize(&req_ok, RpcClass::Admin, Some(token)).is_ok());

        // Remote SSH callers are unaffected by the local TCP token requirement.
        assert!(
            authorize(
                &request(CallerScope::RemoteKey),
                RpcClass::Business,
                Some(token)
            )
            .is_ok()
        );
    }
}
