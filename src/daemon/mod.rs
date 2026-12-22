//! Daemon subsystem root module.
//!
//! Re-exports the public daemon entrypoints, state types, and test harness
//! while keeping each runtime concern isolated in its own submodule.

pub mod admin_handler;
pub mod authorized_keys;
pub mod bootstrap;
pub mod config_store;
pub mod connection_manager;
pub mod copy_handler;
pub mod exec_handler;
pub mod gateway;
pub mod host_key;
pub mod jumpserver_engine;
pub mod lock;
pub mod oversight_glue;
pub mod proxy_server;
pub mod resolver;
pub mod reverse_client;
pub mod reverse_proxy;
pub mod rpc;
mod rpc_auth;
pub mod rpc_service;
pub mod session;
pub mod session_handler;
pub mod shell;
pub mod ssh_server;
pub mod ssh_transport;
pub mod state;
pub mod supervisor;
pub mod token_store;

pub use self::bootstrap::{ReadinessNotifier, run, run_with_overrides, run_with_readiness};
pub(crate) use self::rpc_service::XhoRpcService;
pub use self::rpc_service::test_support;
pub use self::state::{CliStartOptions, DaemonOrigin, DaemonState};
