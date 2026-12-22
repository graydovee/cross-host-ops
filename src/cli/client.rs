use anyhow::{Context, Result};

use crate::config::ClientConfig;

use super::daemon::{CliDaemonStartOptions, start_and_connect};
use super::local_conn::{ConnectError, LocalEndpoint, LocalRpcClient, connect};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientAccess {
    AutoStart,
    NoAutoStart,
}

pub(crate) async fn connect_data_client(access: ClientAccess) -> Result<LocalRpcClient> {
    let client_config = ClientConfig::load()?;
    connect_local_data_client(&client_config, access).await
}

pub(crate) async fn connect_local_copy_client() -> Result<LocalRpcClient> {
    let client_config = ClientConfig::load()?;
    connect_local_data_client(&client_config, ClientAccess::AutoStart).await
}

async fn connect_local_data_client(
    client_config: &ClientConfig,
    access: ClientAccess,
) -> Result<LocalRpcClient> {
    let endpoint = LocalEndpoint::resolve(client_config, None)?;
    match connect(&endpoint).await {
        Ok(client) => Ok(client),
        Err(ConnectError::DaemonNotRunning(_))
            if access == ClientAccess::AutoStart && client_config.local.auto_start =>
        {
            start_and_connect(&endpoint, &CliDaemonStartOptions::default()).await
        }
        Err(error) => Err(error.into_anyhow()).with_context(|| {
            format!(
                "failed to connect to local daemon via {}",
                endpoint.describe_internal()
            )
        }),
    }
}
