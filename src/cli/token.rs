//! `xho token` subcommand — manage short-lived bootstrap tokens on the local
//! daemon. Runs against the local Unix socket (the daemon on THIS host); to
//! issue a token for a remote xhod, run `xho token gen` on that host.

use anyhow::{Context, Result};

use crate::config::parse_duration;
use crate::protocol::rpc;

use super::args::{OutputFormat, TokenCommand};
use super::client::{ClientAccess, connect_data_client};
use super::local_conn::LocalRpcClient;

pub(crate) async fn run_token_command(
    command: TokenCommand,
    output_format: OutputFormat,
) -> Result<i32> {
    let mut client = connect_data_client(ClientAccess::AutoStart)
        .await
        .context("failed to connect to local daemon")?;
    match command {
        TokenCommand::Gen {
            ttl,
            reusable,
            label,
        } => generate(&mut client, ttl.as_deref(), reusable, label, output_format).await,
        TokenCommand::List => list(&mut client, output_format).await,
        TokenCommand::Invalidate { token } => invalidate(&mut client, &token, output_format).await,
    }
}

async fn generate(
    client: &mut LocalRpcClient,
    ttl: Option<&str>,
    reusable: bool,
    label: Option<String>,
    output_format: OutputFormat,
) -> Result<i32> {
    let ttl_secs = match ttl {
        Some(s) => {
            let dur = parse_duration(s).with_context(|| format!("invalid --ttl {s:?}"))?;
            if dur.as_secs() == 0 {
                anyhow::bail!("--ttl must be greater than zero");
            }
            dur.as_secs()
        }
        None => 300, // 5 minutes
    };
    let request = rpc::TokenGenRequest {
        ttl_secs,
        once: !reusable,
        label: label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    };
    let response = client
        .token_gen(request)
        .await
        .context("TokenGen RPC failed")?
        .into_inner();
    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({
                "token": response.token,
                "expires_at": response.expires_at,
                "once": response.once,
            })
        );
    } else {
        println!("token:        {}", response.token);
        println!("expires_at:   {}", response.expires_at);
        println!(
            "reusable:     {}",
            if response.once {
                "no (single-use)"
            } else {
                "yes"
            }
        );
        eprintln!();
        eprintln!("warning: this token is shown only once; copy it now.");
        eprintln!(
            "        pass it to `xho host add <name> <addr> --token <TOKEN>` (or `xho host login`)."
        );
    }
    Ok(0)
}

async fn list(client: &mut LocalRpcClient, output_format: OutputFormat) -> Result<i32> {
    let response = client
        .token_list(rpc::TokenListRequest {})
        .await
        .context("TokenList RPC failed")?
        .into_inner();
    if matches!(output_format, OutputFormat::Json) {
        let tokens: Vec<_> = response
            .tokens
            .iter()
            .map(|t| {
                serde_json::json!({
                    "prefix": t.prefix,
                    "expires_at": t.expires_at,
                    "once": t.once,
                    "consumed": t.consumed,
                    "created_at": t.created_at,
                    "label": t.label,
                })
            })
            .collect();
        println!("{}", serde_json::json!({ "tokens": tokens }));
        return Ok(0);
    }
    if response.tokens.is_empty() {
        println!("(no active tokens)");
        return Ok(0);
    }
    println!(
        "{:<10} {:<22} {:<8} {:<10} LABEL",
        "PREFIX", "EXPIRES_AT", "ONCE", "CONSUMED"
    );
    for t in response.tokens {
        println!(
            "{:<10} {:<22} {:<8} {:<10} {}",
            t.prefix,
            t.expires_at,
            if t.once { "yes" } else { "no" },
            if t.consumed { "yes" } else { "no" },
            t.label.unwrap_or_default(),
        );
    }
    Ok(0)
}

async fn invalidate(
    client: &mut LocalRpcClient,
    token: &str,
    output_format: OutputFormat,
) -> Result<i32> {
    let response = client
        .token_invalidate(rpc::TokenInvalidateRequest {
            token_or_prefix: token.trim().to_string(),
        })
        .await
        .context("TokenInvalidate RPC failed")?
        .into_inner();
    if matches!(output_format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::json!({ "invalidated": response.invalidated })
        );
    } else if response.invalidated {
        println!("invalidated token matching {:?}", token);
    } else {
        println!("no active token matched {:?}", token);
    }
    Ok(0)
}
