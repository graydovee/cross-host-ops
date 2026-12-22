use clap::Parser;

use xho::cli::{OutputFormat, XhoCli};
use xho::exit_codes::{EXIT_INTERNAL, XhoError};
use xho::output::{CliEvent, JsonSink, OutputSink};

fn raw_args_request_json(args: &[String]) -> bool {
    args.windows(2)
        .any(|w| w[0] == "--output" && w[1] == "json")
        || args.iter().any(|a| a == "--output=json")
}

#[tokio::main]
async fn main() {
    // Try parsing; if --version was requested, clap returns a DisplayVersion error.
    // We intercept it to support `--output json` and `--output=json` version output.
    let cli = match XhoCli::try_parse() {
        Ok(cli) => cli,
        Err(e) => match e.kind() {
            clap::error::ErrorKind::DisplayVersion => {
                let args: Vec<String> = std::env::args().collect();
                if raw_args_request_json(&args) {
                    xho::cli::print_version_json();
                } else {
                    print!("{e}");
                }
                std::process::exit(0);
            }
            _ => {
                e.exit();
            }
        },
    };

    let output_format = cli.output_format;
    match xho::cli::run_cli(cli).await {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            // Attempt to extract a typed XhoError for its exit code.
            let (exit_code, kind) = error
                .downcast_ref::<XhoError>()
                .map(|e| (e.exit_code(), xho_error_kind_label(e)))
                .unwrap_or((EXIT_INTERNAL, "internal"));
            if matches!(output_format, OutputFormat::Json) {
                let sink = JsonSink::new();
                sink.emit(&CliEvent::error(format!("{error:#}"), kind));
                sink.finish();
            } else {
                eprintln!("{error:#}");
            }
            std::process::exit(exit_code);
        }
    }
}

fn xho_error_kind_label(err: &XhoError) -> &'static str {
    match err {
        XhoError::Timeout(_) => "timeout",
        XhoError::Internal(_) => "internal",
        XhoError::UsageError(_) => "usage",
        XhoError::CannotExecute(_) => "authorization",
        XhoError::TargetNotFound(_) => "resolution",
        XhoError::General(_) => "execution",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_both_output_json_forms() {
        assert!(raw_args_request_json(&[
            "xho".into(),
            "--version".into(),
            "--output".into(),
            "json".into()
        ]));
        assert!(raw_args_request_json(&[
            "xho".into(),
            "--output=json".into(),
            "--version".into()
        ]));
        assert!(!raw_args_request_json(&[
            "xho".into(),
            "--version".into(),
            "--output=text".into()
        ]));
    }

    #[test]
    fn maps_xho_error_kinds_to_labels() {
        assert_eq!(
            xho_error_kind_label(&XhoError::Timeout("t".into())),
            "timeout"
        );
        assert_eq!(
            xho_error_kind_label(&XhoError::Internal("i".into())),
            "internal"
        );
        assert_eq!(
            xho_error_kind_label(&XhoError::UsageError("u".into())),
            "usage"
        );
        assert_eq!(
            xho_error_kind_label(&XhoError::CannotExecute("a".into())),
            "authorization"
        );
        assert_eq!(
            xho_error_kind_label(&XhoError::TargetNotFound("r".into())),
            "resolution"
        );
        assert_eq!(
            xho_error_kind_label(&XhoError::General("g".into())),
            "execution"
        );
    }
}
