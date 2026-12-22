use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

use crate::config::expand_config_path;
use crate::copy_frames::{
    copy_entry_name, join_relative_path, local_basename, non_empty_name, path_is_existing_dir,
    relative_path_to_string, validate_relative_path, validate_upload_source,
};
use crate::filepath::NormalizedPath;
use crate::output::{CliEvent, CliOutputSink, OutputSink};
use crate::protocol::rpc;
use crate::types::{CopyDirection, CopyFrame, CopySpec};

use super::args::OutputFormat;
use super::client::connect_local_copy_client;
use super::progress::CopyProgressReporter;
use super::prompt::{confirm_host_key, prompt_for_auth_input};

/// Sidecar for a resumable download: JSON kept next to the `.part` file,
/// fingerprinting the remote source so the next `--resume` run can validate
/// that nothing changed before appending.
#[derive(serde::Deserialize, serde::Serialize)]
struct DownloadSidecar {
    target: String,
    remote_path: String,
    relative_path: String,
    offset: u64,
    size: u64,
    mtime: i64,
}

/// Paths for a resumable download's partial data and sidecar.
fn download_part_paths(dest: &Path) -> (PathBuf, PathBuf) {
    let dest_str = dest.display();
    let part = PathBuf::from(format!("{dest_str}.part"));
    let meta = PathBuf::from(format!("{dest_str}.part.meta"));
    (part, meta)
}

/// Load a download sidecar when it matches this transfer and the local
/// `.part` really holds the recorded prefix.
async fn read_download_sidecar(
    dest: &Path,
    target: &str,
    remote_path: &str,
) -> Option<(DownloadSidecar, PathBuf, PathBuf)> {
    let (part, meta) = download_part_paths(dest);
    let text = tokio::fs::read_to_string(&meta).await.ok()?;
    let sidecar: DownloadSidecar = serde_json::from_str(&text).ok()?;
    if sidecar.target != target || sidecar.remote_path != remote_path || sidecar.offset == 0 {
        return None;
    }
    let part_len = tokio::fs::metadata(&part).await.ok()?.len();
    if part_len != sidecar.offset {
        return None;
    }
    Some((sidecar, part, meta))
}

/// sha256 (hex) of the first `upto` bytes of `path`; None when the file is
/// shorter (a truncated prefix never matches a full-length hash).
async fn prefix_sha256(path: &str, upto: u64) -> Option<String> {
    use sha2::{Digest, Sha256};

    let mut file = tokio::fs::File::open(path).await.ok()?;
    let mut remaining = upto;
    let mut buf = vec![0u8; 64 * 1024];
    let mut hasher = Sha256::new();
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..want]).await.ok()?;
        hasher.update(&buf[..want]);
        remaining -= want as u64;
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// State the download writer needs to honor a resume hint.
#[derive(Clone)]
struct DownloadResumeCtx {
    final_dest: PathBuf,
    part: PathBuf,
    meta: PathBuf,
    expected_offset: u64,
    target: String,
    remote_path: String,
}

/// RAII guard that aborts the background upload feeder task on drop.
struct UploadTaskGuard {
    handle: Option<JoinHandle<()>>,
}

impl UploadTaskGuard {
    fn new(handle: JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    fn abort(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

impl Drop for UploadTaskGuard {
    fn drop(&mut self) {
        self.abort();
    }
}

pub(crate) struct CopyRequestOptions {
    pub recursive: bool,
    pub resume: bool,
    pub quiet: bool,
    pub yes: bool,
    pub source: String,
    pub dest: String,
    pub timeout_ms: u64,
    pub output_format: OutputFormat,
}

pub(crate) async fn run_copy(opts: CopyRequestOptions) -> Result<i32> {
    let CopyRequestOptions {
        recursive,
        resume,
        quiet,
        yes,
        source,
        dest,
        timeout_ms,
        output_format,
    } = opts;
    let sink = CliOutputSink::for_format(output_format);
    let CopyCliPlan {
        target,
        spec,
        local_path,
    } = parse_copy_operands(recursive, &source, &dest)?;
    if spec.direction == CopyDirection::Upload {
        validate_upload_source(Path::new(&local_path), recursive).await?;
    }
    if resume && recursive && !quiet {
        sink.emit(&CliEvent::info(
            "warning: --resume is only supported for single-file transfers; ignoring --resume",
        ));
    }

    let mut client = connect_local_copy_client().await?;
    let (tx, rx) = mpsc::channel(8);

    // Resume preparation (single-file transfers only): collect hints from
    // previous `--resume` download sidecars or local upload source metadata.
    let mut resume_entries: Vec<crate::types::ResumeEntry> = Vec::new();
    let mut dl_resume: Option<DownloadResumeCtx> = None;
    let mut upload_wants_resume = false;
    if resume && !recursive {
        match spec.direction {
            CopyDirection::Download => {
                // If local dest is an existing directory, resolve the file path
                // inside it so `.part` and `rename` target the file rather than
                // the directory itself (which would fail with EISDIR).
                let dest_path = PathBuf::from(&local_path);
                let final_dest = if path_is_existing_dir(&dest_path).await? {
                    dest_path.join(non_empty_name(&spec.source_name, "download"))
                } else {
                    dest_path
                };
                let (part, meta) = download_part_paths(&final_dest);
                let expected_offset =
                    read_download_sidecar(&final_dest, &target, &spec.remote_path)
                        .await
                        .map(|(sidecar, _, _)| {
                            resume_entries.push(crate::types::ResumeEntry {
                                relative_path: sidecar.relative_path.clone(),
                                offset: sidecar.offset,
                                size: sidecar.size,
                                mtime: sidecar.mtime,
                                partial_sha256: String::new(),
                            });
                            sidecar.offset
                        })
                        .unwrap_or(0);
                dl_resume = Some(DownloadResumeCtx {
                    final_dest,
                    part,
                    meta,
                    expected_offset,
                    target: target.clone(),
                    remote_path: spec.remote_path.clone(),
                });
            }
            CopyDirection::Upload => {
                // Ask the daemon for the remote partial's state; the resume
                // decision (append vs fresh) is made after `ResumeAck` by
                // verifying the partial's full sha256 against the local prefix.
                let stat = tokio::fs::metadata(&local_path)
                    .await
                    .with_context(|| format!("failed to inspect {local_path}"))?;
                resume_entries.push(crate::types::ResumeEntry {
                    relative_path: spec.source_name.clone(),
                    offset: 0,
                    size: stat.len(),
                    mtime: crate::fs_meta::entry_mtime(&stat),
                    partial_sha256: String::new(),
                });
                upload_wants_resume = true;
            }
        }
    }

    tx.send(crate::protocol::copy_spec_to_rpc(
        target.clone(),
        &spec,
        timeout_ms,
        &resume_entries,
    ))
    .await
    .map_err(|_| anyhow!("failed to send copy start request"))?;

    let response = client.copy(ReceiverStream::new(rx)).await?;
    let show_progress = !quiet && !sink.is_json() && io::stderr().is_terminal();

    // Defer spawning the upload frame feeder until the daemon confirms
    // `Started` (for normal uploads) or `ResumeAck` (for `--resume` uploads)
    // so review confirmations and host-key prompts never deadlock behind
    // buffered upload chunks on the shared gRPC request stream.
    let mut upload_spawned = false;
    let mut upload_guard: Option<UploadTaskGuard> = None;
    let mut upload_err_rx: Option<oneshot::Receiver<anyhow::Error>> = None;

    let mut stream = response.into_inner();
    let mut download_writer = if spec.direction == CopyDirection::Download {
        Some(CopyDownloadWriter::new(
            PathBuf::from(&local_path),
            recursive,
            spec.source_name.clone(),
            CopyProgressReporter::new(show_progress),
            dl_resume,
        ))
    } else {
        None
    };
    let mut completed = false;
    let mut confirmation_denied = false;

    let outcome = async {
        loop {
            let next_msg = if let Some(err_rx) = upload_err_rx.as_mut() {
                tokio::select! {
                    err_res = err_rx => {
                        upload_err_rx = None;
                        if let Ok(feeder_err) = err_res {
                            return Err(feeder_err);
                        }
                        continue;
                    }
                    msg = stream.message() => msg?,
                }
            } else {
                stream.message().await?
            };

            let Some(message) = next_msg else {
                break;
            };

            match message
                .event
                .ok_or_else(|| anyhow!("copy stream returned empty event"))?
            {
                rpc::copy_response::Event::Started(_) => {
                    if spec.direction == CopyDirection::Upload
                        && !upload_wants_resume
                        && !upload_spawned
                    {
                        let (guard, err_rx) = spawn_copy_upload_frames(
                            tx.clone(),
                            PathBuf::from(&local_path),
                            recursive,
                            CopyProgressReporter::new(show_progress),
                            0,
                        );
                        upload_guard = Some(guard);
                        upload_err_rx = Some(err_rx);
                        upload_spawned = true;
                    }
                }
                rpc::copy_response::Event::AuthPrompt(prompt) => {
                    if sink.is_json() {
                        sink.emit(&CliEvent::AuthPrompt {
                            prompt_id: prompt.prompt_id.clone(),
                            target_label: prompt.target_label.clone(),
                            kind: prompt.kind.clone(),
                            secret: prompt.secret,
                            message: prompt.message.clone(),
                        });
                    }
                    let value = if prompt.kind == "host_key" {
                        if yes {
                            // -y approves unknown host keys (changed keys are
                            // still refused).
                            "y".to_string()
                        } else {
                            // Confirm on the controlling terminal: stdin may
                            // be redirected.
                            match confirm_host_key(&prompt.message, false) {
                                Ok(true) => "y".to_string(),
                                Ok(false) | Err(_) => "n".to_string(),
                            }
                        }
                    } else {
                        prompt_for_auth_input(&prompt.message, prompt.secret)?
                    };
                    tx.send(crate::protocol::copy_auth_input_request(
                        prompt.prompt_id,
                        value,
                    ))
                    .await
                    .map_err(|_| anyhow!("failed to send copy auth input request"))?;
                }
                rpc::copy_response::Event::Error(error) => {
                    return Err(super::classify_daemon_error_kind(
                        rpc::ErrorKind::try_from(error.kind)
                            .unwrap_or(rpc::ErrorKind::Unspecified),
                        &error.message,
                    )
                    .into());
                }
                rpc::copy_response::Event::Complete(done) => {
                    completed = true;
                    if sink.is_json() {
                        sink.emit(&CliEvent::copy_complete(done.message));
                    } else if !quiet && !done.message.is_empty() {
                        println!("{}", done.message);
                    }
                    break;
                }
                rpc::copy_response::Event::Info(info) => {
                    if !quiet && !info.message.is_empty() {
                        sink.emit(&CliEvent::info(info.message));
                    }
                }
                rpc::copy_response::Event::Frame(frame) => {
                    // Compatibility fallback for older daemons that do not emit
                    // `Started` or `ResumeAck` before frames.
                    if spec.direction == CopyDirection::Upload && !upload_spawned {
                        let (guard, err_rx) = spawn_copy_upload_frames(
                            tx.clone(),
                            PathBuf::from(&local_path),
                            recursive,
                            CopyProgressReporter::new(show_progress),
                            0,
                        );
                        upload_guard = Some(guard);
                        upload_err_rx = Some(err_rx);
                        upload_spawned = true;
                    }
                    let frame = crate::protocol::copy_frame_from_rpc(frame)?;
                    if let Some(writer) = download_writer.as_mut() {
                        writer.apply(frame).await?;
                    }
                }
                rpc::copy_response::Event::ResumeAck(ack) => {
                    // Resume only when the remote partial's full sha256 equals
                    // the local source prefix of the same length.
                    if spec.direction == CopyDirection::Upload && !upload_spawned {
                        let candidate = ack
                            .entries
                            .iter()
                            .find(|e| e.relative_path == spec.source_name)
                            .filter(|e| e.offset > 0)
                            .filter(|e| !e.partial_sha256.is_empty());
                        let skip = match candidate {
                            Some(e) => {
                                let local_hash = prefix_sha256(&local_path, e.offset).await;
                                if local_hash.as_deref() == Some(e.partial_sha256.as_str()) {
                                    if !quiet {
                                        sink.emit(&CliEvent::info(format!(
                                            "resuming upload at byte {}",
                                            e.offset
                                        )));
                                    }
                                    e.offset
                                } else {
                                    if !quiet {
                                        sink.emit(&CliEvent::info(
                                            "remote partial does not match this source; transferring fresh",
                                        ));
                                    }
                                    0
                                }
                            }
                            None => 0,
                        };
                        let (guard, err_rx) = spawn_copy_upload_frames(
                            tx.clone(),
                            PathBuf::from(&local_path),
                            recursive,
                            CopyProgressReporter::new(show_progress),
                            skip,
                        );
                        upload_guard = Some(guard);
                        upload_err_rx = Some(err_rx);
                        upload_spawned = true;
                    }
                }
                rpc::copy_response::Event::ReviewResult(result) => {
                    if sink.is_json() {
                        sink.emit(&CliEvent::ReviewResult {
                            action: result.action,
                            reason: result.reason,
                        });
                    }
                }
                rpc::copy_response::Event::ConfirmRequired(confirm) => {
                    if sink.is_json() {
                        sink.emit(&CliEvent::ConfirmRequired {
                            execution_id: confirm.execution_id.clone(),
                            reason: confirm.reason.clone(),
                        });
                    }
                    let allow = super::prompt::prompt_for_confirmation(&confirm.reason, yes)?;
                    tx.send(crate::protocol::copy_confirm_request(
                        crate::protocol::parse_execution_id(&confirm.execution_id)?,
                        allow,
                    ))
                    .await
                    .map_err(|_| anyhow!("failed to send copy confirmation request"))?;
                    if !allow {
                        confirmation_denied = true;
                        break;
                    }
                }
            }
        }

        // Surface any upload feeder error that raced with stream EOF.
        if let Some(mut err_rx) = upload_err_rx.take()
            && let Ok(feeder_err) = err_rx.try_recv()
        {
            return Err(feeder_err);
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;

    // Abort any still-running upload feeder task before returning.
    drop(upload_guard);

    match (&outcome, download_writer.as_mut()) {
        (Err(_), Some(writer)) => {
            writer.handle_failure().await;
        }
        (Ok(()), Some(writer)) if completed && !confirmation_denied => {
            writer.publish().await?;
        }
        (Ok(()), Some(writer)) => {
            writer.handle_failure().await;
        }
        _ => {}
    }

    outcome?;
    if confirmation_denied {
        sink.finish();
        return Ok(126);
    }
    if !completed {
        bail!("copy stream ended before completion");
    }
    sink.finish();
    Ok(0)
}

fn spawn_copy_upload_frames(
    tx: mpsc::Sender<rpc::CopyRequest>,
    local_path: PathBuf,
    recursive: bool,
    progress: CopyProgressReporter,
    skip: u64,
) -> (UploadTaskGuard, oneshot::Receiver<anyhow::Error>) {
    let (err_tx, err_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        if let Err(error) = send_path_copy_frames(&tx, &local_path, recursive, progress, skip).await
        {
            let _ = err_tx.send(error);
        }
    });
    (UploadTaskGuard::new(handle), err_rx)
}

async fn send_path_copy_frames(
    tx: &mpsc::Sender<rpc::CopyRequest>,
    local_path: &Path,
    recursive: bool,
    mut progress: CopyProgressReporter,
    skip: u64,
) -> Result<()> {
    let metadata = tokio::fs::symlink_metadata(local_path)
        .await
        .with_context(|| format!("failed to inspect {}", local_path.display()))?;

    if metadata.is_dir() {
        if !recursive {
            bail!(
                "{} is a directory; use -r to copy directories",
                local_path.display()
            );
        }
        tx.send(crate::protocol::copy_frame_request(
            CopyFrame::BeginDirectory {
                relative_path: String::new(),
                mode: crate::fs_meta::entry_mode(&metadata),
                mtime: crate::fs_meta::entry_mtime(&metadata),
            },
        ))
        .await
        .map_err(|_| anyhow!("failed to send root directory copy frame"))?;
        send_directory_contents_frames(tx, local_path, local_path, &mut progress).await?;
    } else {
        let relative_path = local_basename(local_path)?;
        if skip > 0 {
            send_path_entry_frame_from(
                tx,
                local_path,
                Path::new(&relative_path),
                &mut progress,
                skip,
            )
            .await?;
        } else {
            send_path_entry_frame(tx, local_path, Path::new(&relative_path), &mut progress).await?;
        }
    }

    tx.send(crate::protocol::copy_frame_request(CopyFrame::EndOfStream))
        .await
        .map_err(|_| anyhow!("failed to send copy end-of-stream frame"))?;
    Ok(())
}

/// Upload a single file starting at byte `skip` (resume): the BeginFile
/// still declares the full size (the daemon expects only the remaining suffix
/// and appends remotely); the local read seeks past the prefix.
async fn send_path_entry_frame_from(
    tx: &mpsc::Sender<rpc::CopyRequest>,
    path: &Path,
    relative_path: &Path,
    progress: &mut CopyProgressReporter,
    skip: u64,
) -> Result<()> {
    use tokio::io::AsyncSeekExt;
    let metadata = tokio::fs::symlink_metadata(path)
        .await
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    let size = metadata.len();
    anyhow::ensure!(
        skip <= size,
        "resume offset {skip} beyond local file size {size}"
    );

    progress.begin_file(relative_path_to_string(relative_path)?, size, skip);
    tx.send(crate::protocol::copy_frame_request(CopyFrame::BeginFile {
        relative_path: relative_path_to_string(relative_path)?,
        mode: crate::fs_meta::entry_mode(&metadata),
        size,
        mtime: crate::fs_meta::entry_mtime(&metadata),
        start_offset: skip,
    }))
    .await
    .map_err(|_| anyhow!("failed to send file copy frame"))?;

    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("failed to open {}", path.display()))?;
    file.seek(std::io::SeekFrom::Start(skip))
        .await
        .with_context(|| format!("failed to seek {}", path.display()))?;
    const CHUNK_SIZE: usize = 64 * 1024;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .with_context(|| format!("failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        tx.send(crate::protocol::copy_frame_request(CopyFrame::FileData {
            data: buf[..n].to_vec(),
        }))
        .await
        .map_err(|_| anyhow!("failed to send file data copy frame"))?;
        progress.add_bytes(n);
    }
    tx.send(crate::protocol::copy_frame_request(CopyFrame::EndFile))
        .await
        .map_err(|_| anyhow!("failed to send end-file copy frame"))?;
    progress.finish_file();
    Ok(())
}

async fn send_directory_contents_frames(
    tx: &mpsc::Sender<rpc::CopyRequest>,
    root: &Path,
    dir: &Path,
    progress: &mut CopyProgressReporter,
) -> Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current_dir) = stack.pop() {
        let mut entries = tokio::fs::read_dir(&current_dir)
            .await
            .with_context(|| format!("failed to read directory {}", current_dir.display()))?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            let relative = path.strip_prefix(root).with_context(|| {
                format!("failed to derive relative path for {}", path.display())
            })?;
            let metadata = tokio::fs::symlink_metadata(&path)
                .await
                .with_context(|| format!("failed to inspect {}", path.display()))?;
            send_path_entry_frame_with_metadata(tx, &path, relative, &metadata, progress).await?;
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

async fn send_path_entry_frame(
    tx: &mpsc::Sender<rpc::CopyRequest>,
    path: &Path,
    relative_path: &Path,
    progress: &mut CopyProgressReporter,
) -> Result<()> {
    validate_relative_path(relative_path)?;
    let metadata = tokio::fs::symlink_metadata(path)
        .await
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    send_path_entry_frame_with_metadata(tx, path, relative_path, &metadata, progress).await
}

async fn send_path_entry_frame_with_metadata(
    tx: &mpsc::Sender<rpc::CopyRequest>,
    path: &Path,
    relative_path: &Path,
    metadata: &std::fs::Metadata,
    progress: &mut CopyProgressReporter,
) -> Result<()> {
    validate_relative_path(relative_path)?;
    let relative_path = relative_path_to_string(relative_path)?;
    if metadata.file_type().is_symlink() {
        let target = tokio::fs::read_link(path)
            .await
            .with_context(|| format!("failed to read symlink {}", path.display()))?;
        // Normalize the symlink target to forward-slash so a Windows client's
        // backslash target doesn't get re-applied verbatim on a Unix remote.
        let target_norm = NormalizedPath::try_from_local(&target)
            .with_context(|| format!("symlink target {} is not valid UTF-8", target.display()))?
            .to_string_normalized();
        tx.send(crate::protocol::copy_frame_request(CopyFrame::Symlink {
            relative_path,
            target: target_norm,
        }))
        .await
        .map_err(|_| anyhow!("failed to send symlink copy frame"))?;
        return Ok(());
    }

    if metadata.is_dir() {
        tx.send(crate::protocol::copy_frame_request(
            CopyFrame::BeginDirectory {
                relative_path: relative_path.clone(),
                mode: crate::fs_meta::entry_mode(metadata),
                mtime: crate::fs_meta::entry_mtime(metadata),
            },
        ))
        .await
        .map_err(|_| anyhow!("failed to send directory copy frame"))?;
        return Ok(());
    }

    if !metadata.is_file() {
        bail!("unsupported file type for copy: {}", path.display());
    }

    progress.begin_file(relative_path.clone(), metadata.len(), 0);
    tx.send(crate::protocol::copy_frame_request(CopyFrame::BeginFile {
        relative_path: relative_path.clone(),
        mode: crate::fs_meta::entry_mode(metadata),
        size: metadata.len(),
        mtime: crate::fs_meta::entry_mtime(metadata),
        start_offset: 0,
    }))
    .await
    .map_err(|_| anyhow!("failed to send file copy frame"))?;

    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("failed to open {}", path.display()))?;
    const CHUNK_SIZE: usize = 64 * 1024;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .with_context(|| format!("failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        tx.send(crate::protocol::copy_frame_request(CopyFrame::FileData {
            data: buf[..n].to_vec(),
        }))
        .await
        .map_err(|_| anyhow!("failed to send file data copy frame"))?;
        progress.add_bytes(n);
    }
    tx.send(crate::protocol::copy_frame_request(CopyFrame::EndFile))
        .await
        .map_err(|_| anyhow!("failed to send end-file copy frame"))?;
    progress.finish_file();
    Ok(())
}

struct CopyDownloadWriter {
    dest: PathBuf,
    recursive: bool,
    source_name: String,
    root: Option<PathBuf>,
    current_file: Option<tokio::fs::File>,
    /// Path of the file currently being written; cleared on EndFile. Used to
    /// remove a truncated transfer when the copy fails mid-file (non-resume
    /// mode) or to record resume state.
    incomplete_path: Option<PathBuf>,
    /// Resume context (single-file `--resume`): data goes to `.part`, a
    /// failure keeps it with a sidecar, success renames over `final_dest`.
    resume: Option<DownloadResumeCtx>,
    /// Total valid bytes of the current file (resume baseline + received).
    applied: u64,
    /// BeginFile fingerprint + permissions of the current file.
    current_size: u64,
    current_mtime: i64,
    current_mode: u32,
    current_relative_path: String,
    progress: CopyProgressReporter,
}

impl CopyDownloadWriter {
    fn new(
        dest: PathBuf,
        recursive: bool,
        source_name: String,
        progress: CopyProgressReporter,
        resume: Option<DownloadResumeCtx>,
    ) -> Self {
        Self {
            dest,
            recursive,
            source_name,
            root: None,
            current_file: None,
            incomplete_path: None,
            resume,
            applied: 0,
            current_size: 0,
            current_mtime: 0,
            current_mode: 0,
            current_relative_path: String::new(),
            progress,
        }
    }

    /// Close and flush any open file handle (critical on Windows before rename
    /// or unlink to avoid `ERROR_SHARING_VIOLATION`).
    async fn close_current_file(&mut self) -> Result<()> {
        if let Some(mut file) = self.current_file.take() {
            file.flush().await?;
            drop(file);
        }
        Ok(())
    }

    /// Handle a failed transfer: in resume mode keep the `.part` and record
    /// how much of it is valid (sidecar) so the next `--resume` run appends;
    /// otherwise remove the truncated file so no corrupt look-alike remains.
    async fn handle_failure(&mut self) {
        if self.resume.is_some() {
            let _ = self.close_current_file().await;
            if self.applied > 0
                && let Some(ctx) = self.resume.clone()
            {
                let sidecar = DownloadSidecar {
                    target: ctx.target,
                    remote_path: ctx.remote_path,
                    relative_path: self.current_relative_path.clone(),
                    offset: self.applied,
                    size: self.current_size,
                    mtime: self.current_mtime,
                };
                if let Ok(text) = serde_json::to_string(&sidecar) {
                    let _ = tokio::fs::write(&ctx.meta, text).await;
                }
            }
            self.incomplete_path = None;
        } else {
            self.cleanup_incomplete().await;
        }
    }

    /// Publish a completed transfer: close open handle, rename `.part` over
    /// `final_dest`, apply preserved permissions, and remove the sidecar.
    async fn publish(&mut self) -> Result<()> {
        self.close_current_file().await?;
        if let Some(ctx) = self.resume.take() {
            tokio::fs::rename(&ctx.part, &ctx.final_dest)
                .await
                .with_context(|| {
                    format!(
                        "failed to publish {} to {}",
                        ctx.part.display(),
                        ctx.final_dest.display()
                    )
                })?;
            let mode = self.current_mode & 0o0777;
            if mode != 0
                && let Err(error) = crate::fs_meta::apply_mode(&ctx.final_dest, mode)
            {
                tracing::debug!(
                    error = %error,
                    "failed to set permissions on {}",
                    ctx.final_dest.display()
                );
            }
            let _ = tokio::fs::remove_file(&ctx.meta).await;
        }
        Ok(())
    }

    /// Remove the in-progress (truncated) file, if any. Files that already
    /// received EndFile are complete and are kept.
    async fn cleanup_incomplete(&mut self) {
        let _ = self.close_current_file().await;
        if let Some(path) = self.incomplete_path.take() {
            let _ = tokio::fs::remove_file(&path).await;
        }
    }

    async fn apply(&mut self, frame: CopyFrame) -> Result<()> {
        match frame {
            CopyFrame::BeginFile {
                relative_path,
                mode,
                size,
                mtime,
                start_offset,
            } => {
                // Ensure any previous file handle is closed before opening next.
                self.close_current_file().await?;

                let (path, file, baseline) = if let Some(ctx) = self.resume.clone() {
                    // Resume mode: verify destination safety and parent dirs
                    // before writing to `.part`.
                    self.ensure_safe_download_path(&ctx.final_dest).await?;
                    self.ensure_safe_download_path(&ctx.part).await?;
                    if let Some(parent) = ctx.part.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                    let path = ctx.part.clone();
                    let file = if start_offset > 0 {
                        anyhow::ensure!(
                            start_offset == ctx.expected_offset,
                            "daemon resumed at byte {start_offset} but local partial holds {}",
                            ctx.expected_offset
                        );
                        tokio::fs::OpenOptions::new()
                            .append(true)
                            .create(true)
                            .open(&path)
                            .await
                            .with_context(|| format!("failed to append {}", path.display()))?
                    } else {
                        tokio::fs::File::create(&path)
                            .await
                            .with_context(|| format!("failed to create {}", path.display()))?
                    };
                    (path, file, start_offset)
                } else {
                    let path = self.destination_for_file(&relative_path).await?;
                    self.ensure_safe_download_path(&path).await?;
                    if let Some(parent) = path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                    let file = tokio::fs::File::create(&path)
                        .await
                        .with_context(|| format!("failed to create {}", path.display()))?;
                    (path, file, 0)
                };
                let mode_bits = mode & 0o0777;
                if mode_bits != 0
                    && self.resume.is_none()
                    && let Err(error) = crate::fs_meta::apply_mode(&path, mode_bits)
                {
                    // Non-fatal: copy fidelity on Windows targets is best-effort.
                    tracing::debug!(
                        error = %error,
                        "failed to set permissions on {}",
                        path.display()
                    );
                }
                self.progress.begin_file(
                    download_progress_name(&path, &relative_path),
                    size,
                    baseline,
                );
                self.applied = baseline;
                self.current_size = size;
                self.current_mtime = mtime;
                self.current_mode = mode;
                self.current_relative_path = relative_path;
                self.current_file = Some(file);
                self.incomplete_path = Some(path);
            }
            CopyFrame::FileData { data } => {
                let file = self
                    .current_file
                    .as_mut()
                    .ok_or_else(|| anyhow!("copy stream sent file data before BeginFile"))?;
                file.write_all(&data).await?;
                self.applied += data.len() as u64;
                self.progress.add_bytes(data.len());
            }
            CopyFrame::EndFile => {
                self.close_current_file().await?;
                self.incomplete_path = None;
                self.progress.finish_file();
            }
            CopyFrame::BeginDirectory {
                relative_path,
                mode,
                ..
            } => {
                if !self.recursive {
                    bail!("remote source is a directory; use -r to copy directories");
                }
                let root = self.download_root().await?;
                let path = join_relative_path(&root, &relative_path)?;
                self.ensure_safe_download_path(&path).await?;
                tokio::fs::create_dir_all(&path)
                    .await
                    .with_context(|| format!("failed to create directory {}", path.display()))?;
                let mode = mode & 0o0777;
                if mode != 0
                    && let Err(error) = crate::fs_meta::apply_mode(&path, mode)
                {
                    tracing::debug!(
                        error = %error,
                        "failed to set permissions on {}",
                        path.display()
                    );
                }
            }
            CopyFrame::Symlink {
                relative_path,
                target,
            } => {
                let path = if self.recursive {
                    let root = self.download_root().await?;
                    join_relative_path(&root, &relative_path)?
                } else {
                    self.destination_for_single_entry(&relative_path).await?
                };
                self.ensure_safe_download_path(&path).await?;
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    tokio::fs::create_dir_all(parent).await?;
                }
                let _ = crate::fs_meta::remove_existing_link_or_file(&path);
                crate::fs_meta::create_symlink(Path::new(&target), &path)
                    .with_context(|| format!("failed to create symlink {}", path.display()))?;
            }
            CopyFrame::EndOfStream => {
                self.close_current_file().await?;
                self.progress.finish_file();
            }
        }
        Ok(())
    }

    async fn destination_for_file(&mut self, relative_path: &str) -> Result<PathBuf> {
        if self.recursive {
            let root = self.download_root().await?;
            join_relative_path(&root, relative_path)
        } else {
            self.destination_for_single_entry(relative_path).await
        }
    }

    async fn destination_for_single_entry(&self, relative_path: &str) -> Result<PathBuf> {
        if path_is_existing_dir(&self.dest).await? {
            let name = copy_entry_name(relative_path, &self.source_name, "download");
            Ok(self.dest.join(name))
        } else {
            Ok(self.dest.clone())
        }
    }

    async fn ensure_safe_download_path(&self, path: &Path) -> Result<()> {
        #[cfg(windows)]
        if let Some(s) = path.to_str() {
            crate::filepath::validate_windows_materializable_path(s)?;
        }
        let root = if self.recursive {
            self.root
                .as_ref()
                .cloned()
                .unwrap_or_else(|| self.dest.clone())
        } else {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        };
        ensure_no_symlink_escape(&root, path).await
    }

    async fn download_root(&mut self) -> Result<PathBuf> {
        if let Some(root) = &self.root {
            return Ok(root.clone());
        }
        let root = if path_is_existing_dir(&self.dest).await? {
            self.dest
                .join(non_empty_name(&self.source_name, "download"))
        } else {
            self.dest.clone()
        };
        self.root = Some(root.clone());
        Ok(root)
    }
}

fn download_progress_name(path: &Path, relative_path: &str) -> String {
    if !relative_path.is_empty() {
        return relative_path.to_string();
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("download")
        .to_string()
}

/// Canonicalize `path` if it exists, or canonicalize its deepest existing
/// ancestor and re-attach the non-existing tail.
///
/// This allows user-chosen destination parent directories that live under
/// OS-level symlinks (such as `/tmp -> /private/tmp` and `/var -> /private/var`
/// on macOS) while still strictly rejecting any symlink traversal *inside* the
/// download destination root.
async fn canonicalize_existing_prefix(path: &Path) -> Result<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
            break;
        };
        tail.push(name);
        if !existing.pop() {
            break;
        }
    }
    let mut resolved = if existing.as_os_str().is_empty() {
        PathBuf::new()
    } else if existing.exists() {
        tokio::fs::canonicalize(&existing)
            .await
            .with_context(|| format!("failed to canonicalize {}", existing.display()))?
    } else {
        existing
    };
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

async fn ensure_no_symlink_escape(root: &Path, path: &Path) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to get current directory")?;
    let root_abs = if root.is_absolute() {
        root.to_path_buf()
    } else {
        cwd.join(root)
    };
    let path_abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    anyhow::ensure!(
        path_abs.starts_with(&root_abs),
        "download path escapes destination root: {}",
        path.display()
    );

    let relative = path_abs
        .strip_prefix(&root_abs)
        .context("failed to compute relative download path")?;

    // Canonicalize the user-chosen root (so macOS `/tmp -> /private/tmp` is
    // permitted), then reject any `..` or symlink traversal inside `relative`.
    let canonical_root = canonicalize_existing_prefix(&root_abs).await?;
    let mut current = canonical_root;
    for component in relative.components() {
        match component {
            std::path::Component::ParentDir => {
                bail!("download path must not contain `..`: {}", path.display());
            }
            std::path::Component::CurDir => continue,
            other => current.push(other.as_os_str()),
        }
        match tokio::fs::symlink_metadata(&current).await {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("download path traverses symlink: {}", current.display());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

struct CopyCliPlan {
    target: String,
    spec: CopySpec,
    local_path: String,
}

fn parse_copy_operands(recursive: bool, source: &str, dest: &str) -> Result<CopyCliPlan> {
    let src_remote = parse_remote_spec(source);
    let dst_remote = parse_remote_spec(dest);
    match (src_remote, dst_remote) {
        (Some((target, remote_path)), None) => Ok(CopyCliPlan {
            target,
            spec: CopySpec {
                direction: CopyDirection::Download,
                remote_path: remote_path.clone(),
                recursive,
                source_name: remote_source_name(&remote_path),
                upload_rx: None,
                download_tx: None,
                resume: Vec::new(),
            },
            local_path: expand_config_path(dest)?,
        }),
        (None, Some((target, remote_path))) => {
            let local_path = expand_config_path(source)?;
            Ok(CopyCliPlan {
                target,
                spec: CopySpec {
                    direction: CopyDirection::Upload,
                    remote_path,
                    recursive,
                    source_name: local_basename(Path::new(&local_path))?,
                    upload_rx: None,
                    download_tx: None,
                    resume: Vec::new(),
                },
                local_path,
            })
        }
        (Some(_), Some(_)) => bail!("copy supports exactly one remote operand"),
        (None, None) => bail!("copy requires one remote operand like host:/path"),
    }
}

fn remote_source_name(remote_path: &str) -> String {
    NormalizedPath::from_str(remote_path)
        .basename()
        .filter(|name| !name.is_empty())
        .unwrap_or("download")
        .to_string()
}

fn parse_remote_spec(value: &str) -> Option<(String, String)> {
    // Delegate to the unified filepath library. It handles `host:/p`,
    // `gw:host:/p` (multi-hop), `user@host:C:\...`, local `C:\…` rejection,
    // and remote Windows targets.
    let spec = crate::filepath::spec::parse_remote(value)?;
    Some((spec.target, spec.path.to_string_normalized()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn download_sidecar_rejects_stale_or_mismatched_state() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("file.bin");
        let (part, meta) = download_part_paths(&dest);

        // No sidecar at all.
        assert!(read_download_sidecar(&dest, "t1", "/r/p").await.is_none());

        // Sidecar for a different transfer target.
        let sidecar = DownloadSidecar {
            target: "other".into(),
            remote_path: "/r/p".into(),
            relative_path: "p".into(),
            offset: 10,
            size: 100,
            mtime: 5,
        };
        tokio::fs::write(&meta, serde_json::to_string(&sidecar).unwrap())
            .await
            .unwrap();
        assert!(read_download_sidecar(&dest, "t1", "/r/p").await.is_none());

        // Matching sidecar but the .part length disagrees with the offset.
        let sidecar = DownloadSidecar {
            target: "t1".into(),
            remote_path: "/r/p".into(),
            relative_path: "p".into(),
            offset: 10,
            size: 100,
            mtime: 5,
        };
        tokio::fs::write(&meta, serde_json::to_string(&sidecar).unwrap())
            .await
            .unwrap();
        tokio::fs::write(&part, b"short").await.unwrap();
        assert!(read_download_sidecar(&dest, "t1", "/r/p").await.is_none());

        // Valid: part holds exactly `offset` bytes.
        tokio::fs::write(&part, vec![0u8; 10]).await.unwrap();
        let (loaded, _, _) = read_download_sidecar(&dest, "t1", "/r/p")
            .await
            .expect("valid sidecar");
        assert_eq!(loaded.offset, 10);
        assert_eq!(loaded.relative_path, "p");
    }

    #[tokio::test]
    async fn ensure_no_symlink_escape_allows_symlinked_parent_root_but_blocks_interior_symlink() {
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let real_dir = dir.path().join("real");
            std::fs::create_dir(&real_dir).unwrap();
            let symlink_root = dir.path().join("tmp-link");
            std::os::unix::fs::symlink(&real_dir, &symlink_root).unwrap();

            // Downloading into a symlinked parent dir (like macOS `/tmp -> /private/tmp`)
            // MUST succeed.
            let safe_target = symlink_root.join("hosts");
            assert!(
                ensure_no_symlink_escape(&symlink_root, &safe_target)
                    .await
                    .is_ok()
            );

            // Downloading through a symlink *inside* the destination root MUST fail.
            let outside = dir.path().join("outside");
            std::fs::create_dir(&outside).unwrap();
            let interior_link = real_dir.join("escape");
            std::os::unix::fs::symlink(&outside, &interior_link).unwrap();
            let evil_target = symlink_root.join("escape").join("pwned");
            assert!(
                ensure_no_symlink_escape(&symlink_root, &evil_target)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn prefix_sha256_covers_exactly_upto_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.bin");
        let path_str = path.to_str().unwrap().to_string();
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&path, &data).await.unwrap();
        use sha2::{Digest, Sha256};
        let expect = |n: usize| -> String {
            Sha256::digest(&data[..n])
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        assert_eq!(prefix_sha256(&path_str, 5000).await.unwrap(), expect(5000));
        assert_eq!(prefix_sha256(&path_str, 1234).await.unwrap(), expect(1234));
        assert_eq!(prefix_sha256(&path_str, 1).await.unwrap(), expect(1));
        assert!(prefix_sha256(&path_str, 5001).await.is_none());
    }

    #[test]
    fn remote_source_name_handles_windows_drive_roots() {
        assert_eq!(remote_source_name("C:/"), "download");
        assert_eq!(remote_source_name("/C:/"), "download");
        assert_eq!(remote_source_name(r"C:\"), "download");
        assert_eq!(remote_source_name("C:/Users/grayd/test.txt"), "test.txt");
        assert_eq!(remote_source_name("/tmp/foo.bin"), "foo.bin");
    }

    #[test]
    fn parse_remote_spec_supports_xhod_qualified_targets() {
        assert_eq!(
            parse_remote_spec("remote-xhod:host1:/tmp/x"),
            Some(("remote-xhod:host1".to_string(), "/tmp/x".to_string()))
        );
    }

    #[test]
    fn parse_remote_spec_keeps_single_hop_behavior() {
        assert_eq!(
            parse_remote_spec("host1:/tmp/x"),
            Some(("host1".to_string(), "/tmp/x".to_string()))
        );
    }

    #[test]
    fn parse_remote_spec_rejects_windows_drive_paths() {
        assert_eq!(parse_remote_spec(r"C:\Users\me\file.txt"), None);
        assert_eq!(parse_remote_spec("C:/Users/me/file.txt"), None);
        assert_eq!(parse_remote_spec(r"D:\tmp\dir"), None);
    }

    #[test]
    fn parse_remote_spec_supports_remote_windows_path() {
        assert_eq!(
            parse_remote_spec(r"win-srv:C:\Users\x"),
            Some(("win-srv".to_string(), "C:/Users/x".to_string()))
        );
        assert_eq!(
            parse_remote_spec(r"grayd@192.168.5.127:C:\Users\grayd\test.txt"),
            Some((
                "grayd@192.168.5.127".to_string(),
                "C:/Users/grayd/test.txt".to_string()
            ))
        );
    }
}
