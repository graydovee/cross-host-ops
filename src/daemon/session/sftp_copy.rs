// Copy (`xho cp`) over a `TargetSession`'s sftp subsystem.
//
// The session's sftp subsystem is exposed as an `AsyncRead + AsyncWrite` via a
// duplex bridge, and a `russh_sftp` client runs over it. This unifies copy for
// direct (real sftp), local (spawned sftp-server), and tunnel (sftp forwarded
// over OpenSession) targets, including Win32-OpenSSH targets (`/C:/...` SFTP
// drive paths, `~` expansion via `canonicalize(".")`, best-effort metadata,
// and clear Windows rename-error reporting).

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use russh_sftp::client::SftpSession;
use russh_sftp::client::fs::Metadata as SftpMetadata;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::filepath::{NormalizedPath, copy_entry_name};
use crate::types::{CopyDirection, CopyFrame, CopySpec};

use super::TargetSession;

const SFTP_INIT_TIMEOUT: Duration = Duration::from_secs(30);
const SFTP_UPLOAD_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Open an SFTP client over a `TargetSession`'s sftp subsystem.
pub(crate) async fn open_sftp(sess: Box<dyn TargetSession>) -> Result<SftpSession> {
    let (writer, mut stream) = sess.split();
    writer.subsystem("sftp").await?;
    let (client, server) = tokio::io::duplex(64 * 1024);
    // The upload direction runs as its own task: a parked `write_stdin`
    // (remote sftp-server stopped reading) must not stall the download
    // direction above it.
    tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(server);
        let mut upload = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) => {
                        let _ = writer.eof().await;
                        break;
                    }
                    Ok(n) => {
                        if writer.write_stdin(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        while let Some(ev) = stream.next().await {
            match ev {
                super::SessionEvent::Stdout(d) => {
                    if wr.write_all(&d).await.is_err() {
                        break;
                    }
                }
                super::SessionEvent::Stderr(d) => {
                    tracing::debug!(bytes = d.len(), "discarding stderr from SFTP transport");
                }
                super::SessionEvent::HostKeyRejected { message } => {
                    tracing::warn!(message = %message, "SFTP transport rejected host key");
                    let _ = wr.shutdown().await;
                    break;
                }
                super::SessionEvent::ExitStatus(_)
                | super::SessionEvent::ExitSignal(_)
                | super::SessionEvent::Eof => {
                    let _ = wr.shutdown().await;
                    break;
                }
            }
        }
        // Drop the write half first so `SftpSession` observes EOF immediately,
        // then give the upload task a brief grace period to send SSH EOF
        // before aborting it so a stalled transport cannot leak the task.
        drop(wr);
        if tokio::time::timeout(SFTP_UPLOAD_SHUTDOWN_TIMEOUT, &mut upload)
            .await
            .is_err()
        {
            upload.abort();
        }
    });
    tokio::time::timeout(SFTP_INIT_TIMEOUT, SftpSession::new(client))
        .await
        .map_err(|_| anyhow!("timed out initializing SFTP session"))?
        .context("sftp init")
}

/// Run a copy (upload or download) over an already-open SFTP session.
/// Consumes the frame channels from `spec`; on failure the download frame
/// sender is restored so a transport retry can stream into the same relay.
pub(crate) async fn run(sftp: &SftpSession, spec: &mut CopySpec) -> Result<()> {
    match spec.direction {
        CopyDirection::Upload => upload(sftp, spec).await,
        CopyDirection::Download => download(sftp, spec).await,
    }
}

/// Resolve a remote path string into a [`NormalizedPath`], expanding a leading
/// `~`, `~/`, or `~\` via `sftp.canonicalize(".")`.
async fn resolve_remote_root(sftp: &SftpSession, raw: &str) -> Result<NormalizedPath> {
    if raw == "~" || raw.starts_with("~/") || raw.starts_with("~\\") {
        let home = sftp
            .canonicalize(".")
            .await
            .context("failed to resolve remote home directory for '~'")?;
        let base = NormalizedPath::from_str(&home);
        if raw == "~" {
            return Ok(base);
        }
        let suffix = &raw[2..];
        if suffix.is_empty() {
            return Ok(base);
        }
        return Ok(base.join(suffix));
    }
    Ok(NormalizedPath::from_str(raw))
}

/// Apply POSIX permission bits and mtime to a remote file best-effort.
///
/// Win32-OpenSSH accepts `mtime`/`atime` but may reject POSIX permission bits
/// when set together; if a combined `set_metadata` call fails, fall back to
/// setting timestamps alone.
async fn apply_remote_metadata(sftp: &SftpSession, path: &str, mode: u32, mtime: i64) {
    let perm = mode & 0o7777;
    let has_perm = perm != 0;
    let mtime_u32 = (mtime > 0).then(|| u32::try_from(mtime).ok()).flatten();

    if !has_perm && mtime_u32.is_none() {
        return;
    }

    let mut attrs = SftpMetadata::empty();
    if has_perm {
        attrs.permissions = Some(perm);
    }
    if let Some(ts) = mtime_u32 {
        attrs.atime = Some(ts);
        attrs.mtime = Some(ts);
    }

    if let Err(err) = sftp.set_metadata(path, attrs).await {
        tracing::debug!(
            path = %path,
            error = %err,
            "failed to apply combined SFTP metadata"
        );
        if has_perm && mtime_u32.is_some() {
            let mut ts_only = SftpMetadata::empty();
            ts_only.atime = mtime_u32;
            ts_only.mtime = mtime_u32;
            if let Err(ts_err) = sftp.set_metadata(path, ts_only).await {
                tracing::debug!(
                    path = %path,
                    error = %ts_err,
                    "failed to apply SFTP mtime fallback"
                );
            }
        }
    }
}

struct ActiveUpload {
    file: russh_sftp::client::fs::File,
    dest: String,
    tmp: String,
    expected_write: u64,
    written: u64,
    mode: u32,
    mtime: i64,
}

async fn upload(sftp: &SftpSession, spec: &mut CopySpec) -> Result<()> {
    let remote_root = resolve_remote_root(sftp, &spec.remote_path).await?;
    let remote_root_is_dir = remote_path_is_dir(sftp, &remote_root).await;
    let mut upload_rx = spec
        .upload_rx
        .take()
        .ok_or_else(|| anyhow!("upload copy frame stream missing"))?;
    let mut current: Option<ActiveUpload> = None;

    while let Some(frame) = upload_rx.recv().await {
        match frame {
            CopyFrame::BeginFile {
                relative_path,
                mode,
                size,
                mtime,
                start_offset,
            } => {
                if current.is_some() {
                    bail!("copy stream began a new file before ending the previous file");
                }
                let remote_path = if spec.recursive {
                    remote_root.clone().join(&relative_path)
                } else if remote_root_is_dir {
                    remote_root.clone().join(&copy_entry_name(
                        &relative_path,
                        &spec.source_name,
                        "copy",
                    ))
                } else {
                    remote_root.clone()
                };
                if let Some(parent) = remote_path.parent() {
                    create_remote_dirs(sftp, &parent).await?;
                }
                let dest = remote_path.to_sftp_path();
                let tmp = format!("{}.xho_tmp", dest);
                // Resume offset comes from the frame (the client verified
                // the partial against its source prefix via the ack
                // handshake); cross-check the partial still has exactly that
                // many bytes before appending, else transfer fresh.
                let mut skip = start_offset.min(size);
                if skip > 0 {
                    match sftp.metadata(&tmp).await {
                        Ok(meta) if meta.len() == skip => {}
                        _ => skip = 0,
                    }
                }
                let file = if skip > 0 {
                    use tokio::io::AsyncSeekExt;
                    let mut file = sftp
                        .open_with_flags(
                            &tmp,
                            russh_sftp::protocol::OpenFlags::CREATE
                                | russh_sftp::protocol::OpenFlags::WRITE,
                        )
                        .await
                        .with_context(|| format!("failed to open remote partial {tmp}"))?;
                    file.seek(std::io::SeekFrom::Start(skip))
                        .await
                        .with_context(|| format!("failed to seek remote partial {tmp}"))?;
                    file
                } else {
                    sftp.create(&tmp)
                        .await
                        .with_context(|| format!("failed to create remote {tmp}"))?
                };
                current = Some(ActiveUpload {
                    file,
                    dest,
                    tmp,
                    expected_write: size.saturating_sub(skip),
                    written: 0,
                    mode,
                    mtime,
                });
            }
            CopyFrame::FileData { data } => {
                let active = current
                    .as_mut()
                    .ok_or_else(|| anyhow!("copy stream sent file data before BeginFile"))?;
                active.file.write_all(&data).await?;
                active.written += data.len() as u64;
            }
            CopyFrame::EndFile => {
                let mut active = current
                    .take()
                    .ok_or_else(|| anyhow!("copy stream sent EndFile before BeginFile"))?;
                active.file.shutdown().await?;
                if active.written != active.expected_write {
                    bail!(
                        "upload size mismatch for {}: expected {} bytes, wrote {}",
                        active.dest,
                        active.expected_write,
                        active.written
                    );
                }
                apply_remote_metadata(sftp, &active.tmp, active.mode, active.mtime).await;

                // SFTP v3 rename does not overwrite an existing destination:
                // remove any stale destination first, preserving non-NotFound
                // errors (e.g. Windows locked/read-only file) if rename then
                // fails.
                let remove_err = sftp.remove_file(&active.dest).await.err();
                if let Err(rename_err) = sftp.rename(&active.tmp, &active.dest).await {
                    if let Some(rm_err) = remove_err {
                        let rm_msg = rm_err.to_string().to_ascii_lowercase();
                        let is_missing =
                            rm_msg.contains("no such file") || rm_msg.contains("not found");
                        if !is_missing {
                            return Err(rename_err).with_context(|| {
                                format!(
                                    "failed to publish remote {} (removing existing destination failed: {})",
                                    active.dest, rm_err
                                )
                            });
                        }
                    }
                    return Err(rename_err)
                        .with_context(|| format!("failed to publish remote {}", active.dest));
                }
            }
            CopyFrame::BeginDirectory { relative_path, .. } => {
                if !spec.recursive {
                    bail!("remote directory frame requires recursive copy");
                }
                let remote_path = remote_root.clone().join(&relative_path);
                create_remote_dirs(sftp, &remote_path).await?;
            }
            CopyFrame::Symlink {
                relative_path,
                target,
            } => {
                let remote_path = if spec.recursive {
                    remote_root.clone().join(&relative_path)
                } else if remote_root_is_dir {
                    remote_root.clone().join(&copy_entry_name(
                        &relative_path,
                        &spec.source_name,
                        "copy",
                    ))
                } else {
                    remote_root.clone()
                };
                if let Some(parent) = remote_path.parent() {
                    create_remote_dirs(sftp, &parent).await?;
                }
                let link_path = remote_path.to_sftp_path();
                let _ = sftp.remove_file(&link_path).await;
                sftp.symlink(&link_path, target)
                    .await
                    .with_context(|| format!("failed to create remote symlink {link_path}"))?;
            }
            CopyFrame::EndOfStream => break,
        }
    }
    if current.is_some() {
        bail!("copy stream ended before EndFile");
    }
    Ok(())
}

async fn download(sftp: &SftpSession, spec: &mut CopySpec) -> Result<()> {
    let remote = resolve_remote_root(sftp, &spec.remote_path).await?;
    let remote_str = remote.to_sftp_path();
    let metadata = sftp
        .symlink_metadata(remote_str.clone())
        .await
        .with_context(|| format!("failed to stat remote path {remote_str}"))?;
    let download_tx = spec
        .download_tx
        .take()
        .ok_or_else(|| anyhow!("download copy frame stream missing"))?;
    let result = download_inner(sftp, spec, &remote, &metadata, &download_tx).await;
    if result.is_err() {
        // Restore the sender so a gateway retry reuses the same relay.
        spec.download_tx = Some(download_tx);
    }
    result
}

async fn download_inner(
    sftp: &SftpSession,
    spec: &mut CopySpec,
    remote: &NormalizedPath,
    metadata: &SftpMetadata,
    tx: &mpsc::Sender<CopyFrame>,
) -> Result<()> {
    if metadata.is_dir() {
        if !spec.recursive {
            bail!("copying a remote directory requires -r");
        }
        send_remote_dir_frames(sftp, remote, &NormalizedPath::from_str(""), metadata, tx).await?;
    } else {
        let relative_path = copy_entry_name("", &spec.source_name, "copy");
        // Resume hint honored only when the remote source is unchanged.
        let start = spec
            .resume
            .iter()
            .find(|e| e.relative_path == relative_path)
            .filter(|e| {
                e.size == metadata.len()
                    && e.mtime == metadata.mtime.map(i64::from).unwrap_or(0)
                    && e.offset > 0
                    && e.offset <= metadata.len()
            })
            .map(|e| e.offset)
            .unwrap_or(0);
        send_remote_entry_frame(
            sftp,
            remote,
            &NormalizedPath::from_str(&relative_path),
            metadata,
            tx,
            start,
        )
        .await?;
    }
    tx.send(CopyFrame::EndOfStream)
        .await
        .map_err(|_| anyhow!("download copy frame stream closed"))?;
    Ok(())
}

/// Report remote partial-upload state (`<dest>.xho_tmp`) for the CLI's
/// resume decision: the partial's size and FULL sha256 (streamed through
/// the hasher — the bytes are read once and never buffered whole). The
/// client compares against its own source prefix and chooses the offset it
/// streams from. Single-file uploads only in v1.
pub(crate) async fn probe_upload_resume(
    sftp: &SftpSession,
    spec: &mut CopySpec,
) -> Vec<crate::types::ResumeEntry> {
    // Same dest semantics as the upload itself: a directory root means the
    // file (and its `.xho_tmp` partial) live INSIDE under the SOURCE name
    // (idempotent: the resolved path is a file, so re-resolution during the
    // copy after the probe is a no-op).
    let mut remote_root = resolve_remote_root(sftp, &spec.remote_path)
        .await
        .unwrap_or_else(|_| NormalizedPath::from_str(&spec.remote_path));
    if !spec.recursive && remote_path_is_dir(sftp, &remote_root).await {
        let name = copy_entry_name("", &spec.source_name, "upload");
        remote_root = remote_root.join(&name);
        spec.remote_path = remote_root.to_string_normalized();
    }
    let tmp_path = format!("{}.xho_tmp", remote_root.to_sftp_path());
    let mut out = Vec::with_capacity(spec.resume.len());
    for entry in &spec.resume {
        let mut effective = entry.clone();
        effective.offset = 0;
        effective.partial_sha256 = String::new();
        if !spec.recursive
            && let Ok(meta) = sftp.metadata(&tmp_path).await
        {
            let tmp_size = meta.len();
            if tmp_size > 0
                && tmp_size <= entry.size
                && let Ok(mut file) = sftp.open(&tmp_path).await
            {
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                let mut buf = vec![0u8; 64 * 1024];
                let mut read = 0u64;
                loop {
                    match file.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            read += n as u64;
                        }
                        Err(_) => {
                            read = u64::MAX;
                            break;
                        }
                    }
                }
                if read == tmp_size {
                    effective.offset = tmp_size;
                    effective.partial_sha256 = hasher
                        .finalize()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                }
            }
        }
        out.push(effective);
    }
    out
}

async fn remote_path_is_dir(sftp: &SftpSession, remote_path: &NormalizedPath) -> bool {
    sftp.metadata(remote_path.to_sftp_path())
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false)
}

/// Return ancestor directory paths in shortest-first SFTP wire order, stopping
/// before POSIX `/`, Windows drive roots (`C:/`), and UNC share roots
/// (`//server/share`).
fn ancestor_sftp_dirs(remote_path: &NormalizedPath) -> Vec<String> {
    let mut ancestors: Vec<NormalizedPath> = Vec::new();
    let mut cur = Some(remote_path.clone());
    while let Some(p) = cur {
        if p.is_drive_root() || (p.segment_count() == 0 && !p.is_absolute()) {
            break;
        }
        if p.segment_count() == 0 {
            break;
        }
        ancestors.push(p.clone());
        cur = p.parent();
    }
    ancestors.reverse();
    ancestors
        .into_iter()
        .filter(|p| !p.is_drive_root())
        .map(|p| p.to_sftp_path())
        .filter(|s| !s.is_empty() && s != "/")
        .collect()
}

async fn create_remote_dirs(sftp: &SftpSession, remote_path: &NormalizedPath) -> Result<()> {
    for path_str in ancestor_sftp_dirs(remote_path) {
        if !sftp.try_exists(path_str.clone()).await? {
            sftp.create_dir(path_str.clone())
                .await
                .with_context(|| format!("failed to create remote dir {path_str}"))?;
        }
    }
    Ok(())
}

async fn send_remote_dir_frames(
    sftp: &SftpSession,
    remote_root: &NormalizedPath,
    relative_root: &NormalizedPath,
    metadata: &SftpMetadata,
    tx: &mpsc::Sender<CopyFrame>,
) -> Result<()> {
    tx.send(CopyFrame::BeginDirectory {
        relative_path: relative_root.to_string_normalized(),
        mode: metadata.permissions.unwrap_or(0),
        mtime: metadata.mtime.map(i64::from).unwrap_or(0),
    })
    .await
    .map_err(|_| anyhow!("download copy frame stream closed"))?;

    let remote_sftp = remote_root.to_sftp_path();
    let entries = sftp
        .read_dir(remote_sftp.clone())
        .await
        .with_context(|| format!("failed to read remote dir {remote_sftp}"))?;
    for entry in entries {
        let file_name = entry.file_name();
        if file_name == "." || file_name == ".." {
            continue;
        }
        let remote_path = remote_root.clone().join(&file_name);
        let relative_path = relative_root.clone().join(&file_name);
        let entry_meta = entry.metadata();
        send_remote_entry_frame(sftp, &remote_path, &relative_path, &entry_meta, tx, 0).await?;
    }
    Ok(())
}

async fn send_remote_entry_frame(
    sftp: &SftpSession,
    remote_path: &NormalizedPath,
    relative_path: &NormalizedPath,
    metadata: &SftpMetadata,
    tx: &mpsc::Sender<CopyFrame>,
    start_offset: u64,
) -> Result<()> {
    if metadata.is_dir() {
        return Box::pin(send_remote_dir_frames(
            sftp,
            remote_path,
            relative_path,
            metadata,
            tx,
        ))
        .await;
    }
    let remote_sftp = remote_path.to_sftp_path();
    if metadata.is_symlink() {
        let target = sftp
            .read_link(remote_sftp.clone())
            .await
            .with_context(|| format!("failed to read remote symlink {remote_sftp}"))?;
        tx.send(CopyFrame::Symlink {
            relative_path: relative_path.to_string_normalized(),
            target,
        })
        .await
        .map_err(|_| anyhow!("download copy frame stream closed"))?;
        return Ok(());
    }
    if !metadata.is_regular() {
        bail!("unsupported remote file type for copy: {remote_sftp}");
    }

    tx.send(CopyFrame::BeginFile {
        relative_path: relative_path.to_string_normalized(),
        mode: metadata.permissions.unwrap_or(0),
        size: metadata.len(),
        mtime: metadata.mtime.map(i64::from).unwrap_or(0),
        start_offset,
    })
    .await
    .map_err(|_| anyhow!("download copy frame stream closed"))?;

    let mut file = sftp
        .open(remote_sftp.clone())
        .await
        .with_context(|| format!("failed to open remote {remote_sftp}"))?;
    if start_offset > 0 {
        use tokio::io::AsyncSeekExt;
        file.seek(std::io::SeekFrom::Start(start_offset))
            .await
            .with_context(|| format!("failed to seek remote {remote_sftp}"))?;
    }
    const CHUNK_SIZE: usize = 64 * 1024;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        tx.send(CopyFrame::FileData {
            data: buf[..n].to_vec(),
        })
        .await
        .map_err(|_| anyhow!("download copy frame stream closed"))?;
    }
    tx.send(CopyFrame::EndFile)
        .await
        .map_err(|_| anyhow!("download copy frame stream closed"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_sftp_dirs_stops_before_windows_drive_unc_and_posix_roots() {
        let win = NormalizedPath::from_str(r"C:\Users\grayd\sub");
        assert_eq!(
            ancestor_sftp_dirs(&win),
            vec!["/C:/Users", "/C:/Users/grayd", "/C:/Users/grayd/sub"]
        );

        let win_root = NormalizedPath::from_str("C:/");
        assert!(ancestor_sftp_dirs(&win_root).is_empty());

        let win_sftp = NormalizedPath::from_str("/C:/Users/grayd");
        assert_eq!(
            ancestor_sftp_dirs(&win_sftp),
            vec!["/C:/Users", "/C:/Users/grayd"]
        );

        let unc = NormalizedPath::from_str(r"\\filesrv\share\a\b");
        assert_eq!(
            ancestor_sftp_dirs(&unc),
            vec!["//filesrv/share/a", "//filesrv/share/a/b"]
        );

        let posix = NormalizedPath::from_str("/var/log/xho");
        assert_eq!(
            ancestor_sftp_dirs(&posix),
            vec!["/var", "/var/log", "/var/log/xho"]
        );

        let rel = NormalizedPath::from_str("dir/sub");
        assert_eq!(ancestor_sftp_dirs(&rel), vec!["dir", "dir/sub"]);
    }
}
