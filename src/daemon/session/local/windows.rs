// Windows backend for `LocalSession`.
//
// ConPTY sessions use overlapped named pipes (`tokio::net::windows::named_pipe`)
// for true IOCP async I/O (zero blocking-pool threads parked on reads/writes).
// Every spawned child — ConPTY, pipe, and `sftp-server.exe` — is attached to a
// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so
// closing or terminating the session reliably kills the entire process tree.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, ResumeThread, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::super::SessionEvent;
use super::{
    SpawnedBackend, StdinOp, build_win32_command_line, build_win32_env_block,
    drain_or_abort_readers,
};

/// Owned wrapper around a Windows Job Object handle with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    fn new_kill_on_close() -> Result<Self> {
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return Err(anyhow::anyhow!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(raw as *mut _) };
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                handle.as_raw_handle() as HANDLE,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) != 0
        };
        if !ok {
            return Err(anyhow::anyhow!(
                "SetInformationJobObject failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { handle })
    }

    fn assign(&self, process_handle: HANDLE) -> Result<()> {
        let ok = unsafe {
            AssignProcessToJobObject(self.handle.as_raw_handle() as HANDLE, process_handle) != 0
        };
        if !ok {
            return Err(anyhow::anyhow!(
                "AssignProcessToJobObject failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn terminate(&self) {
        unsafe {
            let _ = TerminateJobObject(self.handle.as_raw_handle() as HANDLE, 1);
        }
    }
}

/// Owned wrapper around an `HPCON` pseudoconsole handle.
struct PseudoConsole {
    hpc: HPCON,
}

// SAFETY: `HPCON` is an opaque OS handle accessed only from the owning control
// struct or moved to a `spawn_blocking` close task.
unsafe impl Send for PseudoConsole {}
unsafe impl Sync for PseudoConsole {}

impl PseudoConsole {
    fn resize(&self, cols: u32, rows: u32) {
        let c = if cols == 0 { 80 } else { cols.min(32767) } as i16;
        let r = if rows == 0 { 24 } else { rows.min(32767) } as i16;
        let size = COORD { X: c, Y: r };
        unsafe {
            ResizePseudoConsole(self.hpc, size);
        }
    }

    fn into_raw(self) -> HPCON {
        let hpc = self.hpc;
        std::mem::forget(self);
        hpc
    }
}

impl Drop for PseudoConsole {
    fn drop(&mut self) {
        if self.hpc != 0 {
            let hpc = self.hpc;
            self.hpc = 0;
            unsafe {
                ClosePseudoConsole(hpc);
            }
        }
    }
}

pub(super) enum WriteHandle {
    Pty(NamedPipeServer),
    Pipe(Option<ChildStdin>),
}

pub(super) struct ProcessControl {
    conpty: Option<PseudoConsole>,
    job: Option<JobObject>,
    /// Shared process handle used only as a fallback if job assignment failed
    /// on a pipe/sftp child.
    process: Option<Arc<OwnedHandle>>,
}

impl ProcessControl {
    pub(super) fn resize(&self, cols: u32, rows: u32) {
        if let Some(conpty) = self.conpty.as_ref() {
            conpty.resize(cols, rows);
        }
    }

    pub(super) fn signal(&self, name: &str) {
        match name.to_ascii_uppercase().as_str() {
            // INT on ConPTY is routed in-band as 0x03 in `local/mod.rs`.
            // All other signals terminate the child process tree cleanly.
            _ => self.terminate_tree(),
        }
    }

    fn terminate_tree(&self) {
        if let Some(job) = self.job.as_ref() {
            job.terminate();
        } else if let Some(proc_handle) = self.process.as_ref() {
            unsafe {
                let _ = TerminateProcess(proc_handle.as_raw_handle() as HANDLE, 1);
            }
        }
    }

    pub(super) async fn terminate(
        mut self,
        child_exited: bool,
        child_done_rx: oneshot::Receiver<()>,
    ) {
        if !child_exited {
            self.terminate_tree();
        }
        // Close the Job Object (enforces KILL_ON_JOB_CLOSE).
        self.job.take();
        self.process.take();

        // ClosePseudoConsole can block briefly while flushing internal ConPTY
        // state, so run it off the Tokio async worker thread.
        if let Some(conpty) = self.conpty.take() {
            let hpc = conpty.into_raw();
            let _ = tokio::task::spawn_blocking(move || unsafe {
                ClosePseudoConsole(hpc);
            })
            .await;
        }

        if !child_exited {
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(500), child_done_rx).await;
        }
    }
}

pub(super) fn sftp_server_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        out.push(PathBuf::from(pf).join("OpenSSH").join("sftp-server.exe"));
    }
    if let Some(sr) = std::env::var_os("SystemRoot") {
        out.push(
            PathBuf::from(sr)
                .join("System32")
                .join("OpenSSH")
                .join("sftp-server.exe"),
        );
    }
    out.push(PathBuf::from(r"C:\Program Files\OpenSSH\sftp-server.exe"));
    out.push(PathBuf::from(
        r"C:\Windows\System32\OpenSSH\sftp-server.exe",
    ));
    out
}

pub(super) fn sftp_server_exe_name() -> &'static str {
    "sftp-server.exe"
}

pub(super) async fn spawn(
    pty: &Option<(String, u32, u32)>,
    env: &[(String, String)],
    argv: &[String],
    workdir: Option<&PathBuf>,
    events_tx: &mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
) -> Result<SpawnedBackend> {
    let program = argv
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty argv"))?
        .clone();
    let args = &argv[1..];

    if let Some((term, cols, rows)) = pty {
        spawn_pty(
            term, *cols, *rows, program, args, env, workdir, events_tx, cancel,
        )
        .await
    } else {
        spawn_pipe(program, args, env, workdir, events_tx, cancel).await
    }
}

/// Create a unique overlapped named-pipe server paired with a synchronous
/// Win32 client HANDLE suitable for `CreatePseudoConsole`.
async fn create_conpty_pipe(
    direction: &str,
    server_writes: bool,
) -> Result<(NamedPipeServer, OwnedHandle)> {
    let pipe_name = format!(
        r"\\.\pipe\xho-pty-{}-{}-{}",
        direction,
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .access_inbound(!server_writes)
        .access_outbound(server_writes)
        .create(&pipe_name)?;

    let desired_access = if server_writes {
        GENERIC_READ
    } else {
        GENERIC_WRITE
    };
    let name_w: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let client_raw = unsafe {
        CreateFileW(
            name_w.as_ptr(),
            desired_access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if client_raw == INVALID_HANDLE_VALUE || client_raw.is_null() {
        return Err(anyhow::anyhow!(
            "CreateFileW failed for ConPTY pipe {pipe_name}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let client = unsafe { OwnedHandle::from_raw_handle(client_raw as *mut _) };
    server.connect().await?;
    Ok((server, client))
}

#[allow(clippy::too_many_arguments)]
async fn spawn_pty(
    term: &str,
    cols: u32,
    rows: u32,
    program: String,
    args: &[String],
    env: &[(String, String)],
    workdir: Option<&PathBuf>,
    events_tx: &mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
) -> Result<SpawnedBackend> {
    // 1. Build properly escaped Win32 command line (lpApplicationName = NULL so
    //    PATH lookup works for `cmd.exe`, `powershell.exe`, etc.).
    let cmdline = build_win32_command_line(&program, args);
    let mut cmdline_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();

    // 2. Inherit parent environment, merge overrides + TERM, sort UTF-16
    //    case-insensitively as required by CREATE_UNICODE_ENVIRONMENT.
    let base_env: Vec<(String, String)> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    let mut envblock = build_win32_env_block(base_env, term, env);

    // 3. Create overlapped named pipes for IOCP async I/O.
    let (in_server, in_client) = create_conpty_pipe("in", true).await?;
    let (out_server, out_client) = create_conpty_pipe("out", false).await?;

    // 4. Create the pseudoconsole with dwFlags = 0 (never INHERIT_CURSOR, which
    //    emits a DSR query and stalls before any reader is attached).
    let c = if cols == 0 { 80 } else { cols.min(32767) } as i16;
    let r = if rows == 0 { 24 } else { rows.min(32767) } as i16;
    let size = COORD { X: c, Y: r };
    let mut hpc: HPCON = 0;
    let pc_result = unsafe {
        CreatePseudoConsole(
            size,
            in_client.as_raw_handle() as HANDLE,
            out_client.as_raw_handle() as HANDLE,
            0,
            &mut hpc,
        )
    };
    // ConPTY duplicated/took ownership of the client ends; close our copies now.
    drop(in_client);
    drop(out_client);
    if pc_result != 0 {
        return Err(anyhow::anyhow!(
            "CreatePseudoConsole failed (HRESULT 0x{pc_result:08x}): {}",
            std::io::Error::last_os_error()
        ));
    }
    let conpty = PseudoConsole { hpc };

    // 5. Prepare PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE attribute list.
    let mut needed: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut needed);
    }
    if needed == 0 {
        return Err(anyhow::anyhow!(
            "InitializeProcThreadAttributeList (size) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut attr_buf: Vec<u8> = vec![0u8; needed];
    let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut needed) == 0 } {
        return Err(anyhow::anyhow!(
            "InitializeProcThreadAttributeList failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    struct AttrListGuard(LPPROC_THREAD_ATTRIBUTE_LIST);
    impl Drop for AttrListGuard {
        fn drop(&mut self) {
            unsafe {
                DeleteProcThreadAttributeList(self.0);
            }
        }
    }
    let _attr_guard = AttrListGuard(attr_list);

    if unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            conpty.hpc as *const std::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) == 0
    } {
        return Err(anyhow::anyhow!(
            "UpdateProcThreadAttribute failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // 6. Create the child suspended, assign to a Job Object, then resume so no
    //    grandchild can escape job containment.
    let job = JobObject::new_kill_on_close()?;
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.lpAttributeList = attr_list;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let creation_flags = EXTENDED_STARTUPINFO_PRESENT
        | CREATE_UNICODE_ENVIRONMENT
        | CREATE_NEW_PROCESS_GROUP
        | CREATE_SUSPENDED;
    let cwd_w: Option<Vec<u16>> = workdir.map(|dir| {
        dir.as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    });
    let cp_ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmdline_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            creation_flags as u32,
            envblock.as_mut_ptr() as *const std::ffi::c_void,
            cwd_w
                .as_ref()
                .map(|w| w.as_ptr())
                .unwrap_or(std::ptr::null()),
            &si.StartupInfo as *const _ as *const _,
            &mut pi,
        ) != 0
    };
    if !cp_ok {
        return Err(anyhow::anyhow!(
            "CreateProcessW failed for `{program}`: {}",
            std::io::Error::last_os_error()
        ));
    }
    if pi.hProcess.is_null() || pi.hProcess == INVALID_HANDLE_VALUE {
        unsafe {
            if !pi.hThread.is_null() && pi.hThread != INVALID_HANDLE_VALUE {
                CloseHandle(pi.hThread);
            }
        }
        return Err(anyhow::anyhow!(
            "CreateProcessW returned invalid process handle"
        ));
    }
    let hprocess = Arc::new(unsafe { OwnedHandle::from_raw_handle(pi.hProcess as *mut _) });
    let hthread = unsafe { OwnedHandle::from_raw_handle(pi.hThread as *mut _) };

    if let Err(e) = job.assign(hprocess.as_raw_handle() as HANDLE) {
        unsafe {
            let _ = TerminateProcess(hprocess.as_raw_handle() as HANDLE, 1);
        }
        return Err(e);
    }
    unsafe {
        ResumeThread(hthread.as_raw_handle() as HANDLE);
    }
    drop(hthread);

    // 7. Spawn async IOCP reader and process waiter sharing `Arc<OwnedHandle>`.
    let progress = Arc::new(AtomicU64::new(0));
    let pty_reader = spawn_stream_reader(
        out_server,
        events_tx.clone(),
        false,
        cancel,
        progress.clone(),
    );
    let reader_aborts = vec![pty_reader.abort_handle()];
    let child_done_rx = spawn_waiter_conpty(
        hprocess.clone(),
        vec![pty_reader],
        progress,
        events_tx.clone(),
    );

    Ok(SpawnedBackend {
        write_handle: WriteHandle::Pty(in_server),
        control: ProcessControl {
            conpty: Some(conpty),
            job: Some(job),
            process: Some(hprocess),
        },
        reader_aborts,
        child_done_rx,
        is_pty: true,
    })
}

async fn spawn_pipe(
    program: String,
    args: &[String],
    env: &[(String, String)],
    workdir: Option<&PathBuf>,
    events_tx: &mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
) -> Result<SpawnedBackend> {
    let mut cmd = Command::new(&program);
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(dir) = workdir {
        cmd.current_dir(dir);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn()?;
    let job = attach_child_to_job(&child);
    let progress = Arc::new(AtomicU64::new(0));
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(spawn_stream_reader(
            stdout,
            events_tx.clone(),
            false,
            cancel.clone(),
            progress.clone(),
        ));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(spawn_stream_reader(
            stderr,
            events_tx.clone(),
            true,
            cancel,
            progress.clone(),
        ));
    }
    let reader_aborts = readers.iter().map(JoinHandle::abort_handle).collect();
    let stdin = child.stdin.take();
    let child_done_rx = spawn_waiter_child(child, readers, progress, events_tx.clone());

    Ok(SpawnedBackend {
        write_handle: WriteHandle::Pipe(stdin),
        control: ProcessControl {
            conpty: None,
            job,
            process: None,
        },
        reader_aborts,
        child_done_rx,
        is_pty: false,
    })
}

pub(super) async fn spawn_sftp(
    path: &Path,
    events_tx: &mpsc::Sender<SessionEvent>,
    cancel: CancellationToken,
) -> Result<SpawnedBackend> {
    let mut child = Command::new(path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let job = attach_child_to_job(&child);
    let progress = Arc::new(AtomicU64::new(0));
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(spawn_stream_reader(
            stdout,
            events_tx.clone(),
            false,
            cancel,
            progress.clone(),
        ));
    }
    let reader_aborts = readers.iter().map(JoinHandle::abort_handle).collect();
    let stdin = child.stdin.take();
    let child_done_rx = spawn_waiter_child(child, readers, progress, events_tx.clone());

    Ok(SpawnedBackend {
        write_handle: WriteHandle::Pipe(stdin),
        control: ProcessControl {
            conpty: None,
            job,
            process: None,
        },
        reader_aborts,
        child_done_rx,
        is_pty: false,
    })
}

fn attach_child_to_job(child: &Child) -> Option<JobObject> {
    let raw = child.raw_handle()?;
    let job = JobObject::new_kill_on_close().ok()?;
    if job.assign(raw as HANDLE).is_ok() {
        Some(job)
    } else {
        None
    }
}

pub(super) async fn run_stdin_writer(
    mut handle: WriteHandle,
    mut stdin_rx: mpsc::Receiver<StdinOp>,
    cancel: CancellationToken,
) {
    loop {
        let op = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            op = stdin_rx.recv() => match op {
                Some(op) => op,
                None => break,
            },
        };
        match op {
            StdinOp::Data(bytes) => match &mut handle {
                WriteHandle::Pty(pipe) => {
                    let ok = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        res = pipe.write_all(&bytes) => res.is_ok(),
                    };
                    if !ok {
                        break;
                    }
                }
                WriteHandle::Pipe(Some(stdin)) => {
                    let ok = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        res = stdin.write_all(&bytes) => res.is_ok(),
                    };
                    if !ok {
                        handle = WriteHandle::Pipe(None);
                        break;
                    }
                }
                WriteHandle::Pipe(None) => break,
            },
            StdinOp::Eof => {
                match &mut handle {
                    WriteHandle::Pty(pipe) => {
                        let _ = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => Ok(()),
                            res = pipe.write_all(b"\x04") => res,
                        };
                    }
                    WriteHandle::Pipe(stdin) => {
                        stdin.take();
                    }
                }
                break;
            }
        }
    }
}

fn spawn_stream_reader<R: AsyncRead + Unpin + Send + 'static>(
    mut stream: R,
    events_tx: mpsc::Sender<SessionEvent>,
    is_stderr: bool,
    cancel: CancellationToken,
    progress: Arc<AtomicU64>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = events_tx.closed() => break,
                res = stream.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    progress.fetch_add(1, Ordering::Relaxed);
                    let evt = if is_stderr {
                        SessionEvent::Stderr(buf[..n].to_vec())
                    } else {
                        SessionEvent::Stdout(buf[..n].to_vec())
                    };
                    let sent = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        res = events_tx.send(evt) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                    progress.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    })
}

fn spawn_waiter_conpty(
    hprocess: Arc<OwnedHandle>,
    readers: Vec<JoinHandle<()>>,
    progress: Arc<AtomicU64>,
    events_tx: mpsc::Sender<SessionEvent>,
) -> oneshot::Receiver<()> {
    let (done_tx, done_rx) = oneshot::channel();
    tokio::spawn(async move {
        let code = tokio::task::spawn_blocking(move || {
            let raw = hprocess.as_raw_handle() as HANDLE;
            let mut exit_code: u32 = 1;
            unsafe {
                WaitForSingleObject(raw, INFINITE);
                GetExitCodeProcess(raw, &mut exit_code);
            }
            exit_code as i32
        })
        .await
        .unwrap_or(1);

        // Drain ConPTY output before emitting ExitStatus so fast commands
        // never have their stdout truncated.
        drain_or_abort_readers(readers, progress).await;
        let _ = events_tx.send(SessionEvent::ExitStatus(code)).await;
        let _ = events_tx.send(SessionEvent::Eof).await;
        let _ = done_tx.send(());
    });
    done_rx
}

fn spawn_waiter_child(
    mut child: Child,
    readers: Vec<JoinHandle<()>>,
    progress: Arc<AtomicU64>,
    events_tx: mpsc::Sender<SessionEvent>,
) -> oneshot::Receiver<()> {
    let (done_tx, done_rx) = oneshot::channel();
    tokio::spawn(async move {
        let status = child.wait().await.ok();
        drain_or_abort_readers(readers, progress).await;
        let code = status.and_then(|s| s.code()).unwrap_or(1);
        let _ = events_tx.send(SessionEvent::ExitStatus(code)).await;
        let _ = events_tx.send(SessionEvent::Eof).await;
        let _ = done_tx.send(());
    });
    done_rx
}
