use crate::core::redact::Logger;
use crate::core::traits::{HookEvent, HookRunner};
use std::io::Read;
use std::os::unix::io::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookExecResult {
    pub exit_code: Option<i32>,
    pub output: String,
}

fn drain_pipe<R: Read>(pipe_opt: &mut Option<R>, out: &mut Vec<u8>) {
    let mut drain_buf = [0u8; 1024];
    if let Some(pipe) = pipe_opt.as_mut() {
        loop {
            match pipe.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < 4096 {
                        let take = n.min(4096 - out.len());
                        out.extend_from_slice(&drain_buf[..take]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
}

/// Runs a post-update shell hook via `/bin/sh -c <cmd>` with bounded timeout and
/// structured `RDDNS_*` environment variables (never interpolating domain/IP into shell text).
pub fn run_hook_command(ev: &HookEvent) -> Result<HookExecResult, String> {
    let cmd = ev.command.trim();
    if cmd.is_empty() {
        return Ok(HookExecResult {
            exit_code: Some(0),
            output: String::new(),
        });
    }

    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .env("RDDNS_RECORD_ID", &ev.record_id)
        .env("RDDNS_PROVIDER", &ev.provider)
        .env("RDDNS_DOMAIN", &ev.domain)
        .env("RDDNS_RECORD_TYPE", &ev.record_type)
        .env("RDDNS_OLD_IP", &ev.old_ip)
        .env("RDDNS_NEW_IP", &ev.new_ip)
        .env("RDDNS_TIMESTAMP", ev.timestamp.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn hook command: {}", e))?;

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    for fd in [
        stdout.as_ref().map(|s| s.as_raw_fd()),
        stderr.as_ref().map(|s| s.as_raw_fd()),
    ]
    .into_iter()
    .flatten()
    {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }

    let mut captured = Vec::with_capacity(512);
    let timeout = Duration::from_secs(ev.timeout_sec.max(1));
    let deadline = Instant::now() + timeout;
    let status = loop {
        drain_pipe(&mut stdout, &mut captured);
        drain_pipe(&mut stderr, &mut captured);
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("hook timed out after {}s", ev.timeout_sec.max(1)));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("hook wait failed: {}", e));
            }
        }
    };

    drain_pipe(&mut stdout, &mut captured);
    drain_pipe(&mut stderr, &mut captured);

    let output = String::from_utf8_lossy(&captured).trim().to_string();
    if status.success() {
        Ok(HookExecResult {
            exit_code: status.code(),
            output,
        })
    } else {
        Err(format!(
            "hook exited with {}{}",
            status,
            if output.is_empty() {
                String::new()
            } else {
                format!(": {}", output)
            }
        ))
    }
}

pub struct ShellHookRunner {
    tx: SyncSender<HookEvent>,
}

impl ShellHookRunner {
    pub fn spawn(logger: Arc<Logger>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<HookEvent>(32);
        thread::Builder::new()
            .name("rddns-hook".to_string())
            .stack_size(256 * 1024)
            .spawn(move || {
                while let Ok(ev) = rx.recv() {
                    match run_hook_command(&ev) {
                        Ok(res) => {
                            if res.output.is_empty() {
                                logger.info(&format!(
                                    "post-update hook succeeded for record {} ({})",
                                    ev.record_id, ev.domain
                                ));
                            } else {
                                logger.info(&format!(
                                    "post-update hook succeeded for record {} ({}): {}",
                                    ev.record_id, ev.domain, res.output
                                ));
                            }
                        }
                        Err(e) => {
                            logger.warn(&format!(
                                "post-update hook failed for record {} ({}): {}",
                                ev.record_id, ev.domain, e
                            ));
                        }
                    }
                }
            })
            .expect("failed to spawn hook worker thread");
        Self { tx }
    }
}

impl HookRunner for ShellHookRunner {
    fn trigger(&self, event: HookEvent) {
        let _ = self.tx.try_send(event);
    }
}
