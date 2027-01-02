use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;

pub const API_VERSION: u32 = 1;
const MAX_REQUEST_BYTES: u64 = 64 * 1024;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread;

#[derive(Debug, Deserialize)]
pub struct ControlRequest {
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

pub struct ControlEnvelope {
    pub request: ControlRequest,
    pub reply_tx: SyncSender<String>,
}

pub struct ControlServer {
    socket_path: PathBuf,
    rx: Receiver<ControlEnvelope>,
    shutdown: Arc<AtomicBool>,
}

impl ControlServer {
    pub fn start<P: AsRef<Path>>(
        socket_path: P,
        wake_fn: Box<dyn Fn() + Send + Sync + 'static>,
    ) -> Result<Self, String> {
        let path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                format!("failed to create socket dir '{}': {}", parent.display(), e)
            })?;
        }
        if path.exists() {
            let _ = fs::remove_file(&path);
        }

        let listener = UnixListener::bind(&path)
            .map_err(|e| format!("failed to bind control socket '{}': {}", path.display(), e))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            format!(
                "failed to chmod 0600 on control socket '{}': {}",
                path.display(),
                e
            )
        })?;

        let (tx, rx) = mpsc::channel::<ControlEnvelope>();
        let wake = Arc::new(wake_fn);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);

        thread::Builder::new()
            .name("rddns-control".to_string())
            .stack_size(256 * 1024)
            .spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    match incoming {
                        Ok(stream) => {
                            handle_connection(stream, &tx, &*wake);
                        }
                        Err(e) => match e.kind() {
                            std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::ConnectionAborted => continue,
                            _ => {
                                if shutdown_bg.load(Ordering::Relaxed) {
                                    break;
                                }
                                thread::sleep(std::time::Duration::from_millis(50));
                            }
                        },
                    }
                }
            })
            .map_err(|e| format!("failed to spawn control thread: {}", e))?;

        Ok(Self {
            socket_path: path,
            rx,
            shutdown,
        })
    }

    pub fn try_recv(&self) -> Option<ControlEnvelope> {
        self.rx.try_recv().ok()
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = fs::remove_file(&self.socket_path);
    }
}

fn handle_connection(mut stream: UnixStream, tx: &Sender<ControlEnvelope>, wake: &dyn Fn()) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));

    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(reader_stream.take(MAX_REQUEST_BYTES));
    let mut line = String::new();

    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }

    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }

    let resp_str = match serde_json::from_str::<ControlRequest>(trimmed) {
        Ok(req) => {
            let (reply_tx, reply_rx) = mpsc::sync_channel::<String>(1);
            if tx
                .send(ControlEnvelope {
                    request: req,
                    reply_tx,
                })
                .is_err()
            {
                error_json("daemon shutting down")
            } else {
                wake();
                reply_rx
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .unwrap_or_else(|_| error_json("control request timed out"))
            }
        }
        Err(e) => error_json(&format!("invalid json request: {}", e)),
    };

    let _ = stream.write_all(resp_str.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
}

pub fn ok_json(data: Value) -> String {
    json!({ "ok": true, "api_version": API_VERSION, "data": data }).to_string()
}

pub fn error_json(msg: &str) -> String {
    json!({ "ok": false, "api_version": API_VERSION, "error": msg }).to_string()
}
