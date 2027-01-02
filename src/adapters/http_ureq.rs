use crate::core::traits::{
    HttpClient, HttpError, HttpIpFamily, HttpMethod, HttpRequest, HttpResponse,
};
use rustls::pki_types::CertificateDer;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::{Arc, Weak};
use std::time::Duration;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, RustlsConnector,
    ShutdownHandle, Transport,
};

fn load_pem_certs_for_ureq(ca_file: &str) -> Result<Vec<ureq::tls::Certificate<'static>>, String> {
    let file =
        File::open(ca_file).map_err(|e| format!("failed to open ca_file '{}': {}", ca_file, e))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse PEM certs from '{}': {}", ca_file, e))?;
    if certs.is_empty() {
        return Err(format!("no valid PEM certificates found in '{}'", ca_file));
    }
    Ok(certs
        .into_iter()
        .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
        .collect())
}

#[derive(Clone)]
struct BoundTcpConnector {
    bind_device: String,
    so_mark: u32,
}

impl fmt::Debug for BoundTcpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundTcpConnector")
            .field("bind_device", &self.bind_device)
            .field("so_mark", &self.so_mark)
            .finish()
    }
}

struct BoundTcpStream(TcpStream);

impl ShutdownHandle for BoundTcpStream {
    fn shutdown(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

struct BoundTcpTransport {
    stream: Arc<BoundTcpStream>,
    buffers: LazyBuffers,
}

impl fmt::Debug for BoundTcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundTcpTransport")
            .field("addr", &self.stream.0.peer_addr().ok())
            .finish()
    }
}

impl Transport for BoundTcpTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let timeout = timeout.for_write();
        if timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let write_dur = timeout.not_zero().map(|t| *t);
        self.stream.0.set_write_timeout(write_dur)?;
        let out = &self.buffers.output()[..amount];
        match (&self.stream.0).write_all(out) {
            Ok(()) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                Err(ureq::Error::Timeout(timeout.reason))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let timeout = timeout.for_read();
        if timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let read_dur = timeout.not_zero().map(|t| *t);
        self.stream.0.set_read_timeout(read_dur)?;
        let buf = self.buffers.input_append_buf();
        loop {
            match (&self.stream.0).read(buf) {
                Ok(n) => {
                    self.buffers.input_appended(n);
                    return Ok(n > 0);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn is_open(&mut self) -> bool {
        if self.stream.0.set_nonblocking(true).is_err() {
            return false;
        }
        let mut b = [0u8; 1];
        let open = match self.stream.0.peek(&mut b) {
            Ok(0) => false,
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
            Err(_) => false,
        };
        let _ = self.stream.0.set_nonblocking(false);
        open
    }
}

#[cfg(target_os = "linux")]
fn connect_bound_tcp(
    addr: SocketAddr,
    timeout: Option<Duration>,
    bind_device: &str,
    so_mark: u32,
) -> io::Result<TcpStream> {
    use std::ffi::CString;
    use std::mem;
    use std::os::unix::io::FromRawFd;

    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };

    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let close_on_err = |err: io::Error| -> io::Error {
        unsafe {
            libc::close(fd);
        }
        err
    };

    let dev = bind_device.trim();
    if !dev.is_empty() {
        let cdev = CString::new(dev).map_err(|_| {
            close_on_err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid bind device",
            ))
        })?;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                cdev.as_ptr().cast(),
                cdev.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(close_on_err(io::Error::last_os_error()));
        }
    }

    if so_mark > 0 {
        let mark = so_mark as libc::c_uint;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const libc::c_uint).cast(),
                mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(close_on_err(io::Error::last_os_error()));
        }
    }

    let rc = match addr {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                    mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_flowinfo = v6.flowinfo();
            sa.sin6_scope_id = v6.scope_id();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                    mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };

    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(close_on_err(err));
        }

        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let deadline = timeout.map(|d| std::time::Instant::now() + d);
        loop {
            let timeout_ms = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(close_on_err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "connect timed out",
                        )));
                    }
                    rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int
                }
                None => -1,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if prc == 0 {
                return Err(close_on_err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "connect timed out",
                )));
            }
            if prc < 0 {
                let perr = io::Error::last_os_error();
                if perr.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(close_on_err(perr));
            }
            break;
        }

        let mut so_err: libc::c_int = 0;
        let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
        let grc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if grc < 0 {
            return Err(close_on_err(io::Error::last_os_error()));
        }
        if so_err != 0 {
            return Err(close_on_err(io::Error::from_raw_os_error(so_err)));
        }
    }

    // Restore blocking mode before handing the fd to TcpStream.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(close_on_err(io::Error::last_os_error()));
    }

    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

#[cfg(not(target_os = "linux"))]
fn connect_bound_tcp(
    addr: SocketAddr,
    timeout: Option<Duration>,
    _bind_device: &str,
    _so_mark: u32,
) -> io::Result<TcpStream> {
    let stream = match timeout {
        Some(t) => TcpStream::connect_timeout(&addr, t)?,
        None => TcpStream::connect(addr)?,
    };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

impl<In: Transport> Connector<In> for BoundTcpConnector {
    type Out = Either<In, BoundTcpTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if chained.is_some() {
            return Ok(chained.map(Either::A));
        }

        let started = std::time::Instant::now();
        let mut last_err: Option<ureq::Error> = None;
        for addr in &details.addrs {
            let elapsed = started.elapsed();
            let per_addr = if details.timeout.after.is_not_happening() {
                None
            } else {
                let rem = (*details.timeout.after).saturating_sub(elapsed);
                if rem.is_zero() {
                    return Err(ureq::Error::Timeout(details.timeout.reason));
                }
                Some(rem)
            };
            match connect_bound_tcp(*addr, per_addr, &self.bind_device, self.so_mark) {
                Ok(stream) => {
                    let buffers = LazyBuffers::new(
                        details.config.input_buffer_size(),
                        details.config.output_buffer_size(),
                    );
                    let wrapped = Arc::new(BoundTcpStream(stream));
                    let handle: Weak<dyn ShutdownHandle> =
                        Arc::downgrade(&wrapped) as Weak<dyn ShutdownHandle>;
                    (details.register_shutdown)(handle)?;
                    let transport = BoundTcpTransport {
                        stream: wrapped,
                        buffers,
                    };
                    return Ok(Some(Either::B(transport)));
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    last_err = Some(ureq::Error::Timeout(details.timeout.reason));
                }
                Err(e) => {
                    last_err = Some(ureq::Error::Io(e));
                }
            }
        }

        Err(last_err.unwrap_or(ureq::Error::ConnectionFailed))
    }
}

pub struct UreqHttpClient {
    agent: Agent,
    default_timeout_sec: u64,
}

impl UreqHttpClient {
    /// Strict TLS client for DNS APIs and default public IP probing.
    /// Always verifies server certificates using built-in webpki-roots (or custom `ca_file`).
    pub fn new_strict(ca_file: Option<&str>, default_timeout_sec: u64) -> Result<Self, String> {
        Self::build(ca_file, false, default_timeout_sec, "", 0)
    }

    /// Strict TLS client dedicated to public IP probing with optional Linux
    /// `SO_BINDTODEVICE` / `SO_MARK` proxy bypass.
    pub fn new_probe(
        ca_file: Option<&str>,
        default_timeout_sec: u64,
        bind_device: &str,
        so_mark: u32,
    ) -> Result<Self, String> {
        Self::build(ca_file, false, default_timeout_sec, bind_device, so_mark)
    }

    /// Isolated TLS client strictly for Webhook delivery.
    /// Supports custom CA file or optional `insecure_skip_verify`.
    pub fn new_webhook(
        ca_file: Option<&str>,
        insecure_skip_verify: bool,
        default_timeout_sec: u64,
    ) -> Result<Self, String> {
        Self::build(ca_file, insecure_skip_verify, default_timeout_sec, "", 0)
    }

    #[allow(deprecated)]
    fn build(
        ca_file: Option<&str>,
        insecure_skip_verify: bool,
        default_timeout_sec: u64,
        bind_device: &str,
        so_mark: u32,
    ) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_builder = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(provider);

        if insecure_skip_verify {
            tls_builder = tls_builder.disable_verification(true);
        } else if let Some(path) = ca_file.map(str::trim).filter(|p| !p.is_empty()) {
            let extra = load_pem_certs_for_ureq(path)?;
            tls_builder = tls_builder.root_certs(RootCerts::new_with_certs(&extra));
        } else {
            tls_builder = tls_builder.root_certs(RootCerts::WebPki);
        }

        let config = Agent::config_builder()
            .tls_config(tls_builder.build())
            .http_status_as_error(false)
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .timeout_global(Some(Duration::from_secs(default_timeout_sec.max(1))))
            .build();

        let dev = bind_device.trim();
        let agent = if !dev.is_empty() || so_mark > 0 {
            let connector = ()
                .chain(BoundTcpConnector {
                    bind_device: dev.to_string(),
                    so_mark,
                })
                .chain(RustlsConnector::default());
            Agent::with_parts(config, connector, DefaultResolver::default())
        } else {
            config.into()
        };

        Ok(Self {
            agent,
            default_timeout_sec: default_timeout_sec.max(1),
        })
    }
}

impl HttpClient for UreqHttpClient {
    fn execute(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let timeout = Duration::from_secs(if req.timeout_sec > 0 {
            req.timeout_sec
        } else {
            self.default_timeout_sec
        });

        let ip_family = match req.ip_family {
            HttpIpFamily::Any => ureq::config::IpFamily::Any,
            HttpIpFamily::V4Only => ureq::config::IpFamily::Ipv4Only,
            HttpIpFamily::V6Only => ureq::config::IpFamily::Ipv6Only,
        };

        let result = match req.method {
            HttpMethod::Get => {
                let mut builder = self
                    .agent
                    .get(&req.url)
                    .config()
                    .ip_family(ip_family)
                    .timeout_global(Some(timeout))
                    .build();
                for (k, v) in &req.headers {
                    builder = builder.header(k, v);
                }
                builder.call()
            }
            HttpMethod::Delete => {
                let mut builder = self
                    .agent
                    .delete(&req.url)
                    .config()
                    .ip_family(ip_family)
                    .timeout_global(Some(timeout))
                    .build();
                for (k, v) in &req.headers {
                    builder = builder.header(k, v);
                }
                builder.call()
            }
            HttpMethod::Post => {
                let mut builder = self
                    .agent
                    .post(&req.url)
                    .config()
                    .ip_family(ip_family)
                    .timeout_global(Some(timeout))
                    .build();
                for (k, v) in &req.headers {
                    builder = builder.header(k, v);
                }
                builder.send(req.body.as_deref().unwrap_or(&[]))
            }
            HttpMethod::Put => {
                let mut builder = self
                    .agent
                    .put(&req.url)
                    .config()
                    .ip_family(ip_family)
                    .timeout_global(Some(timeout))
                    .build();
                for (k, v) in &req.headers {
                    builder = builder.header(k, v);
                }
                builder.send(req.body.as_deref().unwrap_or(&[]))
            }
        };

        let mut resp = result.map_err(map_ureq_error)?;
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    v.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();

        let mut body = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(4 * 1024 * 1024)
            .read_to_end(&mut body)
            .map_err(|e| HttpError::Other(format!("failed to read response body: {}", e)))?;

        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

fn map_ureq_error(err: ureq::Error) -> HttpError {
    match err {
        ureq::Error::Timeout(t) => HttpError::Timeout(format!("{:?}", t)),
        ureq::Error::Tls(msg) => HttpError::Tls(msg.to_string()),
        ureq::Error::ConnectionFailed | ureq::Error::HostNotFound => {
            HttpError::Connection(err.to_string())
        }
        ureq::Error::Io(io_err) => {
            if io_err.kind() == std::io::ErrorKind::TimedOut
                || io_err.kind() == std::io::ErrorKind::WouldBlock
            {
                HttpError::Timeout(io_err.to_string())
            } else {
                HttpError::Connection(io_err.to_string())
            }
        }
        other => HttpError::Other(other.to_string()),
    }
}
