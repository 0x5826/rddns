use crate::core::traits::{
    HttpClient, HttpError, HttpIpFamily, HttpMethod, HttpRequest, HttpResponse,
};
use rustls::pki_types::CertificateDer;
use std::fs::File;
use std::io::{BufReader, Read};
use std::sync::Arc;
use std::time::Duration;
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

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

pub struct UreqHttpClient {
    agent: Agent,
    default_timeout_sec: u64,
}

impl UreqHttpClient {
    /// Strict TLS client for DNS APIs and public IP probing.
    /// Always verifies server certificates using built-in webpki-roots (or custom `ca_file`).
    pub fn new_strict(ca_file: Option<&str>, default_timeout_sec: u64) -> Result<Self, String> {
        Self::build(ca_file, false, default_timeout_sec)
    }

    /// Isolated TLS client strictly for Webhook delivery.
    /// Supports custom CA file or optional `insecure_skip_verify`.
    pub fn new_webhook(
        ca_file: Option<&str>,
        insecure_skip_verify: bool,
        default_timeout_sec: u64,
    ) -> Result<Self, String> {
        Self::build(ca_file, insecure_skip_verify, default_timeout_sec)
    }

    #[allow(deprecated)]
    fn build(
        ca_file: Option<&str>,
        insecure_skip_verify: bool,
        default_timeout_sec: u64,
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
            .timeout_global(Some(Duration::from_secs(default_timeout_sec.max(1))))
            .build();

        Ok(Self {
            agent: config.into(),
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
