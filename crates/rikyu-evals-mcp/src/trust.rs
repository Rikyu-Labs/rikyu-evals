// WHY: one OS-root seam and an explicit private CA define verified upstream trust.
use crate::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, path::Path};

pub type RootLoader = fn() -> Result<Vec<reqwest::Certificate>>;

/// The loader prefers these variables over OS roots; an unrecorded CA must not become trusted.
fn reject_env_roots(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> Result<()> {
    for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if get(name).is_some() {
            return Err(
                format!("{name} is not honored; pass --ca-file so the CA is recorded").into(),
            );
        }
    }
    Ok(())
}

pub fn load_os_roots() -> Result<Vec<reqwest::Certificate>> {
    reject_env_roots(|name| std::env::var_os(name))?;
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() && !loaded.errors.is_empty() {
        return Err("OS trust roots unavailable".into());
    }
    loaded
        .certs
        .iter()
        .map(|c| Ok(reqwest::Certificate::from_der(c.as_ref())?))
        .collect()
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRecord {
    pub ca_file: Option<String>,
    pub ca_sha256: Option<String>,
}
#[derive(Clone)]
pub struct TrustPolicy {
    certificates: Vec<reqwest::Certificate>,
    pub record: TrustRecord,
    pub root_loader: RootLoader,
}
impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            certificates: vec![],
            record: TrustRecord::default(),
            root_loader: load_os_roots,
        }
    }
}
impl TrustPolicy {
    pub fn from_ca_file(path: Option<&Path>) -> Result<Self> {
        let mut policy = Self::default();
        if let Some(path) = path {
            // Paths are intentionally never retained in transport or reporting state.
            let bytes = std::fs::read(path).map_err(|_| "CA file unavailable")?;
            policy.certificates =
                reqwest::Certificate::from_pem_bundle(&bytes).map_err(|_| "invalid CA file")?;
            if policy.certificates.is_empty() {
                return Err("CA file contains no certificates".into());
            }
            policy.record = TrustRecord {
                ca_file: Some("provided".into()),
                ca_sha256: Some(format!("{:x}", Sha256::digest(&bytes))),
            };
        }
        Ok(policy)
    }
    pub fn client(&self) -> Result<reqwest::Client> {
        let mut roots = (self.root_loader)()?;
        roots.extend(self.certificates.clone());
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        for cert in roots {
            builder = builder.add_root_certificate(cert);
        }
        Ok(builder.build()?)
    }
}

pub fn validate_url(upstream: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(upstream)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("HTTP upstream userinfo is not allowed; use headers".into());
    }
    if url.fragment().is_some() {
        return Err("HTTP upstream fragments are not allowed".into());
    }
    match url.scheme() {
        "https" if url.host_str().is_some() => (),
        "http" => {
            let host = url.host_str().ok_or("plaintext upstream refused")?;
            let host = host.trim_start_matches('[').trim_end_matches(']');
            if host != "localhost" && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
                return Err("plaintext upstream refused".into());
            }
        }
        _ => return Err("HTTP target must be an absolute http(s) URL".into()),
    }
    Ok(url)
}

/// Resolve before connecting and pin the result so localhost cannot resolve off-loopback.
pub async fn upstream_client(upstream: &str, policy: &TrustPolicy) -> Result<reqwest::Client> {
    let url = validate_url(upstream)?;
    if url.scheme() == "http" && url.host_str() == Some("localhost") {
        let addresses: Vec<_> =
            tokio::net::lookup_host(("localhost", url.port_or_known_default().unwrap()))
                .await?
                .collect();
        if addresses.is_empty() || addresses.iter().any(|a| !a.ip().is_loopback()) {
            return Err("plaintext upstream refused".into());
        }
        // Numeric loopback is used for HTTP only; TLS always retains the configured name.
        return Ok(reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs("localhost", &addresses)
            .build()?);
    }
    policy.client()
}

#[cfg(test)]
mod env_root_tests {
    #[test]
    fn ac_01_5_ambient_cert_variables_fail_closed() {
        assert!(super::reject_env_roots(|_| None).is_ok());
        for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
            let error = super::reject_env_roots(|n| (n == name).then(|| "/x".into()))
                .unwrap_err()
                .to_string();
            assert!(error.contains(name), "{error}");
        }
    }
}
