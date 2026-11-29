// WHY: put official SDK HTTP framing behind a fixture-only rustls server.
#![allow(dead_code)]
use std::{
    io::BufReader,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

pub struct Fixture {
    pub url: String,
    pub requests: Arc<AtomicUsize>,
    pub plaintext: Arc<AtomicUsize>,
    pub headers: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub fn directory() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/tls")
}
pub fn ca() -> Vec<reqwest::Certificate> {
    reqwest::Certificate::from_pem_bundle(&std::fs::read(directory().join("ca.pem")).unwrap())
        .unwrap()
}
pub fn roots() -> rikyu_evals_mcp::Result<Vec<reqwest::Certificate>> {
    Ok(ca())
}
pub fn empty_roots() -> rikyu_evals_mcp::Result<Vec<reqwest::Certificate>> {
    Ok(vec![])
}

pub async fn fixture(leaf: &str, redirect: Option<String>) -> Fixture {
    fixture_with_auth(leaf, redirect, None).await
}

pub async fn fixture_with_auth(
    leaf: &str,
    redirect: Option<String>,
    authorization: Option<String>,
) -> Fixture {
    let host = rikyu_evals_mcp::http::sandbox().await.unwrap();
    let target: reqwest::Url = host.url.parse().unwrap();
    let certificates = CertificateDer::pem_reader_iter(&mut BufReader::new(
        std::fs::File::open(directory().join(format!("{leaf}.pem"))).unwrap(),
    ))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let key = PrivateKeyDer::from_pem_file(directory().join(format!("{leaf}.key.pem"))).unwrap();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/mcp", listener.local_addr().unwrap());
    let requests = Arc::new(AtomicUsize::new(0));
    let plaintext = Arc::new(AtomicUsize::new(0));
    let headers = Arc::new(Mutex::new(vec![]));
    let (count, plain, observed) = (requests.clone(), plaintext.clone(), headers.clone());
    let task = tokio::spawn(async move {
        let _host = host;
        let mut tasks = tokio::task::JoinSet::new();
        while let Ok((socket, _)) = listener.accept().await {
            let (acceptor, target, redirect, count, plain, observed, authorization) = (
                acceptor.clone(),
                target.clone(),
                redirect.clone(),
                count.clone(),
                plain.clone(),
                observed.clone(),
                authorization.clone(),
            );
            tasks.spawn(async move {
                let mut peek = [0u8; 1];
                if socket.peek(&mut peek).await.unwrap_or(0) > 0 && peek[0] != 22 { plain.fetch_add(1, Ordering::SeqCst); }
                if let Ok(mut tls) = acceptor.accept(socket).await {
                    // Peek HTTP headers without implementing MCP or changing its wire bytes.
                    let mut header = Vec::new();
                    use tokio::io::AsyncReadExt;
                    while !header.ends_with(b"\r\n\r\n") {
                        let mut b = [0];
                        if tls.read_exact(&mut b).await.is_err() { return; }
                        header.push(b[0]);
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    observed.lock().unwrap().push(String::from_utf8_lossy(&header).into_owned());
                    if let Some(expected) = authorization {
                        let authorized = String::from_utf8_lossy(&header).lines().any(|line| {
                            line.split_once(':').is_some_and(|(name, value)| name.eq_ignore_ascii_case("authorization") && value.trim() == expected)
                        });
                        if !authorized {
                            tls.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                            return;
                        }
                    }
                    if let Some(location) = redirect {
                        tls.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
                        return;
                    }
                    let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", target.port().unwrap())).await.unwrap();
                    upstream.write_all(&header).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
                }
            });
        }
    });
    Fixture {
        url,
        requests,
        plaintext,
        headers,
        task,
    }
}
