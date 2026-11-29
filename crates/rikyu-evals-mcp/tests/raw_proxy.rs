// WHY: catch wire changes hidden by typed JSON round trips at the actual recording forwarder.
use rikyu_evals_mcp::{proxy, recorder::Recorder};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn ac_09_1_nc_10_raw_forwarding_bytes() {
    if std::env::var_os("RIKYU_RAW_CONTRACT_CHILD").is_none() {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ac_09_1_nc_10_raw_forwarding_bytes",
                "--nocapture",
            ])
            .env("RIKYU_RAW_CONTRACT_CHILD", "1")
            .output()
            .await
            .unwrap();
        print!("{}", String::from_utf8_lossy(&output.stdout));
        println!("AC-09.1 raw contract gate exit: {:?}", output.status.code());
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let dir = std::env::temp_dir().join(format!("raw-proxy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let recorder = Recorder::create(&dir, "wire", "test", false).unwrap();
    let observed = recorder.clone();
    let (mut client, proxy_client) = tokio::io::duplex(128);
    let (proxy_server, mut server) = tokio::io::duplex(128);
    let request = b"{ \"id\":7, \"jsonrpc\":\"2.0\", \"method\":\"tools/list\" }\r\n";
    // Unknown fields, escaped spelling, noncanonical order and CRLF must all survive.
    let response = b"{ \"result\": {\"x-extension\":1e0,\"tools\":[{\"inputSchema\":{\"type\":\"object\"},\"name\":\"pl\\u0061n\"}]}, \"id\":7, \"jsonrpc\":\"2.0\" }\r\n";
    let forwarding = proxy::forward(proxy_client, proxy_server, recorder, "t1".into());
    let target = async {
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, request);
        let mut written = Vec::new();
        for chunk in response.chunks(11) {
            server.write_all(chunk).await.unwrap();
            written.extend_from_slice(chunk);
        }
        server.shutdown().await.unwrap();
        written
    };
    let receiving = async {
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.unwrap();
        bytes
    };
    let (result, written, received) =
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(forwarding, target, receiving)
        })
        .await
        .unwrap();
    result.unwrap();
    let equal = Sha256::digest(&written) == Sha256::digest(&received);
    println!("AC-09.1 raw tools/list hash equal: {equal}");
    if !equal || written != received {
        std::fs::remove_dir_all(&dir).unwrap();
        std::process::exit(1);
    }
    assert_eq!(written, received, "raw bytes changed");
    assert!(observed.trace().unwrap().records.iter().any(|r| matches!(
        &r.kind, rikyu_evals_core::trace::RecordKind::ToolsList { tools, .. } if tools == &["plan"]
    )));
    std::fs::remove_dir_all(dir).unwrap();
}
