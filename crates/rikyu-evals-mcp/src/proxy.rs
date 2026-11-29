// WHY: forward stdio frames verbatim while recording tools/list evidence from a separate parsed view.
use crate::{
    Result,
    recorder::{Recorder, digest},
};
use rikyu_evals_core::trace::RecordKind;
use serde_json::Value;
use std::{collections::HashSet, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Mutex,
};

/// A newline-delimited JSON-RPC forwarding boundary. Parsing is observation only;
/// original frames (including whitespace, unknown fields and line endings) are forwarded.
pub async fn forward<C, S>(client: C, server: S, recorder: Recorder, trial: String) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (cr, mut cw) = tokio::io::split(client);
    let (sr, mut sw) = tokio::io::split(server);
    let pending = Arc::new(Mutex::new(HashSet::new()));
    let requests = pending.clone();
    let connection = recorder.connection_id();
    let upstream = async {
        let mut reader = BufReader::new(cr);
        let mut frame = Vec::new();
        loop {
            frame.clear();
            if reader.read_until(b'\n', &mut frame).await? == 0 {
                break;
            }
            let value: Value = serde_json::from_slice(&frame)?;
            if value["method"] == "tools/list"
                && let Some(id) = value.get("id")
            {
                requests.lock().await.insert(id.to_string());
            }
            sw.write_all(&frame).await?;
            sw.flush().await?;
        }
        sw.shutdown().await?;
        Ok::<_, crate::Error>(())
    };
    let downstream = async {
        let mut reader = BufReader::new(sr);
        let mut frame = Vec::new();
        loop {
            frame.clear();
            if reader.read_until(b'\n', &mut frame).await? == 0 {
                break;
            }
            let value: Value = serde_json::from_slice(&frame)?;
            if let Some(id) = value.get("id")
                && pending.lock().await.remove(&id.to_string())
                && let Some(response) = value.get("result")
            {
                recorder.append(RecordKind::ToolsList {
                    trial_id: trial.clone(),
                    connection_id: connection.clone(),
                    tools: response["tools"]
                        .as_array()
                        .ok_or("missing tools array")?
                        .iter()
                        .filter_map(|t| t["name"].as_str().map(str::to_owned))
                        .collect(),
                    digest: digest(response),
                    expected_digest: None,
                    response: Some(response.clone()),
                })?;
            }
            // Forward the original bytes, never the observation's serialization.
            cw.write_all(&frame).await?;
            cw.flush().await?;
        }
        cw.shutdown().await?;
        Ok::<_, crate::Error>(())
    };
    tokio::try_join!(upstream, downstream)?;
    Ok(())
}
