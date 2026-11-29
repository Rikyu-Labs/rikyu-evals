// WHY: exercise the synthetic target through stdio, optionally recording actual headless-client traffic.
#[cfg(all(production, feature = "embedded-recorder"))]
compile_error!("production embedded wrapper must disable embedded-recorder");
use rikyu_evals_mcp::{Result, sandbox::Sandbox};
#[cfg(feature = "embedded-recorder")]
use rikyu_evals_mcp::{recorder::Recorder, recording_sandbox::RecordingSandbox};
use rmcp::ServiceExt;

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--http") {
        let host = rikyu_evals_mcp::http::sandbox().await?;
        println!("{}", host.url);
        tokio::signal::ctrl_c().await?;
        return Ok(());
    }

    #[cfg(feature = "embedded-recorder")]
    if let Ok(path) = std::env::var("RIKYU_EVALS_TRACE_PATH") {
        let run = std::env::var("RIKYU_EVALS_RUN_ID")?;
        let trial = std::env::var("RIKYU_EVALS_TRIAL_ID")?;
        let fixture = std::env::var("RIKYU_EVALS_FIXTURE")?;
        let recorder = Recorder::resume(std::path::Path::new(&path), &run)?;
        let mode = std::env::var("RIKYU_EVALS_STATE_MODE").unwrap_or_else(|_| "reset".into());
        if !matches!(mode.as_str(), "reset" | "observe" | "none") {
            return Err("invalid state mode".into());
        }
        let fixture = if mode == "reset" {
            fixture.as_str()
        } else {
            "empty"
        };
        let server =
            RecordingSandbox::with_state_observation(recorder, trial, fixture, mode != "none")?
                .serve(rmcp::transport::stdio())
                .await?;
        server.waiting().await?;
        return Ok(());
    }
    {
        let server = Sandbox::default().serve(rmcp::transport::stdio()).await?;
        server.waiting().await?;
    }
    Ok(())
}
