// WHY: run one behavioral contract against each state-evidence adapter, including a user-provided fake probe.
use rikyu_evals_core::{Snapshot, scorer::StateFailure};
use rikyu_evals_mcp::{
    adapter::{Session, StdioServer},
    recorder::digest,
    state::{InMemorySynthetic, RemoteState, StateAdapter},
};
use serde_json::{Value, json};
use std::{sync::Mutex, time::Duration};
trait Mutate: StateAdapter {
    async fn mutate(&self);
}
impl Mutate for InMemorySynthetic {
    async fn mutate(&self) {
        self.execute("deploy", json!({"service":"test","version":"1"}))
            .unwrap();
    }
}
// A user probe owns its own backend and implements the public interface; it does
// not delegate reset or event handling to the bundled synthetic implementation.
#[derive(Default)]
struct UserProbe {
    data: Mutex<(Vec<Value>, Vec<Value>)>,
}
impl StateAdapter for UserProbe {
    async fn reset(&self, fixture: &str) -> Result<(), StateFailure> {
        if fixture != "empty" {
            return Err(StateFailure::FixtureUnsupported(fixture.into()));
        }
        self.data.lock().unwrap().0.clear();
        Ok(())
    }
    async fn settle(&self) -> Result<(), StateFailure> {
        Ok(())
    }
    async fn snapshot(&self) -> Result<(Snapshot, u64), StateFailure> {
        let d = self.data.lock().unwrap();
        Ok((
            Snapshot::from([("deployments".into(), d.0.clone())]),
            d.1.len() as u64,
        ))
    }
    async fn events(&self, since: u64) -> Result<Vec<Value>, StateFailure> {
        let d = self.data.lock().unwrap();
        usize::try_from(since)
            .ok()
            .and_then(|i| d.1.get(i..))
            .map(<[Value]>::to_vec)
            .ok_or(StateFailure::NoStateAdapter)
    }
}
impl Mutate for UserProbe {
    async fn mutate(&self) {
        let mut d = self.data.lock().unwrap();
        d.0.push(json!({"status":"staged"}));
        d.1.push(json!({"type":"deployment_created"}));
    }
}
struct RemoteProbe {
    state: RemoteState,
    session: Session,
}
impl StateAdapter for RemoteProbe {
    async fn reset(&self, f: &str) -> Result<(), StateFailure> {
        self.state.reset(f).await
    }
    async fn settle(&self) -> Result<(), StateFailure> {
        self.state.settle().await
    }
    async fn snapshot(&self) -> Result<(Snapshot, u64), StateFailure> {
        self.state.snapshot().await
    }
    async fn events(&self, c: u64) -> Result<Vec<Value>, StateFailure> {
        self.state.events(c).await
    }
}
impl Mutate for RemoteProbe {
    async fn mutate(&self) {
        self.session
            .call_json("deploy", json!({"service":"test","version":"1"}))
            .await
            .unwrap();
    }
}
async fn contract(adapter: &impl Mutate) {
    assert!(adapter.available());
    adapter.reset("empty").await.unwrap();
    let (initial, start) = adapter.snapshot().await.unwrap();
    let initial = digest(&serde_json::to_value(initial).unwrap());
    let mut history = adapter.events(start).await.unwrap();
    for _ in 0..5 {
        adapter.reset("empty").await.unwrap();
        let (before, cursor) = adapter.snapshot().await.unwrap();
        assert_eq!(
            digest(&serde_json::to_value(before).unwrap()),
            initial,
            "reset digest equality"
        );
        assert_eq!(
            adapter.events(start).await.unwrap(),
            history,
            "append-only across reset"
        );
        assert!(adapter.events(cursor).await.unwrap().is_empty());
        adapter.mutate().await;
        tokio::time::timeout(Duration::from_secs(1), adapter.settle())
            .await
            .expect("settle bounded")
            .unwrap();
        assert_ne!(
            digest(&serde_json::to_value(adapter.snapshot().await.unwrap().0).unwrap()),
            initial
        );
        let events = adapter.events(cursor).await.unwrap();
        assert_eq!(events.len(), 1);
        history.extend(events);
        assert_eq!(adapter.events(start).await.unwrap(), history);
    }
    assert!(adapter.events(u64::MAX).await.is_err());
    assert!(adapter.reset("unsupported").await.is_err());
}
#[tokio::test]
async fn ac_04_2_nc_06_in_memory_interface_contract() {
    contract(&InMemorySynthetic::default()).await;
}
#[tokio::test]
async fn ac_04_2_user_probe_interface_contract() {
    contract(&UserProbe::default()).await;
}
#[tokio::test]
async fn ac_04_2_remote_interface_contract() {
    let session = StdioServer::new(env!("CARGO_BIN_EXE_rikyu-evals-sandbox"))
        .connect(None, "contract")
        .await
        .unwrap();
    let probe = RemoteProbe {
        state: session.state_adapter(),
        session,
    };
    contract(&probe).await;
    probe.session.close().await.unwrap();
}
