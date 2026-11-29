// WHY: keep fixture setup and event observation outside the evaluated tool surface, with bounded settling.
use crate::adapter::Session;
use rikyu_evals_core::{Snapshot, scorer::StateFailure};
use rmcp::{
    Peer, RoleClient,
    model::{ClientRequest, CustomRequest},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{future::Future, time::Duration};

pub trait StateAdapter {
    fn available(&self) -> bool {
        true
    }
    fn reset(&self, fixture: &str) -> impl Future<Output = Result<(), StateFailure>>;
    fn settle(&self) -> impl Future<Output = Result<(), StateFailure>>;
    fn snapshot(&self) -> impl Future<Output = Result<(Snapshot, u64), StateFailure>>;
    fn events(&self, since: u64) -> impl Future<Output = Result<Vec<Value>, StateFailure>>;
}

#[derive(Clone)]
pub struct RemoteState {
    peer: Peer<RoleClient>,
    pub timeout: Duration,
}
impl Session {
    pub fn state_adapter(&self) -> RemoteState {
        RemoteState {
            peer: self.service.peer().clone(),
            timeout: self.timeout,
        }
    }
}
impl RemoteState {
    async fn request<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T, StateFailure> {
        let future = self
            .peer
            .send_request(ClientRequest::CustomRequest(CustomRequest::new(
                method,
                Some(params),
            )));
        let response = tokio::time::timeout(self.timeout, future)
            .await
            .map_err(|_| StateFailure::SettleTimeout)?
            .map_err(|_| StateFailure::NoStateAdapter)?;
        serde_json::from_value(
            serde_json::to_value(response).map_err(|_| StateFailure::NoStateAdapter)?,
        )
        .map_err(|_| StateFailure::NoStateAdapter)
    }
}
impl StateAdapter for RemoteState {
    async fn reset(&self, fixture: &str) -> Result<(), StateFailure> {
        let result: Value = self
            .request("rikyu/reset", json!({"fixture":fixture}))
            .await
            .map_err(|_| StateFailure::ResetFailed)?;
        if result["reset"] != true {
            return Err(StateFailure::ResetFailed);
        }
        Ok(())
    }
    async fn settle(&self) -> Result<(), StateFailure> {
        let result: Value = self.request("rikyu/settle", json!({})).await?;
        if result["settled"] != true {
            return Err(StateFailure::SettleTimeout);
        }
        Ok(())
    }
    async fn snapshot(&self) -> Result<(Snapshot, u64), StateFailure> {
        #[derive(Deserialize)]
        struct Response {
            snapshot: Snapshot,
            cursor: u64,
        }
        let result: Response = self.request("rikyu/snapshot", json!({})).await?;
        Ok((result.snapshot, result.cursor))
    }
    async fn events(&self, since: u64) -> Result<Vec<Value>, StateFailure> {
        #[derive(Deserialize)]
        struct Response {
            events: Vec<Value>,
        }
        Ok(self
            .request::<Response>("rikyu/events", json!({"since":since}))
            .await?
            .events)
    }
}

pub struct NoState;
impl StateAdapter for NoState {
    fn available(&self) -> bool {
        false
    }
    async fn reset(&self, fixture: &str) -> Result<(), StateFailure> {
        if fixture == "empty" {
            Ok(())
        } else {
            Err(StateFailure::NoStateAdapter)
        }
    }
    async fn settle(&self) -> Result<(), StateFailure> {
        Ok(())
    }
    async fn snapshot(&self) -> Result<(Snapshot, u64), StateFailure> {
        Err(StateFailure::NoStateAdapter)
    }
    async fn events(&self, _: u64) -> Result<Vec<Value>, StateFailure> {
        Err(StateFailure::NoStateAdapter)
    }
}

/// The same synthetic store used by the sandbox, with no transport required.
pub type InMemorySynthetic = crate::sandbox::Sandbox;
impl StateAdapter for InMemorySynthetic {
    async fn reset(&self, fixture: &str) -> Result<(), StateFailure> {
        self.reset_fixture(fixture)
            .map_err(|_| StateFailure::FixtureUnsupported(fixture.into()))
    }
    async fn settle(&self) -> Result<(), StateFailure> {
        Ok(())
    }
    async fn snapshot(&self) -> Result<(Snapshot, u64), StateFailure> {
        let (snapshot, events) = self.evidence();
        Ok((snapshot, events.len() as u64))
    }
    async fn events(&self, since: u64) -> Result<Vec<Value>, StateFailure> {
        let (_, events) = self.evidence();
        let since = usize::try_from(since).map_err(|_| StateFailure::NoStateAdapter)?;
        events
            .get(since..)
            .map(<[Value]>::to_vec)
            .ok_or(StateFailure::NoStateAdapter)
    }
}
