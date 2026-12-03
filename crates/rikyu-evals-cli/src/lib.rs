// WHY: providers and paid/client orchestration sit above the reusable offline scorer and MCP adapter.
pub mod budget;
pub mod driver;
pub mod providers;
pub mod report;
pub mod executor;
pub mod s0;

pub type Result<T> = rikyu_evals_mcp::Result<T>;
pub mod release;

pub mod provenance;

pub mod qualification;

/// Source revision embedded at compilation; there is no runtime override.
pub const BUILD_REVISION: &str = env!("RIKYU_BUILD_REVISION");

pub mod pilot_report;

pub mod mcp;
pub mod operations;

pub mod principals;
pub mod probe;
