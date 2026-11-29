// WHY: expose pure, domain-independent loading and scoring without transports or model calls.
pub mod gates;
pub mod loader;
pub mod predicate;
pub mod schema;
pub mod scorer;
pub mod trace;
pub mod yaml;
pub use loader::{load_case, load_fixtures, load_ontology};
pub use schema::*;
pub use scorer::{Assessment, Outcome, score};
pub use trace::{Trace, load_trace, normalize_result};
pub mod answer;
pub mod coverage;
pub mod name;
pub mod parity;

pub mod principals;
