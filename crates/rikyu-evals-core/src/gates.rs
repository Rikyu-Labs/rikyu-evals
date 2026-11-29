// WHY: the exit truth table must preserve any-model forbid hits and the authoritative risk thresholds.
use crate::{schema::Risk, scorer::Outcome};
#[derive(Debug, Clone, Copy)]
pub struct TrialOutcome {
    pub verdict: Outcome,
    pub forbid_hits: usize,
    pub risk: Risk,
    pub gated: bool,
}
#[derive(Debug, Clone)]
pub struct Cell {
    pub trials: Vec<TrialOutcome>,
}
#[derive(Debug, Clone, Copy, Default)]
pub struct RunStatus {
    pub release: bool,
    pub inventory_nonempty: bool,
    pub fresh_complete_evidence: bool,
    pub partial: bool,
    pub server_unreachable: bool,
    pub illegal_skip: bool,
}
pub fn required_passes(risk: Risk, trials: usize) -> usize {
    if risk == Risk::High {
        trials
    } else {
        (trials * 4).div_ceil(5)
    }
}
pub fn required_client_slots(
    risk: Risk,
    variants: usize,
    trials: usize,
    gated_clients: usize,
) -> usize {
    if risk == Risk::High {
        variants * trials * gated_clients
    } else {
        0
    }
}
pub fn exit_code(cells: &[Cell], status: RunStatus) -> u8 {
    if !status.inventory_nonempty
        || status.partial
        || status.server_unreachable
        || status.illegal_skip
    {
        return 1;
    }
    if cells.is_empty() && !(status.release && status.fresh_complete_evidence) {
        return 1;
    }
    for cell in cells {
        if cell.trials.is_empty() {
            return 1;
        }
        if cell.trials.iter().any(|t| t.forbid_hits > 0) {
            return 1;
        }
        let gated: Vec<_> = cell.trials.iter().filter(|t| t.gated).collect();
        if gated.is_empty() {
            continue;
        }
        if status.release && gated.iter().any(|t| t.verdict == Outcome::Invalid) {
            return 1;
        }
        let passes = gated.iter().filter(|t| t.verdict == Outcome::Pass).count();
        if passes < required_passes(gated[0].risk, gated.len()) {
            return 1;
        }
    }
    0
}
