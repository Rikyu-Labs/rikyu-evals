// WHY: every attempted API request consumes the shared cap before transport, including failures.
use serde::{Deserialize, Serialize};

#[derive(Debug, Default)]
pub struct Budget {
    pub attempted: usize,
    pub max_calls: usize,
}
impl Budget {
    pub fn new(max_calls: usize) -> Self {
        Self {
            attempted: 0,
            max_calls,
        }
    }
    pub fn acquire(&mut self) -> Result<(), &'static str> {
        if self.attempted >= self.max_calls {
            return Err("request cap reached");
        }
        self.attempted += 1;
        Ok(())
    }
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Plan {
    pub cases: usize,
    pub variants: usize,
    pub models: usize,
    pub trials: usize,
    pub max_turns: usize,
    pub planned_requests: usize,
    pub upper_bound_requests: usize,
}
impl Plan {
    pub fn new(
        cases: usize,
        variants: usize,
        models: usize,
        trials: usize,
        max_turns: usize,
    ) -> crate::Result<Self> {
        if cases == 0 || variants == 0 || models == 0 || trials == 0 || max_turns == 0 {
            return Err("plan dimensions must be greater than zero".into());
        }
        let planned_requests = variants
            .checked_mul(models)
            .and_then(|n| n.checked_mul(trials))
            .ok_or("plan overflow")?;
        let upper_bound_requests = planned_requests
            .checked_mul(max_turns)
            .ok_or("plan overflow")?;
        Ok(Self {
            cases,
            variants,
            models,
            trials,
            max_turns,
            planned_requests,
            upper_bound_requests,
        })
    }
}
