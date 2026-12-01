//! Pure 3-way reconciliation planner operating on validated snapshots without OS I/O.

architecture_component!(Plan);

mod active;
mod batch;
mod model;

pub use self::active::plan_reconciliation;
pub use self::model::{
    CommandKind, DriftDetail, EvaluationReport, FileEvaluation, FileOutcome, LoadedSnapshot,
    NonEmptyRelPaths, PlanCommand, PlanError, PlanOutcome, PlanRequest, ResetScope,
};
