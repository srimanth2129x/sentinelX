use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq)]
pub enum GraphError {
    #[error("invalid identifier for {field}: must be non-empty")]
    EmptyIdentifier { field: &'static str },

    #[error("organization mismatch: graph belongs to {expected}, got {actual}")]
    OrganizationMismatch { expected: Uuid, actual: Uuid },

    #[error("self-loop relationship is not permitted for node '{node_id}'")]
    SelfLoop { node_id: String },

    #[error("node '{node_id}' not found in organization {org_id}")]
    NodeNotFound { org_id: Uuid, node_id: String },

    #[error("invalid {field}: {reason}")]
    Validation { field: &'static str, reason: String },

    #[error("relationship provenance '{provenance}' requires at least one evidence reference")]
    MissingEvidence { provenance: &'static str },

    #[error("graph capacity exceeded for {resource}: limit is {limit}")]
    CapacityExceeded {
        resource: &'static str,
        limit: usize,
    },
}
