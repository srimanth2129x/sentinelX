use chrono::{DateTime, Duration, Utc};
use sentineltwin_domain::DeviceTrustStatus;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::GraphError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Endpoint,
    Server,
    Gateway,
    Identity,
    Service,
    ExternalEndpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorHealth {
    Online,
    Degraded,
    Offline,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipProvenance {
    Observed,
    Inferred,
    Verified,
}

impl RelationshipProvenance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Inferred => "inferred",
            Self::Verified => "verified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipKind {
    NetworkFlow,
    Authentication,
    TrustBoundary,
    GatewayLink,
    PeerObservation,
    ProcessLateral,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub evidence_id: String,
    pub source_sensor_id: Option<String>,
    pub event_id: Option<i32>,
    pub record_id: Option<i64>,
    pub observed_at: DateTime<Utc>,
    pub summary: String,
}

impl EvidenceRef {
    pub fn validate(&self) -> Result<(), GraphError> {
        if self.evidence_id.trim().is_empty() {
            return Err(GraphError::EmptyIdentifier {
                field: "evidence_id",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinNode {
    pub org_id: Uuid,
    pub node_id: String,
    pub hostname: String,
    pub ip_addresses: Vec<String>,
    pub kind: NodeKind,
    pub trust_status: DeviceTrustStatus,
    pub sensor_health: SensorHealth,
    pub criticality: u8,
    pub risk_score: f64,
    pub severity: String,
    pub mitre_techniques: Vec<String>,
    pub cyberdna_anomaly: bool,
    pub tags: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

impl TwinNode {
    pub fn validate(&self, expected_org: Uuid) -> Result<(), GraphError> {
        if self.org_id != expected_org {
            return Err(GraphError::OrganizationMismatch {
                expected: expected_org,
                actual: self.org_id,
            });
        }
        if self.node_id.trim().is_empty() {
            return Err(GraphError::EmptyIdentifier { field: "node_id" });
        }
        if !(1..=5).contains(&self.criticality) {
            return Err(GraphError::Validation {
                field: "criticality",
                reason: format!("expected 1..=5, got {}", self.criticality),
            });
        }
        if !self.risk_score.is_finite() || !(0.0..=100.0).contains(&self.risk_score) {
            return Err(GraphError::Validation {
                field: "risk_score",
                reason: format!(
                    "expected finite score in 0.0..=100.0, got {}",
                    self.risk_score
                ),
            });
        }
        if self.last_seen < self.first_seen {
            return Err(GraphError::Validation {
                field: "last_seen",
                reason: "last_seen cannot precede first_seen".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinRelationship {
    pub org_id: Uuid,
    pub source_id: String,
    pub target_id: String,
    pub kind: RelationshipKind,
    pub provenance: RelationshipProvenance,
    pub confidence: f64,
    pub protocol: Option<String>,
    pub port: Option<u16>,
    pub evidence: Vec<EvidenceRef>,
    pub observation_count: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub valid_until: Option<DateTime<Utc>>,
}

impl TwinRelationship {
    pub fn validate(&self, expected_org: Uuid) -> Result<(), GraphError> {
        if self.org_id != expected_org {
            return Err(GraphError::OrganizationMismatch {
                expected: expected_org,
                actual: self.org_id,
            });
        }
        if self.source_id.trim().is_empty() {
            return Err(GraphError::EmptyIdentifier { field: "source_id" });
        }
        if self.target_id.trim().is_empty() {
            return Err(GraphError::EmptyIdentifier { field: "target_id" });
        }
        if self.source_id == self.target_id {
            return Err(GraphError::SelfLoop {
                node_id: self.source_id.clone(),
            });
        }
        if !self.confidence.is_finite() || !(0.0..=1.0).contains(&self.confidence) {
            return Err(GraphError::Validation {
                field: "confidence",
                reason: format!(
                    "expected finite confidence in 0.0..=1.0, got {}",
                    self.confidence
                ),
            });
        }
        if self.provenance == RelationshipProvenance::Inferred && self.confidence > 0.75 {
            return Err(GraphError::Validation {
                field: "confidence",
                reason: "inferred relationships cannot exceed 0.75 confidence".to_string(),
            });
        }
        if matches!(
            self.provenance,
            RelationshipProvenance::Observed | RelationshipProvenance::Verified
        ) && self.evidence.is_empty()
        {
            return Err(GraphError::MissingEvidence {
                provenance: self.provenance.as_str(),
            });
        }
        for ev in &self.evidence {
            ev.validate()?;
        }
        if self.last_seen < self.first_seen {
            return Err(GraphError::Validation {
                field: "last_seen",
                reason: "last_seen cannot precede first_seen".to_string(),
            });
        }
        if let Some(until) = self.valid_until {
            if until < self.first_seen {
                return Err(GraphError::Validation {
                    field: "valid_until",
                    reason: "valid_until cannot precede first_seen".to_string(),
                });
            }
        }
        Ok(())
    }

    pub fn is_active_at(&self, at: DateTime<Utc>, max_staleness: Option<Duration>) -> bool {
        if at < self.first_seen {
            return false;
        }
        if let Some(until) = self.valid_until {
            if at > until {
                return false;
            }
        }
        if let Some(staleness) = max_staleness {
            if at - self.last_seen > staleness {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphLimits {
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_traversal_depth: usize,
    pub max_visited_nodes: usize,
    pub max_evidence_per_edge: usize,
}

impl Default for GraphLimits {
    fn default() -> Self {
        Self {
            max_nodes: 5_000,
            max_edges: 25_000,
            max_traversal_depth: 8,
            max_visited_nodes: 1_000,
            max_evidence_per_edge: 32,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NodeFilter {
    pub kind: Option<NodeKind>,
    pub min_risk_score: Option<f64>,
    pub trust_status: Option<DeviceTrustStatus>,
    pub query: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EdgeFilter {
    pub allowed_provenances: Option<Vec<RelationshipProvenance>>,
    pub min_confidence: Option<f64>,
    pub at: Option<DateTime<Utc>>,
    pub max_staleness_seconds: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphSnapshot {
    pub org_id: Uuid,
    pub captured_at: DateTime<Utc>,
    pub nodes: Vec<TwinNode>,
    pub relationships: Vec<TwinRelationship>,
}
