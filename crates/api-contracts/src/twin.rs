use chrono::{DateTime, Utc};
use sentineltwin_domain::DeviceTrustStatus;
use sentineltwin_graph::{
    GraphLimits, NodeKind, ReachableNode, RelationshipKind, RelationshipProvenance, RiskPath,
    SensorHealth, TwinNode, TwinRelationship,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaginationMeta {
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphLimitsDto {
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_traversal_depth: usize,
    pub max_visited_nodes: usize,
    pub max_evidence_per_edge: usize,
}

impl From<GraphLimits> for GraphLimitsDto {
    fn from(l: GraphLimits) -> Self {
        Self {
            max_nodes: l.max_nodes,
            max_edges: l.max_edges,
            max_traversal_depth: l.max_traversal_depth,
            max_visited_nodes: l.max_visited_nodes,
            max_evidence_per_edge: l.max_evidence_per_edge,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinNodeDto {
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

impl From<&TwinNode> for TwinNodeDto {
    fn from(n: &TwinNode) -> Self {
        Self {
            node_id: n.node_id.clone(),
            hostname: n.hostname.clone(),
            ip_addresses: n.ip_addresses.clone(),
            kind: n.kind,
            trust_status: n.trust_status,
            sensor_health: n.sensor_health,
            criticality: n.criticality,
            risk_score: n.risk_score,
            severity: n.severity.clone(),
            mitre_techniques: n.mitre_techniques.clone(),
            cyberdna_anomaly: n.cyberdna_anomaly,
            tags: n.tags.clone(),
            first_seen: n.first_seen,
            last_seen: n.last_seen,
        }
    }
}

impl From<TwinNode> for TwinNodeDto {
    fn from(n: TwinNode) -> Self {
        Self::from(&n)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinRelationshipDto {
    pub source_id: String,
    pub target_id: String,
    pub kind: RelationshipKind,
    pub provenance: RelationshipProvenance,
    pub confidence: f64,
    pub protocol: Option<String>,
    pub port: Option<u16>,
    pub evidence_count: usize,
    pub observation_count: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub valid_until: Option<DateTime<Utc>>,
}

impl From<&TwinRelationship> for TwinRelationshipDto {
    fn from(r: &TwinRelationship) -> Self {
        Self {
            source_id: r.source_id.clone(),
            target_id: r.target_id.clone(),
            kind: r.kind,
            provenance: r.provenance,
            confidence: r.confidence,
            protocol: r.protocol.clone(),
            port: r.port,
            evidence_count: r.evidence.len(),
            observation_count: r.observation_count,
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            valid_until: r.valid_until,
        }
    }
}

impl From<TwinRelationship> for TwinRelationshipDto {
    fn from(r: TwinRelationship) -> Self {
        Self::from(&r)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinTopologyResponse {
    pub org_id: Uuid,
    pub nodes: Vec<TwinNodeDto>,
    pub relationships: Vec<TwinRelationshipDto>,
    pub node_count: usize,
    pub relationship_count: usize,
    pub truncated: bool,
    pub limits: GraphLimitsDto,
    pub captured_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinNodeDetailResponse {
    pub org_id: Uuid,
    pub node: TwinNodeDto,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinRelationshipsResponse {
    pub org_id: Uuid,
    pub relationships: Vec<TwinRelationshipDto>,
    pub pagination: PaginationMeta,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinNeighborhoodResponse {
    pub org_id: Uuid,
    pub center: TwinNodeDto,
    pub neighbors: Vec<TwinNodeDto>,
    pub relationships: Vec<TwinRelationshipDto>,
    pub depth_requested: usize,
    pub depth_applied: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReachableNodeDto {
    pub node_id: String,
    pub hop_depth: usize,
    pub via_provenance: RelationshipProvenance,
    pub path_confidence: f64,
    pub risk_score: f64,
    pub criticality: u8,
}

impl From<ReachableNode> for ReachableNodeDto {
    fn from(r: ReachableNode) -> Self {
        Self {
            node_id: r.node_id,
            hop_depth: r.hop_depth,
            via_provenance: r.via_provenance,
            path_confidence: r.path_confidence,
            risk_score: r.risk_score,
            criticality: r.criticality,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinReachabilityResponse {
    pub org_id: Uuid,
    pub origin_id: String,
    pub depth_requested: Option<usize>,
    pub depth_applied: usize,
    pub reachable_count: usize,
    pub reachable: Vec<ReachableNodeDto>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskPathDto {
    pub target_id: String,
    pub hops: Vec<String>,
    pub path_confidence: f64,
    pub path_risk_score: f64,
    pub cost: f64,
}

impl From<RiskPath> for RiskPathDto {
    fn from(p: RiskPath) -> Self {
        Self {
            target_id: p.target_id,
            hops: p.hops,
            path_confidence: p.path_confidence,
            path_risk_score: p.path_risk_score,
            cost: p.cost,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinRiskPathsResponse {
    pub org_id: Uuid,
    pub origin_id: String,
    pub depth_requested: Option<usize>,
    pub depth_applied: usize,
    pub reachable_count: usize,
    pub max_hop_depth: usize,
    pub critical_targets: Vec<String>,
    pub top_risk_paths: Vec<RiskPathDto>,
    pub aggregate_blast_score: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwinComponentsResponse {
    pub org_id: Uuid,
    pub component_count: usize,
    pub components: Vec<Vec<String>>,
    pub pagination: PaginationMeta,
}
