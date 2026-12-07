use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Duration, Utc};
use petgraph::stable_graph::{EdgeIndex, NodeIndex, StableDiGraph};
use petgraph::visit::{EdgeRef, IntoEdgeReferences};
use petgraph::Direction;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::GraphError;
use crate::model::{
    EdgeFilter, GraphLimits, GraphSnapshot, NodeFilter, NodeKind, RelationshipKind,
    RelationshipProvenance, TwinNode, TwinRelationship,
};

type EdgeKey = (
    String,
    String,
    RelationshipKind,
    Option<String>,
    Option<u16>,
);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReachableNode {
    pub node_id: String,
    pub hop_depth: usize,
    pub via_provenance: RelationshipProvenance,
    pub path_confidence: f64,
    pub risk_score: f64,
    pub criticality: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskPath {
    pub target_id: String,
    pub hops: Vec<String>,
    pub path_confidence: f64,
    pub path_risk_score: f64,
    pub cost: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathAnalysisResult {
    pub org_id: Uuid,
    pub origin_id: String,
    pub reachable_count: usize,
    pub max_hop_depth: usize,
    pub critical_targets: Vec<String>,
    pub top_risk_paths: Vec<RiskPath>,
    pub aggregate_blast_score: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DegreeCentralityEntry {
    pub node_id: String,
    pub in_degree: usize,
    pub out_degree: usize,
    pub total_degree: usize,
    pub normalized_centrality: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubgraphView {
    pub org_id: Uuid,
    pub center_id: String,
    pub nodes: Vec<TwinNode>,
    pub relationships: Vec<TwinRelationship>,
}

/// Multi-tenant registry isolating one `OrgTwinGraph` per `org_id`.
#[derive(Debug, Default)]
pub struct TwinGraphRegistry {
    limits: GraphLimits,
    orgs: RwLock<HashMap<Uuid, Arc<RwLock<OrgTwinGraph>>>>,
}

impl TwinGraphRegistry {
    pub fn new(limits: GraphLimits) -> Self {
        Self {
            limits,
            orgs: RwLock::new(HashMap::new()),
        }
    }

    pub fn get_or_create_org(&self, org_id: Uuid) -> Arc<RwLock<OrgTwinGraph>> {
        {
            let map = self.orgs.read().expect("TwinGraphRegistry RwLock poisoned");
            if let Some(existing) = map.get(&org_id) {
                return Arc::clone(existing);
            }
        }
        let mut map = self
            .orgs
            .write()
            .expect("TwinGraphRegistry RwLock poisoned");
        Arc::clone(
            map.entry(org_id)
                .or_insert_with(|| Arc::new(RwLock::new(OrgTwinGraph::new(org_id, self.limits)))),
        )
    }

    pub fn get_org(&self, org_id: Uuid) -> Option<Arc<RwLock<OrgTwinGraph>>> {
        self.orgs
            .read()
            .expect("TwinGraphRegistry RwLock poisoned")
            .get(&org_id)
            .map(Arc::clone)
    }

    pub fn org_count(&self) -> usize {
        self.orgs
            .read()
            .expect("TwinGraphRegistry RwLock poisoned")
            .len()
    }
}

/// Authoritative, organization-scoped Digital Twin graph backed by `petgraph::StableDiGraph`.
#[derive(Debug)]
pub struct OrgTwinGraph {
    org_id: Uuid,
    limits: GraphLimits,
    graph: StableDiGraph<TwinNode, TwinRelationship>,
    node_index: HashMap<String, NodeIndex>,
    edge_index: HashMap<EdgeKey, EdgeIndex>,
}

impl OrgTwinGraph {
    pub fn new(org_id: Uuid, limits: GraphLimits) -> Self {
        Self {
            org_id,
            limits,
            graph: StableDiGraph::new(),
            node_index: HashMap::new(),
            edge_index: HashMap::new(),
        }
    }

    pub fn org_id(&self) -> Uuid {
        self.org_id
    }

    pub fn limits(&self) -> GraphLimits {
        self.limits
    }

    pub fn node_count(&self) -> usize {
        self.graph.node_count()
    }

    pub fn edge_count(&self) -> usize {
        self.graph.edge_count()
    }

    pub fn get_node(&self, node_id: &str) -> Option<&TwinNode> {
        self.node_index
            .get(node_id)
            .and_then(|idx| self.graph.node_weight(*idx))
    }

    /// Reconstructs an `OrgTwinGraph` from a persisted `GraphSnapshot`.
    pub fn from_snapshot(snapshot: GraphSnapshot, limits: GraphLimits) -> Result<Self, GraphError> {
        let mut graph = Self::new(snapshot.org_id, limits);
        for node in snapshot.nodes {
            graph.upsert_node(node)?;
        }
        for rel in snapshot.relationships {
            graph.upsert_relationship(rel)?;
        }
        Ok(graph)
    }

    /// Exports a deterministic snapshot suitable for persistence.
    pub fn snapshot(&self, captured_at: DateTime<Utc>) -> GraphSnapshot {
        let mut nodes: Vec<TwinNode> = self.graph.node_weights().cloned().collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        let mut relationships: Vec<TwinRelationship> = self.graph.edge_weights().cloned().collect();
        relationships.sort_by(|a, b| {
            (&a.source_id, &a.target_id, a.kind, &a.protocol, a.port).cmp(&(
                &b.source_id,
                &b.target_id,
                b.kind,
                &b.protocol,
                b.port,
            ))
        });

        GraphSnapshot {
            org_id: self.org_id,
            captured_at,
            nodes,
            relationships,
        }
    }

    /// Inserts or updates a validated node in this organization's graph.
    pub fn upsert_node(&mut self, mut node: TwinNode) -> Result<(), GraphError> {
        node.validate(self.org_id)?;

        if let Some(&idx) = self.node_index.get(&node.node_id) {
            if let Some(existing) = self.graph.node_weight_mut(idx) {
                existing.hostname = node.hostname;
                for ip in node.ip_addresses {
                    if !existing.ip_addresses.contains(&ip) {
                        existing.ip_addresses.push(ip);
                    }
                }
                existing.kind = node.kind;
                existing.trust_status = node.trust_status;
                existing.sensor_health = node.sensor_health;
                existing.criticality = node.criticality;
                existing.risk_score = node.risk_score;
                existing.severity = node.severity;
                for tid in node.mitre_techniques {
                    if !existing.mitre_techniques.contains(&tid) {
                        existing.mitre_techniques.push(tid);
                    }
                }
                existing.cyberdna_anomaly |= node.cyberdna_anomaly;
                for tag in node.tags {
                    if !existing.tags.contains(&tag) {
                        existing.tags.push(tag);
                    }
                }
                if node.first_seen < existing.first_seen {
                    existing.first_seen = node.first_seen;
                }
                if node.last_seen > existing.last_seen {
                    existing.last_seen = node.last_seen;
                }
            }
            return Ok(());
        }

        if self.graph.node_count() >= self.limits.max_nodes {
            return Err(GraphError::CapacityExceeded {
                resource: "nodes",
                limit: self.limits.max_nodes,
            });
        }

        dedup_preserve_order(&mut node.ip_addresses);
        dedup_preserve_order(&mut node.mitre_techniques);
        dedup_preserve_order(&mut node.tags);

        let id = node.node_id.clone();
        let idx = self.graph.add_node(node);
        self.node_index.insert(id, idx);
        Ok(())
    }

    /// Inserts or merges a validated, evidence-backed relationship between two existing nodes.
    pub fn upsert_relationship(&mut self, mut rel: TwinRelationship) -> Result<(), GraphError> {
        rel.validate(self.org_id)?;

        let src_idx =
            *self
                .node_index
                .get(&rel.source_id)
                .ok_or_else(|| GraphError::NodeNotFound {
                    org_id: self.org_id,
                    node_id: rel.source_id.clone(),
                })?;
        let dst_idx =
            *self
                .node_index
                .get(&rel.target_id)
                .ok_or_else(|| GraphError::NodeNotFound {
                    org_id: self.org_id,
                    node_id: rel.target_id.clone(),
                })?;

        let key: EdgeKey = (
            rel.source_id.clone(),
            rel.target_id.clone(),
            rel.kind,
            rel.protocol.clone(),
            rel.port,
        );

        if let Some(&e_idx) = self.edge_index.get(&key) {
            if let Some(existing) = self.graph.edge_weight_mut(e_idx) {
                existing.provenance = promote_provenance(existing.provenance, rel.provenance);
                existing.confidence = existing.confidence.max(rel.confidence);
                if existing.provenance == RelationshipProvenance::Inferred {
                    existing.confidence = existing.confidence.min(0.75);
                }
                existing.observation_count = existing
                    .observation_count
                    .saturating_add(rel.observation_count.max(1));
                if rel.first_seen < existing.first_seen {
                    existing.first_seen = rel.first_seen;
                }
                if rel.last_seen > existing.last_seen {
                    existing.last_seen = rel.last_seen;
                }
                existing.valid_until = match (existing.valid_until, rel.valid_until) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, b) => b,
                };
                for ev in rel.evidence {
                    if !existing
                        .evidence
                        .iter()
                        .any(|e| e.evidence_id == ev.evidence_id)
                    {
                        existing.evidence.push(ev);
                    }
                }
                if existing.evidence.len() > self.limits.max_evidence_per_edge {
                    let excess = existing.evidence.len() - self.limits.max_evidence_per_edge;
                    existing.evidence.drain(0..excess);
                }
            }
            return Ok(());
        }

        if self.graph.edge_count() >= self.limits.max_edges {
            return Err(GraphError::CapacityExceeded {
                resource: "edges",
                limit: self.limits.max_edges,
            });
        }

        if rel.evidence.len() > self.limits.max_evidence_per_edge {
            let excess = rel.evidence.len() - self.limits.max_evidence_per_edge;
            rel.evidence.drain(0..excess);
        }
        rel.observation_count = rel.observation_count.max(1);

        let e_idx = self.graph.add_edge(src_idx, dst_idx, rel);
        self.edge_index.insert(key, e_idx);
        Ok(())
    }

    pub fn query_nodes(&self, filter: &NodeFilter) -> Vec<TwinNode> {
        let q = filter.query.as_ref().map(|s| s.to_ascii_lowercase());
        let mut results: Vec<TwinNode> = self
            .graph
            .node_weights()
            .filter(|n| filter.kind.is_none_or(|k| n.kind == k))
            .filter(|n| filter.min_risk_score.is_none_or(|min| n.risk_score >= min))
            .filter(|n| filter.trust_status.is_none_or(|t| n.trust_status == t))
            .filter(|n| {
                q.as_ref().is_none_or(|needle| {
                    n.node_id.to_ascii_lowercase().contains(needle)
                        || n.hostname.to_ascii_lowercase().contains(needle)
                        || n.ip_addresses
                            .iter()
                            .any(|ip| ip.to_ascii_lowercase().contains(needle))
                        || n.tags
                            .iter()
                            .any(|t| t.to_ascii_lowercase().contains(needle))
                })
            })
            .cloned()
            .collect();
        results.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        results
    }

    pub fn query_relationships(&self, filter: &EdgeFilter) -> Vec<TwinRelationship> {
        let mut results: Vec<TwinRelationship> = self
            .graph
            .edge_weights()
            .filter(|e| edge_matches_filter(e, filter))
            .cloned()
            .collect();
        results.sort_by(|a, b| {
            (&a.source_id, &a.target_id, a.kind, &a.protocol, a.port).cmp(&(
                &b.source_id,
                &b.target_id,
                b.kind,
                &b.protocol,
                b.port,
            ))
        });
        results
    }

    /// Bounded, deterministic BFS reachability from `origin_id`.
    pub fn reachable_from(
        &self,
        origin_id: &str,
        max_depth: Option<usize>,
        edge_filter: &EdgeFilter,
    ) -> Result<Vec<ReachableNode>, GraphError> {
        let origin_idx =
            *self
                .node_index
                .get(origin_id)
                .ok_or_else(|| GraphError::NodeNotFound {
                    org_id: self.org_id,
                    node_id: origin_id.to_string(),
                })?;

        let depth_limit = max_depth
            .unwrap_or(self.limits.max_traversal_depth)
            .min(self.limits.max_traversal_depth);

        let mut visited: HashSet<NodeIndex> = HashSet::new();
        visited.insert(origin_idx);

        let mut queue: VecDeque<(NodeIndex, usize, f64)> = VecDeque::new();
        queue.push_back((origin_idx, 0, 1.0));

        let mut out = Vec::new();

        while let Some((curr_idx, depth, acc_conf)) = queue.pop_front() {
            if depth >= depth_limit || visited.len() >= self.limits.max_visited_nodes {
                continue;
            }

            let mut neighbors: Vec<(String, NodeIndex, &TwinRelationship)> = self
                .graph
                .edges_directed(curr_idx, Direction::Outgoing)
                .filter(|er| edge_matches_filter(er.weight(), edge_filter))
                .filter_map(|er| {
                    let target_idx = er.target();
                    self.graph
                        .node_weight(target_idx)
                        .map(|nw| (nw.node_id.clone(), target_idx, er.weight()))
                })
                .collect();

            neighbors.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| b.2.confidence.total_cmp(&a.2.confidence))
            });

            for (_, next_idx, rel) in neighbors {
                if visited.len() >= self.limits.max_visited_nodes {
                    break;
                }
                if visited.insert(next_idx) {
                    let next_conf = (acc_conf * rel.confidence).clamp(0.0, 1.0);
                    let target_node = &self.graph[next_idx];
                    out.push(ReachableNode {
                        node_id: target_node.node_id.clone(),
                        hop_depth: depth + 1,
                        via_provenance: rel.provenance,
                        path_confidence: next_conf,
                        risk_score: target_node.risk_score,
                        criticality: target_node.criticality,
                    });
                    queue.push_back((next_idx, depth + 1, next_conf));
                }
            }
        }

        Ok(out)
    }

    /// Bounded, deterministic Dijkstra risk-aware path analysis from `origin_id`.
    pub fn analyze_risk_paths(
        &self,
        origin_id: &str,
        max_depth: Option<usize>,
        top_k: usize,
        edge_filter: &EdgeFilter,
    ) -> Result<PathAnalysisResult, GraphError> {
        let origin_idx =
            *self
                .node_index
                .get(origin_id)
                .ok_or_else(|| GraphError::NodeNotFound {
                    org_id: self.org_id,
                    node_id: origin_id.to_string(),
                })?;

        let depth_limit = max_depth
            .unwrap_or(self.limits.max_traversal_depth)
            .min(self.limits.max_traversal_depth);

        // Track best cost per (NodeIndex, hops) so a long-hop path cannot prune a
        // shorter-hop path through the same intermediate node within `depth_limit`.
        let mut dist: HashMap<(NodeIndex, usize), f64> = HashMap::new();
        let mut parent: HashMap<(NodeIndex, usize), (NodeIndex, usize, f64)> = HashMap::new();
        let mut visited_nodes: HashSet<NodeIndex> = HashSet::new();
        let mut heap: BinaryHeap<DijkstraState> = BinaryHeap::new();

        dist.insert((origin_idx, 0), 0.0);
        visited_nodes.insert(origin_idx);
        heap.push(DijkstraState {
            cost: 0.0,
            hops: 0,
            node_idx: origin_idx,
            node_id: origin_id.to_string(),
        });

        while let Some(state) = heap.pop() {
            if let Some(&best) = dist.get(&(state.node_idx, state.hops)) {
                if state.cost > best + 1e-12 {
                    continue;
                }
            }
            if state.hops >= depth_limit {
                continue;
            }

            let mut outgoing: Vec<_> = self
                .graph
                .edges_directed(state.node_idx, Direction::Outgoing)
                .filter(|er| edge_matches_filter(er.weight(), edge_filter))
                .filter_map(|er| {
                    self.graph
                        .node_weight(er.target())
                        .map(|n| (n.node_id.clone(), er.target(), er.weight(), n))
                })
                .collect();
            outgoing.sort_by(|a, b| a.0.cmp(&b.0));

            for (next_id, next_idx, rel, target_node) in outgoing {
                if visited_nodes.len() >= self.limits.max_visited_nodes
                    && !visited_nodes.contains(&next_idx)
                {
                    continue;
                }
                let next_hops = state.hops + 1;
                let step_cost = edge_risk_cost(rel, target_node);
                let next_cost = state.cost + step_cost;
                let is_better = dist
                    .get(&(next_idx, next_hops))
                    .is_none_or(|&prev| next_cost + 1e-12 < prev);
                if is_better {
                    visited_nodes.insert(next_idx);
                    dist.insert((next_idx, next_hops), next_cost);
                    parent.insert(
                        (next_idx, next_hops),
                        (state.node_idx, state.hops, rel.confidence),
                    );
                    heap.push(DijkstraState {
                        cost: next_cost,
                        hops: next_hops,
                        node_idx: next_idx,
                        node_id: next_id,
                    });
                }
            }
        }

        let mut best_by_target: HashMap<NodeIndex, (usize, f64)> = HashMap::new();
        for (&(node_idx, hops), &cost) in &dist {
            if node_idx == origin_idx {
                continue;
            }
            let replace = best_by_target
                .get(&node_idx)
                .is_none_or(|&(prev_h, prev_c)| cost + 1e-12 < prev_c || ((cost - prev_c).abs() <= 1e-12 && hops < prev_h));
            if replace {
                best_by_target.insert(node_idx, (hops, cost));
            }
        }

        let mut paths = Vec::new();
        let mut critical_targets = Vec::new();
        let mut max_hop_depth = 0usize;

        for (target_idx, (hop_count, cost)) in best_by_target {
            let target_node = &self.graph[target_idx];
            max_hop_depth = max_hop_depth.max(hop_count);

            let mut rev_hops = Vec::with_capacity(hop_count + 1);
            let mut path_conf = 1.0_f64;
            let mut cur_idx = target_idx;
            let mut cur_h = hop_count;
            rev_hops.push(self.graph[cur_idx].node_id.clone());
            while let Some(&(prev_idx, prev_h, edge_conf)) = parent.get(&(cur_idx, cur_h)) {
                path_conf *= edge_conf;
                rev_hops.push(self.graph[prev_idx].node_id.clone());
                cur_idx = prev_idx;
                cur_h = prev_h;
            }
            rev_hops.reverse();

            if target_node.criticality >= 4
                || matches!(target_node.kind, NodeKind::Server | NodeKind::Gateway)
            {
                critical_targets.push(target_node.node_id.clone());
            }

            let path_risk_score = ((target_node.risk_score * 0.5)
                + (target_node.criticality as f64 * 10.0))
                * path_conf;

            paths.push(RiskPath {
                target_id: target_node.node_id.clone(),
                hops: rev_hops,
                path_confidence: path_conf,
                path_risk_score: path_risk_score.min(100.0),
                cost,
            });
        }

        critical_targets.sort();
        paths.sort_by(|a, b| {
            b.path_risk_score
                .total_cmp(&a.path_risk_score)
                .then_with(|| a.target_id.cmp(&b.target_id))
        });

        let reachable_count = paths.len();
        let aggregate_blast_score = (reachable_count as f64 * 8.0
            + critical_targets.len() as f64 * 20.0
            + paths.first().map_or(0.0, |p| p.path_risk_score * 0.3))
        .min(100.0);

        paths.truncate(top_k.max(1));

        Ok(PathAnalysisResult {
            org_id: self.org_id,
            origin_id: origin_id.to_string(),
            reachable_count,
            max_hop_depth,
            critical_targets,
            top_risk_paths: paths,
            aggregate_blast_score,
        })
    }

    /// Computes weakly connected components (treating active relationships as undirected).
    pub fn connected_components(&self, edge_filter: &EdgeFilter) -> Vec<Vec<String>> {
        let mut all_nodes: Vec<(String, NodeIndex)> = self
            .graph
            .node_indices()
            .map(|idx| (self.graph[idx].node_id.clone(), idx))
            .collect();
        all_nodes.sort_by(|a, b| a.0.cmp(&b.0));

        let mut visited = HashSet::new();
        let mut components = Vec::new();

        for (_, start_idx) in all_nodes {
            if !visited.insert(start_idx) {
                continue;
            }
            let mut comp = Vec::new();
            let mut queue = VecDeque::new();
            queue.push_back(start_idx);

            while let Some(curr) = queue.pop_front() {
                comp.push(self.graph[curr].node_id.clone());
                for dir in [Direction::Outgoing, Direction::Incoming] {
                    for er in self.graph.edges_directed(curr, dir) {
                        if !edge_matches_filter(er.weight(), edge_filter) {
                            continue;
                        }
                        let other = if dir == Direction::Outgoing {
                            er.target()
                        } else {
                            er.source()
                        };
                        if visited.insert(other) {
                            queue.push_back(other);
                        }
                    }
                }
            }
            comp.sort();
            components.push(comp);
        }

        components
    }

    /// Computes in-degree, out-degree, and normalized degree centrality over active edges.
    pub fn degree_centrality(&self, edge_filter: &EdgeFilter) -> Vec<DegreeCentralityEntry> {
        let n = self.graph.node_count();
        let denom = if n > 1 { (n - 1) as f64 } else { 1.0 };

        let mut entries: Vec<DegreeCentralityEntry> = self
            .graph
            .node_indices()
            .map(|idx| {
                let in_deg = self
                    .graph
                    .edges_directed(idx, Direction::Incoming)
                    .filter(|er| edge_matches_filter(er.weight(), edge_filter))
                    .count();
                let out_deg = self
                    .graph
                    .edges_directed(idx, Direction::Outgoing)
                    .filter(|er| edge_matches_filter(er.weight(), edge_filter))
                    .count();
                let total = in_deg + out_deg;
                DegreeCentralityEntry {
                    node_id: self.graph[idx].node_id.clone(),
                    in_degree: in_deg,
                    out_degree: out_deg,
                    total_degree: total,
                    normalized_centrality: (total as f64) / denom,
                }
            })
            .collect();

        entries.sort_by(|a, b| {
            b.total_degree
                .cmp(&a.total_degree)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        entries
    }

    /// Extracts a bounded k-hop ego subgraph around `center_id`.
    pub fn subgraph_around(
        &self,
        center_id: &str,
        hops: usize,
        edge_filter: &EdgeFilter,
    ) -> Result<SubgraphView, GraphError> {
        let center_idx =
            *self
                .node_index
                .get(center_id)
                .ok_or_else(|| GraphError::NodeNotFound {
                    org_id: self.org_id,
                    node_id: center_id.to_string(),
                })?;

        let hop_limit = hops.min(self.limits.max_traversal_depth);
        let mut visited: HashSet<NodeIndex> = HashSet::new();
        visited.insert(center_idx);

        let mut queue = VecDeque::new();
        queue.push_back((center_idx, 0usize));

        while let Some((curr, d)) = queue.pop_front() {
            if d >= hop_limit || visited.len() >= self.limits.max_visited_nodes {
                continue;
            }
            for dir in [Direction::Outgoing, Direction::Incoming] {
                for er in self.graph.edges_directed(curr, dir) {
                    if !edge_matches_filter(er.weight(), edge_filter) {
                        continue;
                    }
                    let other = if dir == Direction::Outgoing {
                        er.target()
                    } else {
                        er.source()
                    };
                    if visited.len() < self.limits.max_visited_nodes && visited.insert(other) {
                        queue.push_back((other, d + 1));
                    }
                }
            }
        }

        let mut nodes: Vec<TwinNode> = visited.iter().map(|idx| self.graph[*idx].clone()).collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        let mut relationships: Vec<TwinRelationship> = self
            .graph
            .edge_references()
            .filter(|er| {
                visited.contains(&er.source())
                    && visited.contains(&er.target())
                    && edge_matches_filter(er.weight(), edge_filter)
            })
            .map(|er| er.weight().clone())
            .collect();
        relationships.sort_by(|a, b| {
            (&a.source_id, &a.target_id, a.kind, &a.protocol, a.port).cmp(&(
                &b.source_id,
                &b.target_id,
                b.kind,
                &b.protocol,
                b.port,
            ))
        });

        Ok(SubgraphView {
            org_id: self.org_id,
            center_id: center_id.to_string(),
            nodes,
            relationships,
        })
    }
}

#[derive(Debug, Clone)]
struct DijkstraState {
    cost: f64,
    hops: usize,
    node_idx: NodeIndex,
    node_id: String,
}

impl PartialEq for DijkstraState {
    fn eq(&self, other: &Self) -> bool {
        self.cost == other.cost && self.node_id == other.node_id
    }
}

impl Eq for DijkstraState {}

impl Ord for DijkstraState {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap by cost, then lexicographical tie-breaker
        other
            .cost
            .total_cmp(&self.cost)
            .then_with(|| other.node_id.cmp(&self.node_id))
    }
}

impl PartialOrd for DijkstraState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn edge_risk_cost(rel: &TwinRelationship, target: &TwinNode) -> f64 {
    let conf = rel.confidence.max(0.05);
    let attr = 1.0 + (target.risk_score / 100.0) + (target.criticality as f64 / 5.0);
    1.0 / (conf * attr)
}

fn edge_matches_filter(edge: &TwinRelationship, filter: &EdgeFilter) -> bool {
    if let Some(ref allowed) = filter.allowed_provenances {
        if !allowed.contains(&edge.provenance) {
            return false;
        }
    }
    if let Some(min_conf) = filter.min_confidence {
        if edge.confidence < min_conf {
            return false;
        }
    }
    if let Some(at) = filter.at {
        let staleness = filter.max_staleness_seconds.map(Duration::seconds);
        if !edge.is_active_at(at, staleness) {
            return false;
        }
    }
    true
}

fn promote_provenance(
    existing: RelationshipProvenance,
    incoming: RelationshipProvenance,
) -> RelationshipProvenance {
    use RelationshipProvenance::{Inferred, Observed, Verified};
    match (existing, incoming) {
        (Verified, _) | (_, Verified) => Verified,
        (Observed, _) | (_, Observed) => Observed,
        (Inferred, Inferred) => Inferred,
    }
}

fn dedup_preserve_order(items: &mut Vec<String>) {
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert(item.clone()));
}
