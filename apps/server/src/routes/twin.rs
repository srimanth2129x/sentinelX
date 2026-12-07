use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use sentineltwin_api_contracts::twin::{
    GraphLimitsDto, PaginationMeta, ReachableNodeDto, RiskPathDto, TwinComponentsResponse,
    TwinNeighborhoodResponse, TwinNodeDetailResponse, TwinNodeDto, TwinReachabilityResponse,
    TwinRelationshipDto, TwinRelationshipsResponse, TwinRiskPathsResponse, TwinTopologyResponse,
};
use sentineltwin_domain::{AuthContext, Role};
use sentineltwin_graph::{
    EdgeFilter, GraphError, GraphLimits, OrgTwinGraph, RelationshipKind, RelationshipProvenance,
};
use sentineltwin_storage::repositories::twin::{parse_provenance, parse_rel_kind};
use sentineltwin_storage::StorageError;
use serde::Deserialize;

use crate::app::AppState;
use crate::auth::middleware::AuthenticatedUser;
use crate::error::AppError;
use crate::middleware::request_id::RequestId;

const DEFAULT_TOPOLOGY_NODE_LIMIT: usize = 500;
const DEFAULT_TOPOLOGY_EDGE_LIMIT: usize = 2_000;
const DEFAULT_PAGE_LIMIT: usize = 100;
const MAX_PAGE_LIMIT: usize = 1_000;
const DEFAULT_NEIGHBORHOOD_DEPTH: usize = 2;
const DEFAULT_NEIGHBORHOOD_MAX_NODES: usize = 200;
const DEFAULT_RISK_TOP_K: usize = 10;
const MAX_RISK_TOP_K: usize = 100;

#[derive(Debug, Deserialize)]
pub struct TopologyQuery {
    pub node_limit: Option<usize>,
    pub relationship_limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct NodeRelationshipsQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct RelationshipsFilterQuery {
    pub source_id: Option<String>,
    pub target_id: Option<String>,
    pub kind: Option<String>,
    pub provenance: Option<String>,
    pub protocol: Option<String>,
    pub port: Option<u16>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct NeighborhoodQuery {
    pub depth: Option<usize>,
    pub max_nodes: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ReachabilityQuery {
    pub origin_id: String,
    pub depth: Option<usize>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct RiskPathsQuery {
    pub origin_id: String,
    pub depth: Option<usize>,
    pub top_k: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ComponentsQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/twin/topology", get(get_topology))
        .route("/twin/nodes/:node_id", get(get_node))
        .route(
            "/twin/nodes/:node_id/relationships",
            get(get_node_relationships),
        )
        .route("/twin/relationships", get(list_relationships))
        .route("/twin/nodes/:node_id/neighborhood", get(get_neighborhood))
        .route("/twin/analysis/reachability", get(analyze_reachability))
        .route("/twin/analysis/risk-paths", get(analyze_risk_paths))
        .route("/twin/analysis/components", get(analyze_components))
}

fn extract_request_id(req_id: Option<Extension<RequestId>>) -> String {
    req_id
        .map(|Extension(r)| r.0)
        .unwrap_or_else(|| "unknown".to_string())
}

fn require_twin_read(ctx: &AuthContext, request_id: &str) -> Result<(), AppError> {
    if matches!(ctx.role, Role::Administrator | Role::Viewer) {
        Ok(())
    } else {
        Err(AppError::Forbidden {
            message: "Digital Twin read permission required".to_string(),
            request_id: request_id.to_string(),
        })
    }
}

fn validate_bound(
    value: Option<usize>,
    default: usize,
    max: usize,
    name: &str,
    request_id: &str,
) -> Result<usize, AppError> {
    let v = value.unwrap_or(default);
    if v == 0 {
        return Err(AppError::BadRequest {
            code: "INVALID_QUERY_PARAMETER",
            message: format!("Query parameter '{name}' must be at least 1"),
            request_id: request_id.to_string(),
        });
    }
    if v > max {
        return Err(AppError::UnprocessableEntity {
            code: "RESOURCE_LIMIT_EXCEEDED",
            message: format!("Query parameter '{name}' ({v}) exceeds maximum allowed ({max})"),
            request_id: request_id.to_string(),
        });
    }
    Ok(v)
}

fn validate_non_empty<'a>(raw: &'a str, name: &str, request_id: &str) -> Result<&'a str, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest {
            code: "INVALID_QUERY_PARAMETER",
            message: format!("Parameter '{name}' must not be empty"),
            request_id: request_id.to_string(),
        });
    }
    Ok(trimmed)
}

fn map_storage_error(err: StorageError, request_id: &str) -> AppError {
    match err {
        StorageError::InvalidConfig(_) | StorageError::Connection(_) => {
            AppError::ServiceUnavailable {
                code: "DATABASE_UNAVAILABLE",
                message: "Digital Twin storage is currently unavailable".to_string(),
                request_id: request_id.to_string(),
            }
        }
        StorageError::Query(ref msg) if msg.contains("exceeds configured GraphLimits") => {
            AppError::UnprocessableEntity {
                code: "GRAPH_CAPACITY_EXCEEDED",
                message: "Organization graph exceeds configured capacity limits".to_string(),
                request_id: request_id.to_string(),
            }
        }
        _ => AppError::Internal {
            request_id: request_id.to_string(),
        },
    }
}

fn map_graph_error(err: GraphError, request_id: &str) -> AppError {
    match err {
        GraphError::NodeNotFound { node_id, .. } => AppError::NotFound {
            message: format!("Node '{node_id}' not found"),
            request_id: request_id.to_string(),
        },
        GraphError::CapacityExceeded { resource, limit } => AppError::UnprocessableEntity {
            code: "GRAPH_CAPACITY_EXCEEDED",
            message: format!("Graph capacity exceeded for {resource} (limit {limit})"),
            request_id: request_id.to_string(),
        },
        GraphError::EmptyIdentifier { field } => AppError::BadRequest {
            code: "INVALID_QUERY_PARAMETER",
            message: format!("Invalid identifier for '{field}'"),
            request_id: request_id.to_string(),
        },
        _ => AppError::Internal {
            request_id: request_id.to_string(),
        },
    }
}

async fn get_topology(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Query(query): Query<TopologyQuery>,
) -> Result<Json<TwinTopologyResponse>, AppError> {
    let request_id = extract_request_id(req_id);
    require_twin_read(&ctx, &request_id)?;

    let limits = GraphLimits::default();
    let node_limit = validate_bound(
        query.node_limit,
        DEFAULT_TOPOLOGY_NODE_LIMIT,
        limits.max_nodes,
        "node_limit",
        &request_id,
    )?;
    let rel_limit = validate_bound(
        query.relationship_limit,
        DEFAULT_TOPOLOGY_EDGE_LIMIT,
        limits.max_edges,
        "relationship_limit",
        &request_id,
    )?;

    let snapshot = state
        .twin
        .load_graph_snapshot(ctx.org_id, limits)
        .await
        .map_err(|e| map_storage_error(e, &request_id))?;

    let mut truncated = snapshot.nodes.len() > node_limit;
    let mut nodes: Vec<TwinNodeDto> = snapshot
        .nodes
        .into_iter()
        .take(node_limit)
        .map(TwinNodeDto::from)
        .collect();
    nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));

    let included_ids: HashSet<&str> = nodes.iter().map(|n| n.node_id.as_str()).collect();
    let filtered_rels: Vec<_> = snapshot
        .relationships
        .into_iter()
        .filter(|r| {
            included_ids.contains(r.source_id.as_str())
                && included_ids.contains(r.target_id.as_str())
        })
        .collect();
    if filtered_rels.len() > rel_limit {
        truncated = true;
    }
    let relationships: Vec<TwinRelationshipDto> = filtered_rels
        .into_iter()
        .take(rel_limit)
        .map(TwinRelationshipDto::from)
        .collect();

    Ok(Json(TwinTopologyResponse {
        org_id: ctx.org_id,
        node_count: nodes.len(),
        relationship_count: relationships.len(),
        nodes,
        relationships,
        truncated,
        limits: GraphLimitsDto::from(limits),
        captured_at: snapshot.captured_at,
    }))
}

async fn get_node(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Path(node_id): Path<String>,
) -> Result<Json<TwinNodeDetailResponse>, AppError> {
    let request_id = extract_request_id(req_id);
    require_twin_read(&ctx, &request_id)?;
    let node_id = validate_non_empty(&node_id, "node_id", &request_id)?;

    let node = state
        .twin
        .get_node(ctx.org_id, node_id)
        .await
        .map_err(|e| map_storage_error(e, &request_id))?
        .ok_or_else(|| AppError::NotFound {
            message: format!("Node '{node_id}' not found"),
            request_id: request_id.clone(),
        })?;

    Ok(Json(TwinNodeDetailResponse {
        org_id: ctx.org_id,
        node: TwinNodeDto::from(node),
    }))
}

async fn get_node_relationships(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Path(node_id): Path<String>,
    Query(query): Query<NodeRelationshipsQuery>,
) -> Result<Json<TwinRelationshipsResponse>, AppError> {
    let request_id = extract_request_id(req_id);
    require_twin_read(&ctx, &request_id)?;
    let node_id = validate_non_empty(&node_id, "node_id", &request_id)?;

    let limit = validate_bound(
        query.limit,
        DEFAULT_PAGE_LIMIT,
        MAX_PAGE_LIMIT,
        "limit",
        &request_id,
    )?;
    let offset = query.offset.unwrap_or(0);

    let exists = state
        .twin
        .get_node(ctx.org_id, node_id)
        .await
        .map_err(|e| map_storage_error(e, &request_id))?;
    if exists.is_none() {
        return Err(AppError::NotFound {
            message: format!("Node '{node_id}' not found"),
            request_id,
        });
    }

    let limits = GraphLimits::default();
    let all_rels = state
        .twin
        .get_relationships(ctx.org_id, limits.max_edges.saturating_add(1))
        .await
        .map_err(|e| map_storage_error(e, &request_id))?;
    if all_rels.len() > limits.max_edges {
        return Err(AppError::UnprocessableEntity {
            code: "GRAPH_CAPACITY_EXCEEDED",
            message: "Organization graph exceeds configured capacity limits".to_string(),
            request_id,
        });
    }

    let matched: Vec<TwinRelationshipDto> = all_rels
        .into_iter()
        .filter(|r| r.source_id == node_id || r.target_id == node_id)
        .map(TwinRelationshipDto::from)
        .collect();

    let total = matched.len();
    let paged: Vec<TwinRelationshipDto> = matched.into_iter().skip(offset).take(limit).collect();
    let truncated = offset.saturating_add(paged.len()) < total;

    Ok(Json(TwinRelationshipsResponse {
        org_id: ctx.org_id,
        relationships: paged,
        pagination: PaginationMeta {
            total,
            limit,
            offset,
            truncated,
        },
    }))
}

async fn list_relationships(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Query(query): Query<RelationshipsFilterQuery>,
) -> Result<Json<TwinRelationshipsResponse>, AppError> {
    let request_id = extract_request_id(req_id);
    require_twin_read(&ctx, &request_id)?;

    let limit = validate_bound(
        query.limit,
        DEFAULT_PAGE_LIMIT,
        MAX_PAGE_LIMIT,
        "limit",
        &request_id,
    )?;
    let offset = query.offset.unwrap_or(0);

    let kind_filter: Option<RelationshipKind> = query
        .kind
        .as_deref()
        .map(|k| {
            parse_rel_kind(k).map_err(|_| AppError::BadRequest {
                code: "INVALID_QUERY_PARAMETER",
                message: format!("Invalid relationship kind '{k}'"),
                request_id: request_id.clone(),
            })
        })
        .transpose()?;

    let prov_filter: Option<RelationshipProvenance> = query
        .provenance
        .as_deref()
        .map(|p| {
            parse_provenance(p).map_err(|_| AppError::BadRequest {
                code: "INVALID_QUERY_PARAMETER",
                message: format!("Invalid relationship provenance '{p}'"),
                request_id: request_id.clone(),
            })
        })
        .transpose()?;

    let limits = GraphLimits::default();
    let all_rels = state
        .twin
        .get_relationships(ctx.org_id, limits.max_edges.saturating_add(1))
        .await
        .map_err(|e| map_storage_error(e, &request_id))?;
    if all_rels.len() > limits.max_edges {
        return Err(AppError::UnprocessableEntity {
            code: "GRAPH_CAPACITY_EXCEEDED",
            message: "Organization graph exceeds configured capacity limits".to_string(),
            request_id,
        });
    }

    let matched: Vec<TwinRelationshipDto> = all_rels
        .into_iter()
        .filter(|r| query.source_id.as_deref().is_none_or(|s| r.source_id == s))
        .filter(|r| query.target_id.as_deref().is_none_or(|t| r.target_id == t))
        .filter(|r| kind_filter.is_none_or(|k| r.kind == k))
        .filter(|r| prov_filter.is_none_or(|p| r.provenance == p))
        .filter(|r| {
            query.protocol.as_deref().is_none_or(|proto| {
                r.protocol
                    .as_deref()
                    .is_some_and(|rp| rp.eq_ignore_ascii_case(proto))
            })
        })
        .filter(|r| query.port.is_none_or(|p| r.port == Some(p)))
        .map(TwinRelationshipDto::from)
        .collect();

    let total = matched.len();
    let paged: Vec<TwinRelationshipDto> = matched.into_iter().skip(offset).take(limit).collect();
    let truncated = offset.saturating_add(paged.len()) < total;

    Ok(Json(TwinRelationshipsResponse {
        org_id: ctx.org_id,
        relationships: paged,
        pagination: PaginationMeta {
            total,
            limit,
            offset,
            truncated,
        },
    }))
}

async fn get_neighborhood(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Path(node_id): Path<String>,
    Query(query): Query<NeighborhoodQuery>,
) -> Result<Json<TwinNeighborhoodResponse>, AppError> {
    let request_id = extract_request_id(req_id);
    require_twin_read(&ctx, &request_id)?;
    let node_id = validate_non_empty(&node_id, "node_id", &request_id)?;

    let limits = GraphLimits::default();
    let depth_requested = query.depth.unwrap_or(DEFAULT_NEIGHBORHOOD_DEPTH);
    if depth_requested > limits.max_traversal_depth {
        return Err(AppError::UnprocessableEntity {
            code: "RESOURCE_LIMIT_EXCEEDED",
            message: format!(
                "Requested depth ({depth_requested}) exceeds max_traversal_depth ({})",
                limits.max_traversal_depth
            ),
            request_id,
        });
    }
    let max_nodes = validate_bound(
        query.max_nodes,
        DEFAULT_NEIGHBORHOOD_MAX_NODES,
        limits.max_visited_nodes,
        "max_nodes",
        &request_id,
    )?;

    let bounded_limits = GraphLimits {
        max_visited_nodes: max_nodes,
        ..limits
    };

    let graph: OrgTwinGraph = state
        .twin
        .load_org_graph(ctx.org_id, bounded_limits)
        .await
        .map_err(|e| map_storage_error(e, &request_id))?;

    let subgraph = graph
        .subgraph_around(node_id, depth_requested, &EdgeFilter::default())
        .map_err(|e| map_graph_error(e, &request_id))?;

    let center = subgraph
        .nodes
        .iter()
        .find(|n| n.node_id == node_id)
        .cloned()
        .map(TwinNodeDto::from)
        .ok_or_else(|| AppError::NotFound {
            message: format!("Node '{node_id}' not found"),
            request_id: request_id.clone(),
        })?;

    let truncated = subgraph.nodes.len() >= max_nodes;
    let neighbors: Vec<TwinNodeDto> = subgraph
        .nodes
        .into_iter()
        .filter(|n| n.node_id != node_id)
        .map(TwinNodeDto::from)
        .collect();
    let relationships: Vec<TwinRelationshipDto> = subgraph
        .relationships
        .into_iter()
        .map(TwinRelationshipDto::from)
        .collect();

    Ok(Json(TwinNeighborhoodResponse {
        org_id: ctx.org_id,
        center,
        neighbors,
        relationships,
        depth_requested,
        depth_applied: depth_requested.min(limits.max_traversal_depth),
        truncated,
    }))
}

async fn analyze_reachability(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Query(query): Query<ReachabilityQuery>,
) -> Result<Json<TwinReachabilityResponse>, AppError> {
    let request_id = extract_request_id(req_id);
    require_twin_read(&ctx, &request_id)?;
    let origin_id = validate_non_empty(&query.origin_id, "origin_id", &request_id)?;

    let limits = GraphLimits::default();
    let depth_applied = if let Some(d) = query.depth {
        validate_bound(Some(d), d, limits.max_traversal_depth, "depth", &request_id)?
    } else {
        limits.max_traversal_depth
    };
    let limit = validate_bound(
        query.limit,
        DEFAULT_NEIGHBORHOOD_MAX_NODES,
        limits.max_visited_nodes,
        "limit",
        &request_id,
    )?;

    let graph = state
        .twin
        .load_org_graph(ctx.org_id, limits)
        .await
        .map_err(|e| map_storage_error(e, &request_id))?;

    let reachable = graph
        .reachable_from(origin_id, Some(depth_applied), &EdgeFilter::default())
        .map_err(|e| map_graph_error(e, &request_id))?;

    let truncated = reachable.len() > limit || reachable.len() + 1 >= limits.max_visited_nodes;
    let items: Vec<ReachableNodeDto> = reachable
        .into_iter()
        .take(limit)
        .map(ReachableNodeDto::from)
        .collect();

    Ok(Json(TwinReachabilityResponse {
        org_id: ctx.org_id,
        origin_id: origin_id.to_string(),
        depth_requested: query.depth,
        depth_applied,
        reachable_count: items.len(),
        reachable: items,
        truncated,
    }))
}

async fn analyze_risk_paths(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Query(query): Query<RiskPathsQuery>,
) -> Result<Json<TwinRiskPathsResponse>, AppError> {
    let request_id = extract_request_id(req_id);
    require_twin_read(&ctx, &request_id)?;
    let origin_id = validate_non_empty(&query.origin_id, "origin_id", &request_id)?;

    let limits = GraphLimits::default();
    let depth_applied = if let Some(d) = query.depth {
        validate_bound(Some(d), d, limits.max_traversal_depth, "depth", &request_id)?
    } else {
        limits.max_traversal_depth
    };
    let top_k = validate_bound(
        query.top_k,
        DEFAULT_RISK_TOP_K,
        MAX_RISK_TOP_K,
        "top_k",
        &request_id,
    )?;

    let graph = state
        .twin
        .load_org_graph(ctx.org_id, limits)
        .await
        .map_err(|e| map_storage_error(e, &request_id))?;

    let analysis = graph
        .analyze_risk_paths(
            origin_id,
            Some(depth_applied),
            top_k,
            &EdgeFilter::default(),
        )
        .map_err(|e| map_graph_error(e, &request_id))?;

    Ok(Json(TwinRiskPathsResponse {
        org_id: ctx.org_id,
        origin_id: analysis.origin_id,
        depth_requested: query.depth,
        depth_applied,
        reachable_count: analysis.reachable_count,
        max_hop_depth: analysis.max_hop_depth,
        critical_targets: analysis.critical_targets,
        top_risk_paths: analysis
            .top_risk_paths
            .into_iter()
            .map(RiskPathDto::from)
            .collect(),
        aggregate_blast_score: analysis.aggregate_blast_score,
    }))
}

async fn analyze_components(
    State(state): State<Arc<AppState>>,
    req_id: Option<Extension<RequestId>>,
    AuthenticatedUser(ctx): AuthenticatedUser,
    Query(query): Query<ComponentsQuery>,
) -> Result<Json<TwinComponentsResponse>, AppError> {
    let request_id = extract_request_id(req_id);
    require_twin_read(&ctx, &request_id)?;

    let limit = validate_bound(
        query.limit,
        DEFAULT_PAGE_LIMIT,
        MAX_PAGE_LIMIT,
        "limit",
        &request_id,
    )?;
    let offset = query.offset.unwrap_or(0);

    let limits = GraphLimits::default();
    let graph = state
        .twin
        .load_org_graph(ctx.org_id, limits)
        .await
        .map_err(|e| map_storage_error(e, &request_id))?;

    let components = graph.connected_components(&EdgeFilter::default());
    let total = components.len();
    let paged: Vec<Vec<String>> = components.into_iter().skip(offset).take(limit).collect();
    let truncated = offset.saturating_add(paged.len()) < total;

    Ok(Json(TwinComponentsResponse {
        org_id: ctx.org_id,
        component_count: total,
        components: paged,
        pagination: PaginationMeta {
            total,
            limit,
            offset,
            truncated,
        },
    }))
}
