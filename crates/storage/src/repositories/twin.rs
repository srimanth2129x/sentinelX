use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sentineltwin_domain::DeviceTrustStatus;
use sentineltwin_graph::{
    EvidenceRef, GraphLimits, GraphSnapshot, NodeKind, OrgTwinGraph, RelationshipKind,
    RelationshipProvenance, SensorHealth, TwinNode, TwinRelationship,
};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::error::StorageError;
use crate::tx::begin_tx;

#[async_trait]
pub trait TwinRepository: Send + Sync {
    async fn save_node(&self, org_id: Uuid, node: &TwinNode) -> Result<(), StorageError>;
    async fn save_nodes(&self, org_id: Uuid, nodes: &[TwinNode]) -> Result<(), StorageError>;
    async fn get_node(&self, org_id: Uuid, node_id: &str)
        -> Result<Option<TwinNode>, StorageError>;
    async fn get_nodes(&self, org_id: Uuid, limit: usize) -> Result<Vec<TwinNode>, StorageError>;
    async fn delete_node(&self, org_id: Uuid, node_id: &str) -> Result<bool, StorageError>;

    async fn save_relationship(
        &self,
        org_id: Uuid,
        rel: &TwinRelationship,
        limits: GraphLimits,
    ) -> Result<Uuid, StorageError>;
    async fn save_relationships(
        &self,
        org_id: Uuid,
        rels: &[TwinRelationship],
        limits: GraphLimits,
    ) -> Result<Vec<Uuid>, StorageError>;
    async fn get_relationships(
        &self,
        org_id: Uuid,
        limit: usize,
    ) -> Result<Vec<TwinRelationship>, StorageError>;
    async fn delete_relationship(
        &self,
        org_id: Uuid,
        source_id: &str,
        target_id: &str,
        kind: RelationshipKind,
        protocol: Option<&str>,
        port: Option<u16>,
    ) -> Result<bool, StorageError>;

    async fn load_graph_snapshot(
        &self,
        org_id: Uuid,
        limits: GraphLimits,
    ) -> Result<GraphSnapshot, StorageError>;

    async fn load_org_graph(
        &self,
        org_id: Uuid,
        limits: GraphLimits,
    ) -> Result<OrgTwinGraph, StorageError>;
}

pub struct PgTwinRepository {
    pool: PgPool,
}

impl PgTwinRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn upsert_node_tx(
        tx: &mut Transaction<'_, Postgres>,
        org_id: Uuid,
        node: &TwinNode,
    ) -> Result<(), StorageError> {
        node.validate(org_id)
            .map_err(|e| StorageError::Query(format!("invalid twin node: {e}")))?;

        // Serialize capacity checks per tenant so concurrent writers cannot exceed the
        // in-memory graph limit that readers rely on.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
            .bind(org_id)
            .execute(&mut **tx)
            .await?;

        let existing_row = sqlx::query(
            "SELECT ip_addresses, mitre_techniques, tags
             FROM twin_nodes WHERE org_id = $1 AND node_id = $2",
        )
        .bind(org_id)
        .bind(&node.node_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (merged_ips, merged_mitres, merged_tags) = if let Some(r) = existing_row {
            let prev_ips = parse_string_array(&r.try_get::<Value, _>("ip_addresses")?)?;
            let prev_mitres = parse_string_array(&r.try_get::<Value, _>("mitre_techniques")?)?;
            let prev_tags = parse_string_array(&r.try_get::<Value, _>("tags")?)?;
            (
                merge_unique_strings(prev_ips, &node.ip_addresses),
                merge_unique_strings(prev_mitres, &node.mitre_techniques),
                merge_unique_strings(prev_tags, &node.tags),
            )
        } else {
            (
                merge_unique_strings(Vec::new(), &node.ip_addresses),
                merge_unique_strings(Vec::new(), &node.mitre_techniques),
                merge_unique_strings(Vec::new(), &node.tags),
            )
        };

        let ips_json = serde_json::to_value(merged_ips)
            .map_err(|e| StorageError::Query(format!("failed to serialize ip_addresses: {e}")))?;
        let mitres_json = serde_json::to_value(merged_mitres).map_err(|e| {
            StorageError::Query(format!("failed to serialize mitre_techniques: {e}"))
        })?;
        let tags_json = serde_json::to_value(merged_tags)
            .map_err(|e| StorageError::Query(format!("failed to serialize tags: {e}")))?;

        sqlx::query(
            "INSERT INTO twin_nodes (
                org_id, node_id, hostname, ip_addresses, kind, trust_status, sensor_health,
                criticality, risk_score, severity, mitre_techniques, cyberdna_anomaly, tags,
                first_seen, last_seen, created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11, $12, $13,
                $14, $15, NOW(), NOW()
            )
            ON CONFLICT (org_id, node_id) DO UPDATE SET
                hostname = CASE
                    WHEN EXCLUDED.last_seen >= twin_nodes.last_seen THEN EXCLUDED.hostname
                    ELSE twin_nodes.hostname
                END,
                ip_addresses = EXCLUDED.ip_addresses,
                kind = CASE
                    WHEN EXCLUDED.last_seen >= twin_nodes.last_seen THEN EXCLUDED.kind
                    ELSE twin_nodes.kind
                END,
                trust_status = CASE
                    WHEN EXCLUDED.last_seen >= twin_nodes.last_seen THEN EXCLUDED.trust_status
                    ELSE twin_nodes.trust_status
                END,
                sensor_health = CASE
                    WHEN EXCLUDED.last_seen >= twin_nodes.last_seen THEN EXCLUDED.sensor_health
                    ELSE twin_nodes.sensor_health
                END,
                criticality = CASE
                    WHEN EXCLUDED.last_seen >= twin_nodes.last_seen THEN EXCLUDED.criticality
                    ELSE twin_nodes.criticality
                END,
                risk_score = CASE
                    WHEN EXCLUDED.last_seen >= twin_nodes.last_seen THEN EXCLUDED.risk_score
                    ELSE twin_nodes.risk_score
                END,
                severity = CASE
                    WHEN EXCLUDED.last_seen >= twin_nodes.last_seen THEN EXCLUDED.severity
                    ELSE twin_nodes.severity
                END,
                mitre_techniques = EXCLUDED.mitre_techniques,
                cyberdna_anomaly = twin_nodes.cyberdna_anomaly OR EXCLUDED.cyberdna_anomaly,
                tags = EXCLUDED.tags,
                first_seen = LEAST(twin_nodes.first_seen, EXCLUDED.first_seen),
                last_seen = GREATEST(twin_nodes.last_seen, EXCLUDED.last_seen),
                updated_at = NOW()",
        )
        .bind(org_id)
        .bind(&node.node_id)
        .bind(&node.hostname)
        .bind(ips_json)
        .bind(node_kind_to_str(node.kind))
        .bind(node.trust_status.as_str())
        .bind(sensor_health_to_str(node.sensor_health))
        .bind(i16::from(node.criticality))
        .bind(node.risk_score)
        .bind(&node.severity)
        .bind(mitres_json)
        .bind(node.cyberdna_anomaly)
        .bind(tags_json)
        .bind(node.first_seen)
        .bind(node.last_seen)
        .execute(&mut **tx)
        .await?;

        let node_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM twin_nodes WHERE org_id = $1")
                .bind(org_id)
                .fetch_one(&mut **tx)
                .await?;
        if node_count > GraphLimits::default().max_nodes as i64 {
            return Err(StorageError::Query(format!(
                "persisted twin node count exceeds configured GraphLimits::max_nodes ({})",
                GraphLimits::default().max_nodes
            )));
        }

        Ok(())
    }

    async fn upsert_relationship_tx(
        tx: &mut Transaction<'_, Postgres>,
        org_id: Uuid,
        rel: &TwinRelationship,
        limits: GraphLimits,
    ) -> Result<Uuid, StorageError> {
        rel.validate(org_id)
            .map_err(|e| StorageError::Query(format!("invalid twin relationship: {e}")))?;

        // Keep the check and upsert in one tenant-scoped critical section. Without
        // this lock, simultaneous transactions could each observe spare capacity.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
            .bind(org_id)
            .execute(&mut **tx)
            .await?;

        let rel_id = Uuid::new_v4();
        let port_i32 = rel.port.map(i32::from);
        let obs_count = i64::try_from(rel.observation_count.max(1)).map_err(|_| {
            StorageError::Query("observation_count exceeds PostgreSQL BIGINT".to_string())
        })?;

        let row = sqlx::query(
            "INSERT INTO twin_relationships (
                id, org_id, source_id, target_id, kind, provenance, confidence,
                protocol, port, observation_count, first_seen, last_seen, valid_until,
                created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11, $12, $13,
                NOW(), NOW()
            )
            ON CONFLICT (
                org_id,
                source_id,
                target_id,
                kind,
                COALESCE(protocol, ''),
                COALESCE(port, -1)
            ) DO UPDATE SET
                provenance = CASE
                    WHEN twin_relationships.provenance = 'verified' OR EXCLUDED.provenance = 'verified' THEN 'verified'
                    WHEN twin_relationships.provenance = 'observed' OR EXCLUDED.provenance = 'observed' THEN 'observed'
                    ELSE 'inferred'
                END,
                confidence = CASE
                    WHEN (
                        twin_relationships.provenance = 'inferred'
                        AND EXCLUDED.provenance = 'inferred'
                    ) THEN LEAST(0.75, GREATEST(twin_relationships.confidence, EXCLUDED.confidence))
                    ELSE GREATEST(twin_relationships.confidence, EXCLUDED.confidence)
                END,
                observation_count = twin_relationships.observation_count + EXCLUDED.observation_count,
                first_seen = LEAST(twin_relationships.first_seen, EXCLUDED.first_seen),
                last_seen = GREATEST(twin_relationships.last_seen, EXCLUDED.last_seen),
                valid_until = CASE
                    WHEN twin_relationships.valid_until IS NOT NULL AND EXCLUDED.valid_until IS NOT NULL
                        THEN GREATEST(twin_relationships.valid_until, EXCLUDED.valid_until)
                    WHEN twin_relationships.valid_until IS NOT NULL THEN twin_relationships.valid_until
                    ELSE EXCLUDED.valid_until
                END,
                updated_at = NOW()
            RETURNING id",
        )
        .bind(rel_id)
        .bind(org_id)
        .bind(&rel.source_id)
        .bind(&rel.target_id)
        .bind(rel_kind_to_str(rel.kind))
        .bind(rel.provenance.as_str())
        .bind(rel.confidence)
        .bind(&rel.protocol)
        .bind(port_i32)
        .bind(obs_count)
        .bind(rel.first_seen)
        .bind(rel.last_seen)
        .bind(rel.valid_until)
        .fetch_one(&mut **tx)
        .await?;

        let persisted_id: Uuid = row.try_get("id")?;

        let edge_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM twin_relationships WHERE org_id = $1")
                .bind(org_id)
                .fetch_one(&mut **tx)
                .await?;
        if edge_count > limits.max_edges as i64 {
            return Err(StorageError::Query(format!(
                "persisted twin relationship count exceeds configured GraphLimits::max_edges ({})",
                limits.max_edges
            )));
        }

        for ev in &rel.evidence {
            sqlx::query(
                "INSERT INTO twin_relationship_evidence (
                    org_id, relationship_id, evidence_id, source_sensor_id,
                    event_id, record_id, observed_at, summary, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (org_id, relationship_id, evidence_id) DO NOTHING",
            )
            .bind(org_id)
            .bind(persisted_id)
            .bind(&ev.evidence_id)
            .bind(&ev.source_sensor_id)
            .bind(ev.event_id)
            .bind(ev.record_id)
            .bind(ev.observed_at)
            .bind(&ev.summary)
            .execute(&mut **tx)
            .await?;
        }

        if limits.max_evidence_per_edge > 0 {
            let max_ev = i64::try_from(limits.max_evidence_per_edge)
                .map_err(|_| StorageError::Query("max_evidence_per_edge overflow".to_string()))?;
            sqlx::query(
                "DELETE FROM twin_relationship_evidence
                 WHERE org_id = $1 AND relationship_id = $2
                   AND evidence_id NOT IN (
                       SELECT evidence_id FROM twin_relationship_evidence
                       WHERE org_id = $1 AND relationship_id = $2
                       ORDER BY observed_at DESC, created_at DESC, evidence_id DESC
                       LIMIT $3
                   )",
            )
            .bind(org_id)
            .bind(persisted_id)
            .bind(max_ev)
            .execute(&mut **tx)
            .await?;
        }

        Ok(persisted_id)
    }

    fn map_node_row(r: sqlx::postgres::PgRow) -> Result<TwinNode, StorageError> {
        let kind_str: String = r.try_get("kind")?;
        let kind = parse_node_kind(&kind_str)?;

        let trust_str: String = r.try_get("trust_status")?;
        let trust_status = DeviceTrustStatus::parse(&trust_str).ok_or_else(|| {
            StorageError::Query(format!("invalid trust_status in twin_nodes: '{trust_str}'"))
        })?;

        let health_str: String = r.try_get("sensor_health")?;
        let sensor_health = parse_sensor_health(&health_str)?;

        let crit_i16: i16 = r.try_get("criticality")?;
        let criticality = u8::try_from(crit_i16).map_err(|_| {
            StorageError::Query(format!("invalid criticality in twin_nodes: {crit_i16}"))
        })?;

        let ip_addresses = parse_string_array(&r.try_get::<Value, _>("ip_addresses")?)?;
        let mitre_techniques = parse_string_array(&r.try_get::<Value, _>("mitre_techniques")?)?;
        let tags = parse_string_array(&r.try_get::<Value, _>("tags")?)?;

        Ok(TwinNode {
            org_id: r.try_get("org_id")?,
            node_id: r.try_get("node_id")?,
            hostname: r.try_get("hostname")?,
            ip_addresses,
            kind,
            trust_status,
            sensor_health,
            criticality,
            risk_score: r.try_get("risk_score")?,
            severity: r.try_get("severity")?,
            mitre_techniques,
            cyberdna_anomaly: r.try_get("cyberdna_anomaly")?,
            tags,
            first_seen: r.try_get("first_seen")?,
            last_seen: r.try_get("last_seen")?,
        })
    }

    async fn fetch_relationships_with_evidence(
        &self,
        org_id: Uuid,
        limit: usize,
    ) -> Result<Vec<TwinRelationship>, StorageError> {
        let mut tx = begin_tx(&self.pool).await?;
        let rels = Self::fetch_relationships_with_evidence_tx(&mut tx, org_id, limit).await?;
        tx.commit().await?;
        Ok(rels)
    }

    async fn fetch_relationships_with_evidence_tx(
        tx: &mut Transaction<'_, Postgres>,
        org_id: Uuid,
        limit: usize,
    ) -> Result<Vec<TwinRelationship>, StorageError> {
        let limit_i64 = i64::try_from(limit)
            .map_err(|_| StorageError::Query("relationship limit exceeds BIGINT".to_string()))?;

        let rel_rows = sqlx::query(
            "SELECT id, org_id, source_id, target_id, kind, provenance, confidence,
                    protocol, port, observation_count, first_seen, last_seen, valid_until
             FROM twin_relationships
             WHERE org_id = $1
             ORDER BY source_id ASC, target_id ASC, kind ASC, protocol ASC NULLS FIRST, port ASC NULLS FIRST
             LIMIT $2",
        )
        .bind(org_id)
        .bind(limit_i64)
        .fetch_all(&mut **tx)
        .await?;

        if rel_rows.is_empty() {
            return Ok(Vec::new());
        }

        let rel_ids: Vec<Uuid> = rel_rows
            .iter()
            .map(|r| r.try_get::<Uuid, _>("id"))
            .collect::<Result<Vec<_>, _>>()?;

        let ev_rows = sqlx::query(
            "SELECT relationship_id, evidence_id, source_sensor_id, event_id, record_id, observed_at, summary
             FROM twin_relationship_evidence
             WHERE org_id = $1 AND relationship_id = ANY($2)
             ORDER BY observed_at ASC, created_at ASC, evidence_id ASC",
        )
        .bind(org_id)
        .bind(&rel_ids)
        .fetch_all(&mut **tx)
        .await?;

        let mut ev_map: HashMap<Uuid, Vec<EvidenceRef>> = HashMap::new();
        for er in ev_rows {
            let rel_id: Uuid = er.try_get("relationship_id")?;
            ev_map.entry(rel_id).or_default().push(EvidenceRef {
                evidence_id: er.try_get("evidence_id")?,
                source_sensor_id: er.try_get("source_sensor_id")?,
                event_id: er.try_get("event_id")?,
                record_id: er.try_get("record_id")?,
                observed_at: er.try_get("observed_at")?,
                summary: er.try_get("summary")?,
            });
        }

        let mut out = Vec::with_capacity(rel_rows.len());
        for rr in rel_rows {
            let id: Uuid = rr.try_get("id")?;
            let kind_str: String = rr.try_get("kind")?;
            let prov_str: String = rr.try_get("provenance")?;
            let port_opt: Option<i32> = rr.try_get("port")?;
            let port = port_opt
                .map(|p| {
                    u16::try_from(p).map_err(|_| {
                        StorageError::Query(format!("invalid port in twin_relationships: {p}"))
                    })
                })
                .transpose()?;
            let obs_i64: i64 = rr.try_get("observation_count")?;
            let observation_count = u64::try_from(obs_i64).map_err(|_| {
                StorageError::Query(format!(
                    "invalid observation_count in twin_relationships: {obs_i64}"
                ))
            })?;

            out.push(TwinRelationship {
                org_id: rr.try_get("org_id")?,
                source_id: rr.try_get("source_id")?,
                target_id: rr.try_get("target_id")?,
                kind: parse_rel_kind(&kind_str)?,
                provenance: parse_provenance(&prov_str)?,
                confidence: rr.try_get("confidence")?,
                protocol: rr.try_get("protocol")?,
                port,
                evidence: ev_map.remove(&id).unwrap_or_default(),
                observation_count,
                first_seen: rr.try_get("first_seen")?,
                last_seen: rr.try_get("last_seen")?,
                valid_until: rr.try_get("valid_until")?,
            });
        }

        Ok(out)
    }
}

#[async_trait]
impl TwinRepository for PgTwinRepository {
    async fn save_node(&self, org_id: Uuid, node: &TwinNode) -> Result<(), StorageError> {
        let mut tx = begin_tx(&self.pool).await?;
        Self::upsert_node_tx(&mut tx, org_id, node).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn save_nodes(&self, org_id: Uuid, nodes: &[TwinNode]) -> Result<(), StorageError> {
        let mut tx = begin_tx(&self.pool).await?;
        for node in nodes {
            Self::upsert_node_tx(&mut tx, org_id, node).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn get_node(
        &self,
        org_id: Uuid,
        node_id: &str,
    ) -> Result<Option<TwinNode>, StorageError> {
        let row = sqlx::query(
            "SELECT org_id, node_id, hostname, ip_addresses, kind, trust_status, sensor_health,
                    criticality, risk_score, severity, mitre_techniques, cyberdna_anomaly, tags,
                    first_seen, last_seen
             FROM twin_nodes
             WHERE org_id = $1 AND node_id = $2",
        )
        .bind(org_id)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(Self::map_node_row).transpose()
    }

    async fn get_nodes(&self, org_id: Uuid, limit: usize) -> Result<Vec<TwinNode>, StorageError> {
        let limit_i64 = i64::try_from(limit)
            .map_err(|_| StorageError::Query("node limit exceeds BIGINT".to_string()))?;

        let rows = sqlx::query(
            "SELECT org_id, node_id, hostname, ip_addresses, kind, trust_status, sensor_health,
                    criticality, risk_score, severity, mitre_techniques, cyberdna_anomaly, tags,
                    first_seen, last_seen
             FROM twin_nodes
             WHERE org_id = $1
             ORDER BY node_id ASC
             LIMIT $2",
        )
        .bind(org_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(Self::map_node_row).collect()
    }

    async fn delete_node(&self, org_id: Uuid, node_id: &str) -> Result<bool, StorageError> {
        let res = sqlx::query("DELETE FROM twin_nodes WHERE org_id = $1 AND node_id = $2")
            .bind(org_id)
            .bind(node_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn save_relationship(
        &self,
        org_id: Uuid,
        rel: &TwinRelationship,
        limits: GraphLimits,
    ) -> Result<Uuid, StorageError> {
        let mut tx = begin_tx(&self.pool).await?;
        let id = Self::upsert_relationship_tx(&mut tx, org_id, rel, limits).await?;
        tx.commit().await?;
        Ok(id)
    }

    async fn save_relationships(
        &self,
        org_id: Uuid,
        rels: &[TwinRelationship],
        limits: GraphLimits,
    ) -> Result<Vec<Uuid>, StorageError> {
        let mut tx = begin_tx(&self.pool).await?;
        let mut ids = Vec::with_capacity(rels.len());
        for rel in rels {
            ids.push(Self::upsert_relationship_tx(&mut tx, org_id, rel, limits).await?);
        }
        tx.commit().await?;
        Ok(ids)
    }

    async fn get_relationships(
        &self,
        org_id: Uuid,
        limit: usize,
    ) -> Result<Vec<TwinRelationship>, StorageError> {
        self.fetch_relationships_with_evidence(org_id, limit).await
    }

    async fn delete_relationship(
        &self,
        org_id: Uuid,
        source_id: &str,
        target_id: &str,
        kind: RelationshipKind,
        protocol: Option<&str>,
        port: Option<u16>,
    ) -> Result<bool, StorageError> {
        let port_i32 = port.map(i32::from);
        let res = sqlx::query(
            "DELETE FROM twin_relationships
             WHERE org_id = $1
               AND source_id = $2
               AND target_id = $3
               AND kind = $4
               AND COALESCE(protocol, '') = COALESCE($5, '')
               AND COALESCE(port, -1) = COALESCE($6, -1)",
        )
        .bind(org_id)
        .bind(source_id)
        .bind(target_id)
        .bind(rel_kind_to_str(kind))
        .bind(protocol)
        .bind(port_i32)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn load_graph_snapshot(
        &self,
        org_id: Uuid,
        limits: GraphLimits,
    ) -> Result<GraphSnapshot, StorageError> {
        let mut tx = begin_tx(&self.pool).await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;

        let node_limit_i64 = i64::try_from(limits.max_nodes.saturating_add(1))
            .map_err(|_| StorageError::Query("node limit exceeds BIGINT".to_string()))?;
        let node_rows = sqlx::query(
            "SELECT org_id, node_id, hostname, ip_addresses, kind, trust_status, sensor_health,
                    criticality, risk_score, severity, mitre_techniques, cyberdna_anomaly, tags,
                    first_seen, last_seen
             FROM twin_nodes
             WHERE org_id = $1
             ORDER BY node_id ASC
             LIMIT $2",
        )
        .bind(org_id)
        .bind(node_limit_i64)
        .fetch_all(&mut *tx)
        .await?;

        let nodes: Vec<TwinNode> = node_rows
            .into_iter()
            .map(Self::map_node_row)
            .collect::<Result<Vec<_>, _>>()?;
        if nodes.len() > limits.max_nodes {
            return Err(StorageError::Query(format!(
                "persisted twin node count exceeds configured GraphLimits::max_nodes ({})",
                limits.max_nodes
            )));
        }

        let relationships = Self::fetch_relationships_with_evidence_tx(
            &mut tx,
            org_id,
            limits.max_edges.saturating_add(1),
        )
        .await?;
        if relationships.len() > limits.max_edges {
            return Err(StorageError::Query(format!(
                "persisted twin relationship count exceeds configured GraphLimits::max_edges ({})",
                limits.max_edges
            )));
        }

        tx.commit().await?;

        Ok(GraphSnapshot {
            org_id,
            captured_at: Utc::now(),
            nodes,
            relationships,
        })
    }

    async fn load_org_graph(
        &self,
        org_id: Uuid,
        limits: GraphLimits,
    ) -> Result<OrgTwinGraph, StorageError> {
        let snapshot = self.load_graph_snapshot(org_id, limits).await?;
        OrgTwinGraph::from_snapshot(snapshot, limits)
            .map_err(|e| StorageError::Query(format!("graph reconstruction failed: {e}")))
    }
}

pub fn node_kind_to_str(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Endpoint => "endpoint",
        NodeKind::Server => "server",
        NodeKind::Gateway => "gateway",
        NodeKind::Identity => "identity",
        NodeKind::Service => "service",
        NodeKind::ExternalEndpoint => "external_endpoint",
    }
}

pub fn parse_node_kind(raw: &str) -> Result<NodeKind, StorageError> {
    match raw {
        "endpoint" => Ok(NodeKind::Endpoint),
        "server" => Ok(NodeKind::Server),
        "gateway" => Ok(NodeKind::Gateway),
        "identity" => Ok(NodeKind::Identity),
        "service" => Ok(NodeKind::Service),
        "external_endpoint" => Ok(NodeKind::ExternalEndpoint),
        other => Err(StorageError::Query(format!(
            "invalid NodeKind in database: '{other}'"
        ))),
    }
}

pub fn sensor_health_to_str(health: SensorHealth) -> &'static str {
    match health {
        SensorHealth::Online => "online",
        SensorHealth::Degraded => "degraded",
        SensorHealth::Offline => "offline",
        SensorHealth::Unknown => "unknown",
    }
}

pub fn parse_sensor_health(raw: &str) -> Result<SensorHealth, StorageError> {
    match raw {
        "online" => Ok(SensorHealth::Online),
        "degraded" => Ok(SensorHealth::Degraded),
        "offline" => Ok(SensorHealth::Offline),
        "unknown" => Ok(SensorHealth::Unknown),
        other => Err(StorageError::Query(format!(
            "invalid SensorHealth in database: '{other}'"
        ))),
    }
}

pub fn rel_kind_to_str(kind: RelationshipKind) -> &'static str {
    match kind {
        RelationshipKind::NetworkFlow => "network_flow",
        RelationshipKind::Authentication => "authentication",
        RelationshipKind::TrustBoundary => "trust_boundary",
        RelationshipKind::GatewayLink => "gateway_link",
        RelationshipKind::PeerObservation => "peer_observation",
        RelationshipKind::ProcessLateral => "process_lateral",
    }
}

pub fn parse_rel_kind(raw: &str) -> Result<RelationshipKind, StorageError> {
    match raw {
        "network_flow" => Ok(RelationshipKind::NetworkFlow),
        "authentication" => Ok(RelationshipKind::Authentication),
        "trust_boundary" => Ok(RelationshipKind::TrustBoundary),
        "gateway_link" => Ok(RelationshipKind::GatewayLink),
        "peer_observation" => Ok(RelationshipKind::PeerObservation),
        "process_lateral" => Ok(RelationshipKind::ProcessLateral),
        other => Err(StorageError::Query(format!(
            "invalid RelationshipKind in database: '{other}'"
        ))),
    }
}

pub fn parse_provenance(raw: &str) -> Result<RelationshipProvenance, StorageError> {
    match raw {
        "observed" => Ok(RelationshipProvenance::Observed),
        "inferred" => Ok(RelationshipProvenance::Inferred),
        "verified" => Ok(RelationshipProvenance::Verified),
        other => Err(StorageError::Query(format!(
            "invalid RelationshipProvenance in database: '{other}'"
        ))),
    }
}

fn parse_string_array(val: &Value) -> Result<Vec<String>, StorageError> {
    let arr = val.as_array().ok_or_else(|| {
        StorageError::Query("expected JSONB array column in twin_nodes".to_string())
    })?;
    arr.iter()
        .map(|v| {
            v.as_str().map(|s| s.to_string()).ok_or_else(|| {
                StorageError::Query("expected string element in JSONB array".to_string())
            })
        })
        .collect()
}

fn merge_unique_strings(mut base: Vec<String>, incoming: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = base.iter().cloned().collect();
    for item in incoming {
        if seen.insert(item.clone()) {
            base.push(item.clone());
        }
    }
    base
}

#[allow(dead_code)]
fn _now_marker() -> DateTime<Utc> {
    Utc::now()
}
