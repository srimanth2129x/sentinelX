use chrono::{Duration, Utc};
use sentineltwin_domain::DeviceTrustStatus;
use sentineltwin_graph::{
    EvidenceRef, GraphLimits, GraphSnapshot, NodeKind, OrgTwinGraph, RelationshipKind,
    RelationshipProvenance, SensorHealth, TwinNode, TwinRelationship,
};
use sentineltwin_storage::repositories::twin::{
    node_kind_to_str, parse_node_kind, parse_provenance, parse_rel_kind, parse_sensor_health,
    rel_kind_to_str, sensor_health_to_str,
};
use uuid::Uuid;

#[test]
fn enum_string_roundtrips_and_invalid_value_rejection() {
    for kind in [
        NodeKind::Endpoint,
        NodeKind::Server,
        NodeKind::Gateway,
        NodeKind::Identity,
        NodeKind::Service,
        NodeKind::ExternalEndpoint,
    ] {
        assert_eq!(parse_node_kind(node_kind_to_str(kind)).unwrap(), kind);
    }
    assert!(parse_node_kind("unknown_kind").is_err());

    for health in [
        SensorHealth::Online,
        SensorHealth::Degraded,
        SensorHealth::Offline,
        SensorHealth::Unknown,
    ] {
        assert_eq!(
            parse_sensor_health(sensor_health_to_str(health)).unwrap(),
            health
        );
    }
    assert!(parse_sensor_health("broken").is_err());

    for rk in [
        RelationshipKind::NetworkFlow,
        RelationshipKind::Authentication,
        RelationshipKind::TrustBoundary,
        RelationshipKind::GatewayLink,
        RelationshipKind::PeerObservation,
        RelationshipKind::ProcessLateral,
    ] {
        assert_eq!(parse_rel_kind(rel_kind_to_str(rk)).unwrap(), rk);
    }
    assert!(parse_rel_kind("invalid_rel").is_err());

    for prov in [
        RelationshipProvenance::Inferred,
        RelationshipProvenance::Observed,
        RelationshipProvenance::Verified,
    ] {
        assert_eq!(parse_provenance(prov.as_str()).unwrap(), prov);
    }
    assert!(parse_provenance("guessed").is_err());
}

#[test]
fn snapshot_serialization_roundtrip_preserves_parallel_edges_provenance_and_evidence() {
    let org_id = Uuid::new_v4();
    let t0 = Utc::now();
    let t1 = t0 + Duration::seconds(45);

    let mut graph = OrgTwinGraph::new(org_id, GraphLimits::default());
    graph
        .upsert_node(TwinNode {
            org_id,
            node_id: "ws-01".to_string(),
            hostname: "WS-01".to_string(),
            ip_addresses: vec!["10.0.1.10".to_string(), "10.0.1.11".to_string()],
            kind: NodeKind::Endpoint,
            trust_status: DeviceTrustStatus::Authorized,
            sensor_health: SensorHealth::Online,
            criticality: 2,
            risk_score: 42.5,
            severity: "Medium".to_string(),
            mitre_techniques: vec!["T1059.001".to_string()],
            cyberdna_anomaly: true,
            tags: vec!["workstation".to_string()],
            first_seen: t0,
            last_seen: t1,
        })
        .unwrap();
    graph
        .upsert_node(TwinNode {
            org_id,
            node_id: "dc-01".to_string(),
            hostname: "DC-01".to_string(),
            ip_addresses: vec!["10.0.0.5".to_string()],
            kind: NodeKind::Server,
            trust_status: DeviceTrustStatus::Authorized,
            sensor_health: SensorHealth::Online,
            criticality: 5,
            risk_score: 10.0,
            severity: "Low".to_string(),
            mitre_techniques: vec![],
            cyberdna_anomaly: false,
            tags: vec!["domain-controller".to_string()],
            first_seen: t0,
            last_seen: t1,
        })
        .unwrap();

    // Parallel relationships between ws-01 and dc-01: SMB flow + Kerberos auth
    graph
        .upsert_relationship(TwinRelationship {
            org_id,
            source_id: "ws-01".to_string(),
            target_id: "dc-01".to_string(),
            kind: RelationshipKind::NetworkFlow,
            provenance: RelationshipProvenance::Observed,
            confidence: 0.9,
            protocol: Some("TCP".to_string()),
            port: Some(445),
            evidence: vec![EvidenceRef {
                evidence_id: "ev-smb".to_string(),
                source_sensor_id: Some("ws-01".to_string()),
                event_id: Some(3),
                record_id: Some(100),
                observed_at: t1,
                summary: "SMB connection".to_string(),
            }],
            observation_count: 1,
            first_seen: t0,
            last_seen: t1,
            valid_until: None,
        })
        .unwrap();

    graph
        .upsert_relationship(TwinRelationship {
            org_id,
            source_id: "ws-01".to_string(),
            target_id: "dc-01".to_string(),
            kind: RelationshipKind::Authentication,
            provenance: RelationshipProvenance::Verified,
            confidence: 0.98,
            protocol: Some("TCP".to_string()),
            port: Some(88),
            evidence: vec![EvidenceRef {
                evidence_id: "ev-krb".to_string(),
                source_sensor_id: Some("dc-01".to_string()),
                event_id: Some(4624),
                record_id: Some(200),
                observed_at: t1,
                summary: "Kerberos logon".to_string(),
            }],
            observation_count: 1,
            first_seen: t0,
            last_seen: t1,
            valid_until: Some(t1 + Duration::hours(1)),
        })
        .unwrap();

    let snapshot = graph.snapshot(t1);
    let json = serde_json::to_string(&snapshot).unwrap();
    let decoded: GraphSnapshot = serde_json::from_str(&json).unwrap();
    let recovered = OrgTwinGraph::from_snapshot(decoded, GraphLimits::default()).unwrap();

    assert_eq!(recovered.node_count(), 2);
    assert_eq!(recovered.edge_count(), 2);
    assert_eq!(recovered.snapshot(t1), snapshot);
}
