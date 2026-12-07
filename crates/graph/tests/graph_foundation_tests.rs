use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sentineltwin_domain::DeviceTrustStatus;
use sentineltwin_graph::{
    EdgeFilter, EvidenceRef, GraphError, GraphLimits, NodeFilter, NodeKind, OrgTwinGraph,
    RelationshipKind, RelationshipProvenance, SensorHealth, TwinGraphRegistry, TwinNode,
    TwinRelationship,
};
use uuid::Uuid;

fn make_node(
    org_id: Uuid,
    id: &str,
    kind: NodeKind,
    crit: u8,
    risk: f64,
    now: DateTime<Utc>,
) -> TwinNode {
    TwinNode {
        org_id,
        node_id: id.to_string(),
        hostname: format!("host-{id}"),
        ip_addresses: vec![format!("10.0.0.{}", (id.len() % 200) + 1)],
        kind,
        trust_status: DeviceTrustStatus::Authorized,
        sensor_health: SensorHealth::Online,
        criticality: crit,
        risk_score: risk,
        severity: if risk >= 75.0 {
            "Critical"
        } else if risk >= 50.0 {
            "High"
        } else {
            "Low"
        }
        .to_string(),
        mitre_techniques: vec![],
        cyberdna_anomaly: false,
        tags: vec![],
        first_seen: now,
        last_seen: now,
    }
}

fn make_evidence(id: &str, at: DateTime<Utc>) -> EvidenceRef {
    EvidenceRef {
        evidence_id: id.to_string(),
        source_sensor_id: Some("sensor-1".to_string()),
        event_id: Some(3),
        record_id: Some(42),
        observed_at: at,
        summary: format!("observed {id}"),
    }
}

fn make_rel(
    org_id: Uuid,
    src: &str,
    dst: &str,
    prov: RelationshipProvenance,
    conf: f64,
    now: DateTime<Utc>,
    ev_id: Option<&str>,
) -> TwinRelationship {
    TwinRelationship {
        org_id,
        source_id: src.to_string(),
        target_id: dst.to_string(),
        kind: RelationshipKind::NetworkFlow,
        provenance: prov,
        confidence: conf,
        protocol: Some("TCP".to_string()),
        port: Some(445),
        evidence: ev_id
            .map(|id| vec![make_evidence(id, now)])
            .unwrap_or_default(),
        observation_count: 1,
        first_seen: now,
        last_seen: now,
        valid_until: None,
    }
}

#[test]
fn validation_rejects_invalid_nodes_edges_and_cross_org_writes() {
    let org_a = Uuid::new_v4();
    let org_b = Uuid::new_v4();
    let now = Utc::now();
    let mut g = OrgTwinGraph::new(org_a, GraphLimits::default());

    // Cross-org node rejected
    let bad_org_node = make_node(org_b, "n1", NodeKind::Endpoint, 1, 10.0, now);
    assert!(matches!(
        g.upsert_node(bad_org_node),
        Err(GraphError::OrganizationMismatch { .. })
    ));

    // Empty node_id rejected
    let empty_node = make_node(org_a, "  ", NodeKind::Endpoint, 1, 10.0, now);
    assert!(matches!(
        g.upsert_node(empty_node),
        Err(GraphError::EmptyIdentifier { field: "node_id" })
    ));

    // Invalid criticality / risk
    let bad_crit = make_node(org_a, "n1", NodeKind::Endpoint, 6, 10.0, now);
    assert!(matches!(
        g.upsert_node(bad_crit),
        Err(GraphError::Validation {
            field: "criticality",
            ..
        })
    ));
    let bad_risk = make_node(org_a, "n1", NodeKind::Endpoint, 2, 120.0, now);
    assert!(matches!(
        g.upsert_node(bad_risk),
        Err(GraphError::Validation {
            field: "risk_score",
            ..
        })
    ));

    g.upsert_node(make_node(org_a, "n1", NodeKind::Endpoint, 2, 10.0, now))
        .unwrap();
    g.upsert_node(make_node(org_a, "n2", NodeKind::Server, 4, 50.0, now))
        .unwrap();

    // Self-loop rejected
    let self_loop = make_rel(
        org_a,
        "n1",
        "n1",
        RelationshipProvenance::Observed,
        0.9,
        now,
        Some("ev-self"),
    );
    assert!(matches!(
        g.upsert_relationship(self_loop),
        Err(GraphError::SelfLoop { .. })
    ));

    // Missing evidence on Observed/Verified rejected
    let no_ev = make_rel(
        org_a,
        "n1",
        "n2",
        RelationshipProvenance::Observed,
        0.8,
        now,
        None,
    );
    assert!(matches!(
        g.upsert_relationship(no_ev),
        Err(GraphError::MissingEvidence { .. })
    ));

    // Inferred confidence > 0.75 rejected
    let bad_inf = make_rel(
        org_a,
        "n1",
        "n2",
        RelationshipProvenance::Inferred,
        0.9,
        now,
        None,
    );
    assert!(matches!(
        g.upsert_relationship(bad_inf),
        Err(GraphError::Validation {
            field: "confidence",
            ..
        })
    ));

    // Missing target node rejected
    let missing_dst = make_rel(
        org_a,
        "n1",
        "missing",
        RelationshipProvenance::Observed,
        0.9,
        now,
        Some("ev-1"),
    );
    assert!(matches!(
        g.upsert_relationship(missing_dst),
        Err(GraphError::NodeNotFound { .. })
    ));
}

#[test]
fn provenance_promotion_evidence_bounding_and_staleness_filtering() {
    let org = Uuid::new_v4();
    let t0 = Utc::now();
    let limits = GraphLimits {
        max_evidence_per_edge: 3,
        ..GraphLimits::default()
    };
    let mut g = OrgTwinGraph::new(org, limits);
    g.upsert_node(make_node(org, "a", NodeKind::Endpoint, 1, 20.0, t0))
        .unwrap();
    g.upsert_node(make_node(org, "b", NodeKind::Server, 5, 80.0, t0))
        .unwrap();

    // Start Inferred (no evidence required)
    g.upsert_relationship(make_rel(
        org,
        "a",
        "b",
        RelationshipProvenance::Inferred,
        0.5,
        t0,
        None,
    ))
    .unwrap();

    // Promote to Observed with multiple evidence refs -> capped at 3
    for i in 0..5 {
        g.upsert_relationship(make_rel(
            org,
            "a",
            "b",
            RelationshipProvenance::Observed,
            0.85,
            t0 + Duration::seconds(i),
            Some(&format!("ev-{i}")),
        ))
        .unwrap();
    }

    // Promote to Verified
    g.upsert_relationship(make_rel(
        org,
        "a",
        "b",
        RelationshipProvenance::Verified,
        0.98,
        t0 + Duration::seconds(10),
        Some("ev-verified"),
    ))
    .unwrap();

    let rels = g.query_relationships(&EdgeFilter::default());
    assert_eq!(rels.len(), 1);
    assert_eq!(rels[0].provenance, RelationshipProvenance::Verified);
    assert_eq!(rels[0].observation_count, 7);
    assert_eq!(rels[0].evidence.len(), 3);
    assert_eq!(rels[0].evidence[2].evidence_id, "ev-verified");

    // Provenance filtering
    let inferred_only = g.query_relationships(&EdgeFilter {
        allowed_provenances: Some(vec![RelationshipProvenance::Inferred]),
        ..Default::default()
    });
    assert!(inferred_only.is_empty());

    // Staleness filtering: last_seen = t0 + 10s; query at t0 + 100s with max_staleness 30s -> excluded
    let stale_filtered = g
        .reachable_from(
            "a",
            None,
            &EdgeFilter {
                at: Some(t0 + Duration::seconds(100)),
                max_staleness_seconds: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(stale_filtered.is_empty());

    // Active within staleness window -> included
    let fresh = g
        .reachable_from(
            "a",
            None,
            &EdgeFilter {
                at: Some(t0 + Duration::seconds(20)),
                max_staleness_seconds: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(fresh.len(), 1);
}

#[test]
fn cycles_disconnected_components_risk_paths_and_limits() {
    let org = Uuid::new_v4();
    let now = Utc::now();
    let mut g = OrgTwinGraph::new(
        org,
        GraphLimits {
            max_traversal_depth: 3,
            max_visited_nodes: 10,
            ..GraphLimits::default()
        },
    );

    // Component 1 with cycle a -> b -> c -> a, plus c -> dc (critical)
    for (id, kind, crit, risk) in [
        ("a", NodeKind::Endpoint, 1, 70.0),
        ("b", NodeKind::Endpoint, 2, 40.0),
        ("c", NodeKind::Endpoint, 2, 50.0),
        ("dc", NodeKind::Server, 5, 90.0),
        // Disconnected component 2
        ("iso-1", NodeKind::Endpoint, 1, 10.0),
        ("iso-2", NodeKind::Gateway, 4, 20.0),
    ] {
        g.upsert_node(make_node(org, id, kind, crit, risk, now))
            .unwrap();
    }

    for (u, v, conf, eid) in [
        ("a", "b", 0.9, "e1"),
        ("b", "c", 0.9, "e2"),
        ("c", "a", 0.9, "e3"),
        ("c", "dc", 0.95, "e4"),
        ("iso-1", "iso-2", 0.8, "e5"),
    ] {
        g.upsert_relationship(make_rel(
            org,
            u,
            v,
            RelationshipProvenance::Observed,
            conf,
            now,
            Some(eid),
        ))
        .unwrap();
    }

    let comps = g.connected_components(&EdgeFilter::default());
    assert_eq!(comps.len(), 2);

    let reach = g.reachable_from("a", None, &EdgeFilter::default()).unwrap();
    assert_eq!(reach.len(), 3); // b, c, dc (cycle does not infinite-loop)

    // Depth limit = 2 cuts off dc (which is at hop 3)
    let depth2 = g
        .reachable_from("a", Some(2), &EdgeFilter::default())
        .unwrap();
    assert_eq!(depth2.len(), 2);

    let analysis = g
        .analyze_risk_paths("a", None, 5, &EdgeFilter::default())
        .unwrap();
    assert_eq!(analysis.reachable_count, 3);
    assert_eq!(analysis.max_hop_depth, 3);
    assert_eq!(analysis.critical_targets, vec!["dc".to_string()]);
    assert_eq!(analysis.top_risk_paths[0].target_id, "dc");
    assert_eq!(analysis.top_risk_paths[0].hops, vec!["a", "b", "c", "dc"]);

    // Centrality & subgraph extraction
    let cent = g.degree_centrality(&EdgeFilter::default());
    assert_eq!(cent[0].node_id, "c"); // in: b->c, out: c->a, c->dc => degree 3
    let sub = g.subgraph_around("c", 1, &EdgeFilter::default()).unwrap();
    assert_eq!(sub.nodes.len(), 4); // a, b, c, dc

    // Snapshot recovery produces identical analysis
    let snap = g.snapshot(now);
    let recovered = OrgTwinGraph::from_snapshot(snap, g.limits()).unwrap();
    let recovered_analysis = recovered
        .analyze_risk_paths("a", None, 5, &EdgeFilter::default())
        .unwrap();
    assert_eq!(analysis, recovered_analysis);

    // Search & filter
    let high_risk = g.query_nodes(&NodeFilter {
        min_risk_score: Some(70.0),
        ..Default::default()
    });
    assert_eq!(high_risk.len(), 2); // a and dc
}

#[test]
fn tenant_isolation_capacity_limits_and_concurrent_registry_updates() {
    let registry = Arc::new(TwinGraphRegistry::new(GraphLimits {
        max_nodes: 100,
        max_edges: 200,
        ..GraphLimits::default()
    }));
    let org_1 = Uuid::new_v4();
    let org_2 = Uuid::new_v4();
    let now = Utc::now();

    let mut handles = Vec::new();
    for t in 0..4 {
        let reg = Arc::clone(&registry);
        let org = if t % 2 == 0 { org_1 } else { org_2 };
        handles.push(std::thread::spawn(move || {
            let lock = reg.get_or_create_org(org);
            let mut g = lock.write().unwrap();
            for i in 0..10 {
                let id = format!("shared-node-{i}");
                let risk = if org == org_1 { 15.0 } else { 85.0 };
                g.upsert_node(make_node(org, &id, NodeKind::Endpoint, 2, risk, now))
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(registry.org_count(), 2);
    let g1 = registry.get_org(org_1).unwrap();
    let g2 = registry.get_org(org_2).unwrap();
    assert_eq!(
        g1.read()
            .unwrap()
            .get_node("shared-node-0")
            .unwrap()
            .risk_score,
        15.0
    );
    assert_eq!(
        g2.read()
            .unwrap()
            .get_node("shared-node-0")
            .unwrap()
            .risk_score,
        85.0
    );

    // Capacity enforcement
    let mut small = OrgTwinGraph::new(
        org_1,
        GraphLimits {
            max_nodes: 2,
            max_edges: 1,
            ..GraphLimits::default()
        },
    );
    small
        .upsert_node(make_node(org_1, "n1", NodeKind::Endpoint, 1, 10.0, now))
        .unwrap();
    small
        .upsert_node(make_node(org_1, "n2", NodeKind::Endpoint, 1, 10.0, now))
        .unwrap();
    assert!(matches!(
        small.upsert_node(make_node(org_1, "n3", NodeKind::Endpoint, 1, 10.0, now)),
        Err(GraphError::CapacityExceeded {
            resource: "nodes",
            limit: 2
        })
    ));
}

#[test]
fn hop_constrained_dijkstra_does_not_prune_shorter_hop_path() {
    let org = Uuid::new_v4();
    let now = Utc::now();
    let mut g = OrgTwinGraph::new(org, GraphLimits::default());

    for (id, crit, risk) in [
        ("src", 1, 10.0),
        ("m1", 1, 10.0),
        ("m2", 1, 10.0),
        ("hub", 1, 10.0),
        ("target", 5, 95.0),
    ] {
        g.upsert_node(make_node(org, id, NodeKind::Endpoint, crit, risk, now))
            .unwrap();
    }

    // 3-hop path to hub with very high confidence (low traversal cost): src -> m1 -> m2 -> hub
    // 1-hop path to hub with lower confidence (higher traversal cost): src -> hub
    // Then hub -> target. With depth_limit = Some(2), src -> hub -> target (2 hops) must NOT be pruned
    // by the lower-cost 3-hop path to hub.
    for (u, v, conf, eid) in [
        ("src", "m1", 0.99, "e1"),
        ("m1", "m2", 0.99, "e2"),
        ("m2", "hub", 0.99, "e3"),
        ("src", "hub", 0.25, "e4"),
        ("hub", "target", 0.90, "e5"),
    ] {
        g.upsert_relationship(make_rel(
            org,
            u,
            v,
            RelationshipProvenance::Observed,
            conf,
            now,
            Some(eid),
        ))
        .unwrap();
    }

    let analysis = g
        .analyze_risk_paths("src", Some(2), 5, &EdgeFilter::default())
        .unwrap();
    let target_path = analysis
        .top_risk_paths
        .iter()
        .find(|p| p.target_id == "target")
        .expect("target must remain reachable within 2 hops via src -> hub -> target");
    assert_eq!(target_path.hops, vec!["src", "hub", "target"]);
}
