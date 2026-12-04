use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use sentineltwin_analytics_bridge::{
    AnalyticsBridgePool, CyberDnaResult, MitreMatch, SignalRecordRequest,
    PROVISIONAL_MAX_CONCURRENT_CALLS,
};
use sentineltwin_detection::{SignalCorrelationResult as RustCorrelationResult, SignalCorrelator};
use serde_json::{json, Value};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn sample_cyberdna(is_anomaly: bool, drift_detected: bool) -> CyberDnaResult {
    CyberDnaResult {
        entity_id: "ent-1".to_string(),
        peer_group: "workstation".to_string(),
        metric_key: "proc_spawn".to_string(),
        observation: 10.0,
        mean: 2.0,
        std_dev: 1.0,
        z_score: if is_anomaly { 4.0 } else { 0.5 },
        is_anomaly,
        peer_mean: 2.0,
        peer_std_dev: 1.0,
        peer_z_score: 0.5,
        peer_deviation: 0.5,
        peer_outlier: false,
        drift_detected,
        drift_score: if drift_detected { 30.0 } else { 5.0 },
    }
}

fn assert_parity_eq(
    label: &str,
    rust_res: &RustCorrelationResult,
    py_res: &sentineltwin_analytics_bridge::SignalCorrelationResult,
) {
    assert_eq!(rust_res.entity_id, py_res.entity_id, "{label}: entity_id");
    assert_eq!(
        rust_res.window_seconds, py_res.window_seconds,
        "{label}: window_seconds"
    );
    assert_eq!(
        rust_res.signal_count, py_res.signal_count,
        "{label}: signal_count"
    );
    assert_eq!(
        rust_res.correlation_bonus_points, py_res.correlation_bonus_points,
        "{label}: correlation_bonus_points"
    );
    assert_eq!(
        rust_res.has_correlation, py_res.has_correlation,
        "{label}: has_correlation"
    );
    assert_eq!(
        rust_res.patterns_matched.len(),
        py_res.patterns_matched.len(),
        "{label}: patterns_matched.len()"
    );

    for (rp, pp) in rust_res
        .patterns_matched
        .iter()
        .zip(py_res.patterns_matched.iter())
    {
        assert_eq!(rp.pattern, pp.pattern, "{label}: pattern");
        assert_eq!(rp.severity, pp.severity, "{label}: severity");
        assert_eq!(rp.points, pp.points, "{label}: points");

        if rp.pattern == "Multi-Stage Attack Sequence" {
            // Python uses `set(mitres)` whose iteration order is hash-randomized per process.
            let prefix = "Multiple distinct MITRE techniques observed (";
            assert!(rp.detail.starts_with(prefix) && rp.detail.ends_with(')'));
            assert!(pp.detail.starts_with(prefix) && pp.detail.ends_with(')'));
            let r_set: HashSet<&str> = rp.detail[prefix.len()..rp.detail.len() - 1]
                .split(", ")
                .collect();
            let p_set: HashSet<&str> = pp.detail[prefix.len()..pp.detail.len() - 1]
                .split(", ")
                .collect();
            assert_eq!(r_set, p_set, "{label}: multi-stage MITRE technique set");
        } else {
            assert_eq!(rp.detail, pp.detail, "{label}: detail");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn record_both(
    pool: &AnalyticsBridgePool,
    rust: &SignalCorrelator,
    label: &str,
    entity_id: &str,
    signal_type: &str,
    event: Value,
    cyberdna: Option<CyberDnaResult>,
    mitre: Option<MitreMatch>,
) -> RustCorrelationResult {
    let cyberdna_val = cyberdna.as_ref().map(|c| serde_json::to_value(c).unwrap());
    let mitre_val = mitre.as_ref().map(|m| serde_json::to_value(m).unwrap());

    let rust_res = rust.record_signal(
        entity_id,
        signal_type,
        &event,
        0,
        cyberdna_val.as_ref(),
        mitre_val.as_ref(),
    );

    let py_res = pool
        .record_signal(SignalRecordRequest {
            entity_id: entity_id.to_string(),
            signal_type: signal_type.to_string(),
            event,
            risk_contribution: 0,
            cyberdna_result: cyberdna,
            mitre_match: mitre,
        })
        .await
        .expect("PyO3 record_signal failed");

    assert_parity_eq(label, &rust_res, &py_res);
    rust_res
}

#[tokio::test]
async fn golden_parity_all_four_patterns_bonus_cap_and_isolation() {
    let pool = AnalyticsBridgePool::new(repo_root(), PROVISIONAL_MAX_CONCURRENT_CALLS).unwrap();
    let rust = SignalCorrelator::default();

    // 1. No matching signals & missing optional fields
    let res = record_both(
        &pool,
        &rust,
        "no-match-single",
        "org1:dev-nomatch",
        "heartbeat",
        json!({}),
        None,
        None,
    )
    .await;
    assert!(!res.has_correlation);
    assert_eq!(res.correlation_bonus_points, 0);

    // 2. Pattern 1a: Authentication Failure Burst (3x 4625 -> +15)
    //    followed by Pattern 1b: Brute Force Followed by Successful Logon (+4624 -> +30)
    for i in 0..3 {
        let r = record_both(
            &pool,
            &rust,
            &format!("auth-burst-{i}"),
            "org1:dev-p1",
            "failed_logon",
            json!({"event_id": 4625}),
            None,
            None,
        )
        .await;
        if i < 2 {
            assert!(!r.has_correlation);
        } else {
            assert!(r.has_correlation);
            assert_eq!(r.correlation_bonus_points, 15);
            assert_eq!(
                r.patterns_matched[0].pattern,
                "Authentication Failure Burst"
            );
        }
    }
    let r_p1b = record_both(
        &pool,
        &rust,
        "brute-force-success",
        "org1:dev-p1",
        "logon",
        json!({"event_id": 4624}),
        None,
        None,
    )
    .await;
    assert_eq!(r_p1b.correlation_bonus_points, 30);
    assert_eq!(
        r_p1b.patterns_matched[0].pattern,
        "Brute Force Followed by Successful Logon"
    );

    // 3. Pattern 2: Correlated CyberDNA Anomaly & Evasive Execution (+25)
    record_both(
        &pool,
        &rust,
        "p2-anomaly",
        "org1:dev-p2",
        "cyberdna_anomaly",
        json!({"event_id": 4688}),
        Some(sample_cyberdna(true, false)),
        None,
    )
    .await;
    let r_p2 = record_both(
        &pool,
        &rust,
        "p2-suspicious-proc",
        "org1:dev-p2",
        "suspicious_process",
        json!({"event_id": 4688, "process_name": "powershell.exe"}),
        None,
        Some(MitreMatch {
            technique_id: "T1059.001".to_string(),
            technique_name: "PowerShell".to_string(),
            tactic: "Execution".to_string(),
            confidence: "High".to_string(),
        }),
    )
    .await;
    assert_eq!(r_p2.correlation_bonus_points, 25);
    assert_eq!(
        r_p2.patterns_matched[0].pattern,
        "Correlated CyberDNA Anomaly & Evasive Execution"
    );

    // 4. Pattern 3: Persistent Behavioral Drift in Active Session (drift + >=4 signals -> +15)
    record_both(
        &pool,
        &rust,
        "p3-drift-1",
        "org1:dev-p3",
        "telemetry",
        json!({"event_id": 4688}),
        Some(sample_cyberdna(false, true)),
        None,
    )
    .await;
    for i in 2..=4 {
        let r = record_both(
            &pool,
            &rust,
            &format!("p3-sig-{i}"),
            "org1:dev-p3",
            "telemetry",
            json!({"event_id": 4688}),
            None,
            None,
        )
        .await;
        if i < 4 {
            assert!(!r.has_correlation);
        } else {
            assert!(r.has_correlation);
            assert_eq!(r.correlation_bonus_points, 15);
            assert_eq!(
                r.patterns_matched[0].pattern,
                "Persistent Behavioral Drift in Active Session"
            );
        }
    }

    // 5. Pattern 4: Multi-Stage Attack Sequence (>=2 distinct MITRE techniques -> +35)
    record_both(
        &pool,
        &rust,
        "p4-mitre-1",
        "org1:dev-p4",
        "exec",
        json!({"event_id": 4688}),
        None,
        Some(MitreMatch {
            technique_id: "T1059.001".to_string(),
            technique_name: "PowerShell".to_string(),
            tactic: "Execution".to_string(),
            confidence: "High".to_string(),
        }),
    )
    .await;
    let r_p4 = record_both(
        &pool,
        &rust,
        "p4-mitre-2",
        "org1:dev-p4",
        "cred",
        json!({"event_id": 10}),
        None,
        Some(MitreMatch {
            technique_id: "T1003.001".to_string(),
            technique_name: "LSASS Memory".to_string(),
            tactic: "Credential Access".to_string(),
            confidence: "High".to_string(),
        }),
    )
    .await;
    assert_eq!(r_p4.correlation_bonus_points, 35);
    assert_eq!(
        r_p4.patterns_matched[0].pattern,
        "Multi-Stage Attack Sequence"
    );

    // 6. Multiple matching patterns + bonus cap at 50 (30 + 25 + 15 + 35 = 105 -> capped at 50)
    for i in 0..3 {
        record_both(
            &pool,
            &rust,
            &format!("cap-4625-{i}"),
            "org1:dev-cap",
            "failed_logon",
            json!({"event_id": 4625}),
            None,
            None,
        )
        .await;
    }
    record_both(
        &pool,
        &rust,
        "cap-4624-drift-anom",
        "org1:dev-cap",
        "logon",
        json!({"event_id": 4624}),
        Some(sample_cyberdna(true, true)),
        Some(MitreMatch {
            technique_id: "T1059.001".to_string(),
            technique_name: "PowerShell".to_string(),
            tactic: "Execution".to_string(),
            confidence: "High".to_string(),
        }),
    )
    .await;
    let r_cap = record_both(
        &pool,
        &rust,
        "cap-mitre-2",
        "org1:dev-cap",
        "suspicious_process",
        json!({"event_id": 4688}),
        None,
        Some(MitreMatch {
            technique_id: "T1003.001".to_string(),
            technique_name: "LSASS".to_string(),
            tactic: "Credential Access".to_string(),
            confidence: "High".to_string(),
        }),
    )
    .await;
    assert_eq!(r_cap.patterns_matched.len(), 4);
    assert_eq!(r_cap.correlation_bonus_points, 50);

    // 7. Identical device IDs across different organizations remain isolated
    for i in 0..2 {
        record_both(
            &pool,
            &rust,
            &format!("iso-orgA-{i}"),
            "org-alpha:shared-dev",
            "failed_logon",
            json!({"event_id": 4625}),
            None,
            None,
        )
        .await;
    }
    let r_org_b = record_both(
        &pool,
        &rust,
        "iso-orgB",
        "org-beta:shared-dev",
        "failed_logon",
        json!({"event_id": 4625}),
        None,
        None,
    )
    .await;
    assert_eq!(r_org_b.signal_count, 1);
    assert!(!r_org_b.has_correlation);
}

#[test]
fn deterministic_clock_window_boundaries_pruning_and_out_of_order() {
    let correlator = SignalCorrelator::new(600);
    let entity = "org-clock:dev-1";

    // Empty history evaluation does not create state
    let empty = correlator.evaluate_correlation_at(entity, 1000.0);
    assert_eq!(empty.signal_count, 0);
    assert!(!empty.has_correlation);
    assert_eq!(correlator.tracked_entity_count(), 0);

    // Record 2 failed logons at t=1000.0 (identical timestamps)
    correlator.record_signal_at(
        entity,
        "failed_logon",
        &json!({"event_id": 4625}),
        0,
        None,
        None,
        1000.0,
    );
    correlator.record_signal_at(
        entity,
        "failed_logon",
        &json!({"event_id": 4625}),
        0,
        None,
        None,
        1000.0,
    );

    // Exact 600s boundary: t=1600.0 -> cutoff = 1000.0 -> 1000.0 < 1000.0 is FALSE -> kept!
    let at_boundary = correlator.record_signal_at(
        entity,
        "failed_logon",
        &json!({"event_id": 4625}),
        0,
        None,
        None,
        1600.0,
    );
    assert_eq!(at_boundary.signal_count, 3);
    assert!(at_boundary.has_correlation);
    assert_eq!(at_boundary.correlation_bonus_points, 15);

    // Repeated evaluation at same timestamp does not mutate state
    let repeat = correlator.evaluate_correlation_at(entity, 1600.0);
    assert_eq!(repeat, at_boundary);

    // Just outside 600s window: t=1600.001 -> cutoff = 1000.001 -> two t=1000.0 signals pruned!
    let outside = correlator.evaluate_correlation_at(entity, 1600.001);
    assert_eq!(outside.signal_count, 1);
    assert!(!outside.has_correlation);

    // Out-of-order timestamp appended after 1600.0: matches Python deque.popleft() behavior
    // (front is 1600.0; out-of-order 1590.0 sits behind front and is not popped until 1600.0 expires)
    let ooo = correlator.record_signal_at(
        entity,
        "failed_logon",
        &json!({"event_id": 4625}),
        0,
        None,
        None,
        1590.0,
    );
    assert_eq!(ooo.signal_count, 2);

    // Clear removes only target entity
    correlator.record_signal_at(
        "org-clock:dev-2",
        "logon",
        &json!({"event_id": 4624}),
        0,
        None,
        None,
        1605.0,
    );
    correlator.clear(Some(entity));
    assert_eq!(
        correlator
            .evaluate_correlation_at(entity, 1605.0)
            .signal_count,
        0
    );
    assert_eq!(
        correlator
            .evaluate_correlation_at("org-clock:dev-2", 1605.0)
            .signal_count,
        1
    );
}

#[test]
fn concurrent_ingestion_and_bounded_pruning_performance() {
    let correlator = Arc::new(SignalCorrelator::new(600));
    let mut handles = Vec::new();

    for t in 0..4 {
        let c = Arc::clone(&correlator);
        handles.push(std::thread::spawn(move || {
            for i in 0..250 {
                let entity = format!("org-{t}:dev-{}", i % 5);
                c.record_signal_at(
                    &entity,
                    "failed_logon",
                    &json!({"event_id": 4625}),
                    0,
                    None,
                    None,
                    1000.0 + (i as f64) * 5.0,
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(correlator.tracked_entity_count(), 20);
    // For each entity, 50 events spaced by 25s (5*5s) -> max 600s window holds <= 25 signals
    let ev = correlator.evaluate_correlation_at("org-0:dev-0", 1000.0 + 249.0 * 5.0);
    assert!(
        ev.signal_count <= 25,
        "expected bounded window, got {}",
        ev.signal_count
    );

    // Measure 5,000 sequential native evaluations across 50 entities
    let perf = SignalCorrelator::new(600);
    let mut latencies_ns = Vec::with_capacity(5000);
    let start_all = Instant::now();
    for i in 0..5000 {
        let entity = format!("perf-org:dev-{}", i % 50);
        let t0 = Instant::now();
        perf.record_signal_at(
            &entity,
            "failed_logon",
            &json!({"event_id": 4625}),
            0,
            None,
            None,
            1000.0 + (i as f64),
        );
        latencies_ns.push(t0.elapsed().as_nanos());
    }
    let total_elapsed = start_all.elapsed();
    latencies_ns.sort_unstable();
    let p50_ns = latencies_ns[latencies_ns.len() / 2];
    let p95_ns = latencies_ns[(latencies_ns.len() * 95) / 100];
    let p99_ns = latencies_ns[(latencies_ns.len() * 99) / 100];
    let throughput = 5000.0 / total_elapsed.as_secs_f64();
    eprintln!(
        "Native SignalCorrelator: 5000 events in {:?} ({:.0} events/sec), P50={}ns P95={}ns P99={}ns",
        total_elapsed, throughput, p50_ns, p95_ns, p99_ns
    );
    assert_eq!(perf.tracked_entity_count(), 50);
}
