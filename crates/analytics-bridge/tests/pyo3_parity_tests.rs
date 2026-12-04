use std::path::PathBuf;
use std::time::Instant;

use pyo3::prelude::*;
use pyo3::types::PyList;
use serde_json::json;

use sentineltwin_analytics_bridge::{
    AnalyticsBridgePool, BridgeError, CyberDnaEvaluateRequest, MitreEvaluateRequest,
    RiskCalculateRequest, SignalRecordRequest, PROVISIONAL_MAX_CONCURRENT_CALLS,
};

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is .../crates/analytics-bridge -> go up 2 levels
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

struct TempSqliteGuard {
    path: PathBuf,
}

impl TempSqliteGuard {
    fn new(prefix: &str) -> Self {
        let mut p = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        p.push(format!("{prefix}_{pid}_{nanos}.db"));
        Self { path: p }
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().to_string()
    }
}

impl Drop for TempSqliteGuard {
    fn drop(&mut self) {
        let base = self.path.to_string_lossy().to_string();
        for suffix in ["", "-wal", "-shm"] {
            let candidate = format!("{base}{suffix}");
            let _ = std::fs::remove_file(candidate);
        }
    }
}

struct SignalCorrelatorClearGuard {
    root: PathBuf,
    entity_id: String,
}

impl SignalCorrelatorClearGuard {
    fn clear_now(&self) {
        let root_str = self.root.to_string_lossy().to_string();
        let eid = self.entity_id.clone();
        Python::attach(|py| {
            if let Ok(sys) = py.import("sys") {
                if let Ok(path_obj) = sys.getattr("path") {
                    if let Ok(list) = path_obj.cast::<PyList>() {
                        let _ = list.insert(0, root_str);
                    }
                }
            }
            if let Ok(sc_mod) = py.import("backend.services.detection.signal_correlator") {
                if let Ok(correlator) = sc_mod.getattr("signal_correlator") {
                    let _ = correlator.call_method1("clear", (eid,));
                }
            }
        });
    }
}

impl Drop for SignalCorrelatorClearGuard {
    fn drop(&mut self) {
        self.clear_now();
    }
}

fn init_temp_sqlite_in_test(root: &std::path::Path, db_path: &str) {
    let root_str = root.to_string_lossy().to_string();
    Python::attach(|py| {
        let sys = py.import("sys").unwrap();
        let list = sys.getattr("path").unwrap().cast_into::<PyList>().unwrap();
        list.insert(0, root_str).unwrap();
        let db_mod = py.import("backend.database.db").unwrap();
        db_mod.call_method1("init_db", (db_path,)).unwrap();
    });
}

#[tokio::test]
async fn mitre_mapper_parity_via_pyo3() {
    let pool = AnalyticsBridgePool::new(repo_root(), PROVISIONAL_MAX_CONCURRENT_CALLS).unwrap();

    // PowerShell encoded command -> T1059.001
    let matched = pool
        .evaluate_mitre(MitreEvaluateRequest {
            event_data: json!({
                "event_id": 4688,
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -EncodedCommand SQBFAFgA"
            }),
            behavioral_signals: vec![],
            recent_connection_history: vec![],
        })
        .await
        .expect("mitre eval should succeed")
        .expect("PowerShell encoded command should match T1059.001");

    assert_eq!(matched.technique_id, "T1059.001");
    assert_eq!(matched.tactic, "Execution");

    // Benign logon -> None
    let benign = pool
        .evaluate_mitre(MitreEvaluateRequest {
            event_data: json!({
                "event_id": 4624,
                "process_name": "winlogon.exe",
                "command_line": ""
            }),
            behavioral_signals: vec![],
            recent_connection_history: vec![],
        })
        .await
        .expect("benign eval should succeed");
    assert!(benign.is_none());
}

#[tokio::test]
async fn signal_correlator_and_risk_engine_parity_via_pyo3() {
    let root = repo_root();
    let pool = AnalyticsBridgePool::new(root.clone(), PROVISIONAL_MAX_CONCURRENT_CALLS).unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let entity = format!("test-entity-pyo3-corr-{}-{}", std::process::id(), nanos);
    let clear_guard = SignalCorrelatorClearGuard {
        root,
        entity_id: entity.clone(),
    };
    clear_guard.clear_now();

    // 3 failed logons (4625) + 1 successful logon (4624) -> Brute Force Followed by Successful Logon (+30)
    for _ in 0..3 {
        let _ = pool
            .record_signal(SignalRecordRequest {
                entity_id: entity.to_string(),
                signal_type: "auth_failure".to_string(),
                event: json!({ "event_id": 4625 }),
                risk_contribution: 20,
                cyberdna_result: None,
                mitre_match: None,
            })
            .await
            .unwrap();
    }

    let corr = pool
        .record_signal(SignalRecordRequest {
            entity_id: entity.to_string(),
            signal_type: "auth_success".to_string(),
            event: json!({ "event_id": 4624 }),
            risk_contribution: 0,
            cyberdna_result: None,
            mitre_match: None,
        })
        .await
        .unwrap();

    assert!(corr.correlation_bonus_points >= 30);
    assert!(corr.has_correlation);
    assert!(corr
        .patterns_matched
        .iter()
        .any(|p| p.pattern == "Brute Force Followed by Successful Logon"));

    let mitre = pool
        .evaluate_mitre(MitreEvaluateRequest {
            event_data: json!({
                "event_id": 4688,
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -enc AAAA"
            }),
            behavioral_signals: vec![],
            recent_connection_history: vec![],
        })
        .await
        .unwrap();

    let risk = pool
        .calculate_risk(RiskCalculateRequest {
            event: json!({
                "event_id": 4688,
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -enc AAAA",
                "parent_process": "winword.exe",
                "user": "Administrator"
            }),
            cyberdna_result: None,
            correlation_result: Some(corr),
            mitre_result: mitre,
        })
        .await
        .unwrap();

    assert!(risk.risk_score > 0);
    assert!(!risk.contributors.is_empty());
    assert_eq!(risk.triage_level, "HIGH");
    assert!(risk.trigger_propagation_analysis);
}

#[tokio::test]
async fn cyberdna_parity_on_isolated_temp_sqlite_db() {
    let root = repo_root();
    let temp_db = TempSqliteGuard::new("sentineltwin_pyo3_cyberdna");
    init_temp_sqlite_in_test(&root, &temp_db.path_str());

    let pool = AnalyticsBridgePool::new(root, PROVISIONAL_MAX_CONCURRENT_CALLS).unwrap();

    let first = pool
        .evaluate_cyberdna(CyberDnaEvaluateRequest {
            metric_key: "evt_4624_freq".to_string(),
            entity_id: "dev-temp-1".to_string(),
            observation: 10.0,
            gate_anomalies: true,
            db_path: Some(temp_db.path_str()),
            peer_group: "workstations".to_string(),
            alpha: 0.3,
        })
        .await
        .expect("first cyberdna eval should succeed");

    assert_eq!(first.mean, 10.0);
    assert_eq!(first.z_score, 0.0);
    assert!(!first.is_anomaly);

    let second = pool
        .evaluate_cyberdna(CyberDnaEvaluateRequest {
            metric_key: "evt_4624_freq".to_string(),
            entity_id: "dev-temp-1".to_string(),
            observation: 20.0,
            gate_anomalies: true,
            db_path: Some(temp_db.path_str()),
            peer_group: "workstations".to_string(),
            alpha: 0.3,
        })
        .await
        .expect("second cyberdna eval should succeed");

    assert_eq!(second.mean, 15.0);
    assert!(second.std_dev > 0.0);
}

#[tokio::test]
async fn python_module_exception_through_pool_is_sanitized() {
    let pool = AnalyticsBridgePool::new(repo_root(), PROVISIONAL_MAX_CONCURRENT_CALLS).unwrap();

    // Missing file path in CyberDNA db_path triggers sqlite3.OperationalError containing the path;
    // the public BridgeError must sanitize it to the exception class name only.
    let err = pool
        .evaluate_cyberdna(CyberDnaEvaluateRequest {
            metric_key: "evt_4624_freq".to_string(),
            entity_id: "dev-err-test".to_string(),
            observation: 1.0,
            gate_anomalies: true,
            db_path: Some("Z:\\nonexistent_secret_dir\\private_path\\missing.db".to_string()),
            peer_group: "workstations".to_string(),
            alpha: 0.3,
        })
        .await
        .unwrap_err();

    match err {
        BridgeError::PythonException(msg) => {
            assert_eq!(msg, "FileNotFoundError");
            assert!(!msg.contains("nonexistent_secret_dir"));
            assert!(!msg.contains("private_path"));
            assert!(!msg.contains("missing.db"));
            assert!(!msg.contains("Traceback"));
        }
        other => panic!("expected PythonException, got {other:?}"),
    }
}

#[tokio::test]
async fn bounded_concurrency_and_overhead_measurement() {
    assert!(matches!(
        AnalyticsBridgePool::new(repo_root(), 0),
        Err(BridgeError::InvalidConfig(_))
    ));

    let pool = AnalyticsBridgePool::new(repo_root(), PROVISIONAL_MAX_CONCURRENT_CALLS).unwrap();
    assert_eq!(pool.max_concurrent_calls(), 2);
    assert_eq!(pool.available_permits(), 2);

    let req = MitreEvaluateRequest {
        event_data: json!({
            "event_id": 4688,
            "process_name": "powershell.exe",
            "command_line": "powershell.exe -enc AAAA"
        }),
        behavioral_signals: vec![],
        recent_connection_history: vec![],
    };

    // Warm up Python interpreter + module import once before measuring steady-state bridge overhead.
    let _ = pool.evaluate_mitre(req.clone()).await.unwrap();

    let iterations = 20usize;
    let start = Instant::now();
    let mut handles = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let p = pool.clone();
        let r = req.clone();
        handles.push(tokio::spawn(async move { p.evaluate_mitre(r).await }));
    }
    for h in handles {
        let res = h.await.unwrap().unwrap();
        assert_eq!(res.unwrap().technique_id, "T1059.001");
    }
    let elapsed = start.elapsed();
    let avg_us = elapsed.as_micros() as f64 / iterations as f64;
    println!(
        "[PYO3 MEASUREMENT] calls={iterations}, max_concurrent_calls={}, total_ms={:.2}, avg_us_per_call={:.1}",
        pool.max_concurrent_calls(),
        elapsed.as_secs_f64() * 1000.0,
        avg_us
    );
}
