use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use pyo3::prelude::*;
use pyo3::types::PyList;
use sentineltwin_analytics_bridge::{
    AnalyticsBridgePool, CyberDnaEvaluateRequest, CyberDnaResult as BridgeCyberDnaResult,
    PROVISIONAL_MAX_CONCURRENT_CALLS,
};
use sentineltwin_detection::{CyberDnaEngine, CyberDnaResult as RustCyberDnaResult};

fn repo_root() -> PathBuf {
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
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}.db", std::process::id()));
        Self { path }
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().to_string()
    }
}

impl Drop for TempSqliteGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn init_temp_sqlite(repo_root: &std::path::Path, db_path: &str) {
    Python::attach(|py| {
        let sys = py.import("sys").unwrap();
        let sys_path_obj = sys.getattr("path").unwrap();
        let sys_path = sys_path_obj.cast::<PyList>().unwrap();
        let root_str = repo_root.to_string_lossy().to_string();
        let already = sys_path.iter().any(|item| {
            item.extract::<String>()
                .map(|s| s == root_str)
                .unwrap_or(false)
        });
        if !already {
            sys_path.insert(0, root_str).unwrap();
        }
        let db_mod = py.import("backend.database.db").unwrap();
        db_mod.call_method1("init_db", (db_path,)).unwrap();
    });
}

fn assert_cyberdna_parity(label: &str, rust: &RustCyberDnaResult, py: &BridgeCyberDnaResult) {
    assert_eq!(rust.entity_id, py.entity_id, "{label}: entity_id");
    assert_eq!(rust.peer_group, py.peer_group, "{label}: peer_group");
    assert_eq!(rust.metric_key, py.metric_key, "{label}: metric_key");
    assert!(
        (rust.observation - py.observation).abs() <= 1e-9,
        "{label}: observation"
    );
    assert!(
        (rust.mean - py.mean).abs() <= 0.01 + 1e-9,
        "{label}: mean ({} vs {})",
        rust.mean,
        py.mean
    );
    assert!(
        (rust.std_dev - py.std_dev).abs() <= 0.01 + 1e-9,
        "{label}: std_dev ({} vs {})",
        rust.std_dev,
        py.std_dev
    );
    assert!(
        (rust.z_score - py.z_score).abs() <= 0.01 + 1e-9,
        "{label}: z_score ({} vs {})",
        rust.z_score,
        py.z_score
    );
    assert_eq!(rust.is_anomaly, py.is_anomaly, "{label}: is_anomaly");
    assert!(
        (rust.peer_mean - py.peer_mean).abs() <= 0.01 + 1e-9,
        "{label}: peer_mean ({} vs {})",
        rust.peer_mean,
        py.peer_mean
    );
    assert!(
        (rust.peer_std_dev - py.peer_std_dev).abs() <= 0.01 + 1e-9,
        "{label}: peer_std_dev ({} vs {})",
        rust.peer_std_dev,
        py.peer_std_dev
    );
    assert!(
        (rust.peer_z_score - py.peer_z_score).abs() <= 0.01 + 1e-9,
        "{label}: peer_z_score ({} vs {})",
        rust.peer_z_score,
        py.peer_z_score
    );
    assert!(
        (rust.peer_deviation - py.peer_deviation).abs() <= 0.01 + 1e-9,
        "{label}: peer_deviation ({} vs {})",
        rust.peer_deviation,
        py.peer_deviation
    );
    assert_eq!(rust.peer_outlier, py.peer_outlier, "{label}: peer_outlier");
    assert_eq!(
        rust.drift_detected, py.drift_detected,
        "{label}: drift_detected"
    );
    assert!(
        (rust.drift_score - py.drift_score).abs() <= 0.1 + 1e-9,
        "{label}: drift_score ({} vs {})",
        rust.drift_score,
        py.drift_score
    );
}

#[allow(clippy::too_many_arguments)]
async fn eval_both(
    pool: &AnalyticsBridgePool,
    rust: &CyberDnaEngine,
    db_path: &str,
    label: &str,
    metric_key: &str,
    entity_id: &str,
    observation: f64,
    gate_anomalies: bool,
    peer_group: &str,
    alpha: f64,
) -> RustCyberDnaResult {
    let rust_res = rust.evaluate_and_update(
        metric_key,
        entity_id,
        observation,
        gate_anomalies,
        peer_group,
        alpha,
    );
    let py_res = pool
        .evaluate_cyberdna(CyberDnaEvaluateRequest {
            metric_key: metric_key.to_string(),
            entity_id: entity_id.to_string(),
            observation,
            gate_anomalies,
            db_path: Some(db_path.to_string()),
            peer_group: peer_group.to_string(),
            alpha,
        })
        .await
        .expect("PyO3 evaluate_cyberdna failed");

    assert_cyberdna_parity(label, &rust_res, &py_res);
    rust_res
}

#[tokio::test]
async fn golden_parity_cyberdna_welford_gating_drift_and_peers() {
    let root = repo_root();
    let temp_db = TempSqliteGuard::new("sentineltwin_rust_cyberdna_parity");
    init_temp_sqlite(&root, &temp_db.path_str());
    let db_path = temp_db.path_str();

    let pool = AnalyticsBridgePool::new(root, PROVISIONAL_MAX_CONCURRENT_CALLS).unwrap();
    let rust = CyberDnaEngine::default();

    // 1. Cold-start + baseline formation + zero-variance anomaly gating (matches test_cyberdna_anomaly_gating)
    for (i, obs) in [10.0, 10.0, 10.0, 10.0, 10.0].iter().enumerate() {
        let r = eval_both(
            &pool,
            &rust,
            &db_path,
            &format!("zero-var-seed-{i}"),
            "login_metric",
            "dev-gate",
            *obs,
            true,
            "workstations",
            0.3,
        )
        .await;
        assert!(!r.is_anomaly);
    }
    let gated = eval_both(
        &pool,
        &rust,
        &db_path,
        "zero-var-gated-spike",
        "login_metric",
        "dev-gate",
        100.0,
        true,
        "workstations",
        0.3,
    )
    .await;
    assert!(gated.is_anomaly);
    assert_eq!(gated.z_score, 10.0);
    // Poisoning defense: mean stays 10.0
    assert_eq!(gated.mean, 10.0);

    // 2. Non-zero variance baseline + anomaly (3.0 <= z < 3.5 ungated vs >= 3.5 gated)
    for (i, obs) in [10.0, 12.0, 10.0, 8.0, 10.0, 12.0, 8.0, 10.0]
        .iter()
        .enumerate()
    {
        eval_both(
            &pool,
            &rust,
            &db_path,
            &format!("var-seed-{i}"),
            "cpu_pct",
            "dev-var",
            *obs,
            true,
            "servers",
            0.3,
        )
        .await;
    }
    // Moderate spike (~3.2 sigma -> anomaly=true, < 3.5 -> still updates baseline)
    let r_mod = eval_both(
        &pool,
        &rust,
        &db_path,
        "var-mod-spike",
        "cpu_pct",
        "dev-var",
        14.7,
        true,
        "servers",
        0.3,
    )
    .await;
    assert!(r_mod.is_anomaly);
    assert!(r_mod.mean > 10.0);

    // Extreme spike (>= 3.5 sigma -> gated, mean unchanged)
    let prev_mean = r_mod.mean;
    let r_ext = eval_both(
        &pool,
        &rust,
        &db_path,
        "var-ext-spike",
        "cpu_pct",
        "dev-var",
        50.0,
        true,
        "servers",
        0.3,
    )
    .await;
    assert!(r_ext.is_anomaly);
    assert_eq!(r_ext.mean, prev_mean);

    // 3. Behavioral drift detection (matches test_behavioral_drift_detection)
    for i in 0..8 {
        eval_both(
            &pool,
            &rust,
            &db_path,
            &format!("drift-seed-{i}"),
            "session_duration",
            "user-alice",
            10.0,
            true,
            "users",
            0.3,
        )
        .await;
    }
    let mut last_drift = None;
    for (i, val) in [14.0, 16.0, 18.0, 22.0, 25.0].iter().enumerate() {
        last_drift = Some(
            eval_both(
                &pool,
                &rust,
                &db_path,
                &format!("drift-shift-{i}"),
                "session_duration",
                "user-alice",
                *val,
                false,
                "users",
                0.3,
            )
            .await,
        );
    }
    let d = last_drift.unwrap();
    assert!(d.drift_detected);
    assert!(d.drift_score > 0.0);

    // 4. Peer-group aggregation (matches test_peer_group_baseline_aggregation)
    for i in 0..5 {
        eval_both(
            &pool,
            &rust,
            &db_path,
            &format!("peer-ws1-{i}"),
            "process_count",
            "workstation-01",
            20.0,
            true,
            "cohort-a",
            0.3,
        )
        .await;
        eval_both(
            &pool,
            &rust,
            &db_path,
            &format!("peer-ws2-{i}"),
            "process_count",
            "workstation-02",
            25.0,
            true,
            "cohort-a",
            0.3,
        )
        .await;
    }
    let peer_out = eval_both(
        &pool,
        &rust,
        &db_path,
        "peer-outlier",
        "process_count",
        "workstation-01",
        150.0,
        true,
        "cohort-a",
        0.3,
    )
    .await;
    assert!(peer_out.is_anomaly);
    assert!(peer_out.peer_outlier);
    assert!(peer_out.peer_z_score >= 3.0);
    assert!(peer_out.peer_deviation > 100.0);

    // 5. Profile retrieval
    let profile = rust.get_profile("workstation-01");
    assert_eq!(profile.entity_id, "workstation-01");
    assert_eq!(profile.peer_group, "cohort-a");
    assert_eq!(profile.metric_count, 1);
    let m = profile.metrics.get("process_count").unwrap();
    assert_eq!(m.sample_count, 5);
    assert_eq!(m.mean, 20.0);
    assert!(m.peer_mean.is_some());
}

#[test]
fn concurrent_cyberdna_isolation_and_performance() {
    let engine = Arc::new(CyberDnaEngine::default());
    let mut handles = Vec::new();

    for t in 0..4 {
        let eng = Arc::clone(&engine);
        handles.push(std::thread::spawn(move || {
            for i in 0..250 {
                let org = if t % 2 == 0 { "org-alpha" } else { "org-beta" };
                let entity = format!("{org}:dev-{}", i % 5);
                let peer_group = format!("{org}:workstations");
                let obs = if t % 2 == 0 { 10.0 } else { 100.0 };
                eng.evaluate_and_update("evt_4624_freq", &entity, obs, true, &peer_group, 0.3);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Tenant isolation: org-alpha:dev-0 mean == 10.0, org-beta:dev-0 mean == 100.0
    let p_alpha = engine.get_profile("org-alpha:dev-0");
    let p_beta = engine.get_profile("org-beta:dev-0");
    assert_eq!(p_alpha.metrics["evt_4624_freq"].mean, 10.0);
    assert_eq!(p_beta.metrics["evt_4624_freq"].mean, 100.0);

    // Performance benchmark: 5,000 sequential updates across 50 entities
    let perf = CyberDnaEngine::default();
    let mut latencies_ns = Vec::with_capacity(5000);
    let t_start = Instant::now();
    for i in 0..5000 {
        let entity = format!("perf-org:dev-{}", i % 50);
        let t0 = Instant::now();
        perf.evaluate_and_update(
            "evt_4688_freq",
            &entity,
            1.0 + ((i % 3) as f64) * 0.1,
            true,
            "perf-org:workstations",
            0.3,
        );
        latencies_ns.push(t0.elapsed().as_nanos());
    }
    let elapsed = t_start.elapsed();
    latencies_ns.sort_unstable();
    let p50 = latencies_ns[latencies_ns.len() / 2];
    let p95 = latencies_ns[(latencies_ns.len() * 95) / 100];
    let p99 = latencies_ns[(latencies_ns.len() * 99) / 100];
    let throughput = 5000.0 / elapsed.as_secs_f64();
    eprintln!(
        "Native CyberDnaEngine: 5000 updates in {:?} ({:.0} evals/sec), P50={}ns P95={}ns P99={}ns, tracked_baselines={}",
        elapsed,
        throughput,
        p50,
        p95,
        p99,
        perf.tracked_baseline_count()
    );
    assert_eq!(perf.tracked_baseline_count(), 51); // 50 devices + 1 peer_group
}
