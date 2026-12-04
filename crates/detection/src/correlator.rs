//! Multi-Signal Threat Correlation Engine.
//!
//! Native Rust port of `backend/services/detection/signal_correlator.py`
//! (`SignalCorrelator`), preserving the 600-second sliding window, all four
//! correlation patterns, bonus capping at 50, and `org_id:device_id` isolation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchedPattern {
    pub pattern: String,
    pub severity: String,
    pub points: i32,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalCorrelationResult {
    pub entity_id: String,
    pub window_seconds: i64,
    #[serde(default)]
    pub signal_count: usize,
    #[serde(default)]
    pub patterns_matched: Vec<MatchedPattern>,
    #[serde(default)]
    pub correlation_bonus_points: i32,
    #[serde(default)]
    pub has_correlation: bool,
}

#[derive(Debug, Clone)]
struct SignalRecord {
    ts: f64,
    signal_type: String,
    event_id: Option<i64>,
    #[allow(dead_code)]
    process_name: String,
    #[allow(dead_code)]
    command_line: String,
    #[allow(dead_code)]
    risk_contribution: i32,
    mitre: Option<String>,
    is_anomaly: bool,
    drift_detected: bool,
}

/// Thread-safe, per-entity sliding-window multi-signal correlator.
///
/// Uses a `RwLock<HashMap<String, Arc<Mutex<VecDeque<SignalRecord>>>>>` so
/// concurrent ingestion for distinct `org_id:device_id` entities does not
/// contend on a single queue lock, and locks are never held across `.await`.
#[derive(Debug)]
pub struct SignalCorrelator {
    window_seconds: i64,
    history: RwLock<HashMap<String, Arc<Mutex<VecDeque<SignalRecord>>>>>,
}

impl Default for SignalCorrelator {
    fn default() -> Self {
        Self::new(600)
    }
}

impl SignalCorrelator {
    pub const DEFAULT_WINDOW_SECONDS: i64 = 600;
    pub const MAX_BONUS_POINTS: i32 = 50;

    pub fn new(window_seconds: i64) -> Self {
        Self {
            window_seconds,
            history: RwLock::new(HashMap::new()),
        }
    }

    pub fn window_seconds(&self) -> i64 {
        self.window_seconds
    }

    fn current_unix_ts() -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }

    fn get_or_create_queue(&self, entity_id: &str) -> Arc<Mutex<VecDeque<SignalRecord>>> {
        {
            let map = self
                .history
                .read()
                .expect("correlator history RwLock poisoned");
            if let Some(q) = map.get(entity_id) {
                return Arc::clone(q);
            }
        }
        let mut map = self
            .history
            .write()
            .expect("correlator history RwLock poisoned");
        Arc::clone(
            map.entry(entity_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(VecDeque::new()))),
        )
    }

    fn get_queue(&self, entity_id: &str) -> Option<Arc<Mutex<VecDeque<SignalRecord>>>> {
        let map = self
            .history
            .read()
            .expect("correlator history RwLock poisoned");
        map.get(entity_id).map(Arc::clone)
    }

    fn prune_queue(queue: &mut VecDeque<SignalRecord>, window_seconds: i64, current_ts: f64) {
        let cutoff = current_ts - (window_seconds as f64);
        while let Some(front) = queue.front() {
            if front.ts < cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    /// Records a signal using the current system timestamp and evaluates correlations.
    pub fn record_signal(
        &self,
        entity_id: &str,
        signal_type: &str,
        event: &Value,
        risk_contribution: i32,
        cyberdna_result: Option<&Value>,
        mitre_match: Option<&Value>,
    ) -> SignalCorrelationResult {
        self.record_signal_at(
            entity_id,
            signal_type,
            event,
            risk_contribution,
            cyberdna_result,
            mitre_match,
            Self::current_unix_ts(),
        )
    }

    /// Deterministic timestamp-injected variant of `record_signal` for testing.
    #[allow(clippy::too_many_arguments)]
    pub fn record_signal_at(
        &self,
        entity_id: &str,
        signal_type: &str,
        event: &Value,
        risk_contribution: i32,
        cyberdna_result: Option<&Value>,
        mitre_match: Option<&Value>,
        now_ts: f64,
    ) -> SignalCorrelationResult {
        let record = SignalRecord {
            ts: now_ts,
            signal_type: signal_type.to_string(),
            event_id: event.get("event_id").and_then(|v| v.as_i64()),
            process_name: event
                .get("process_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            command_line: event
                .get("command_line")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            risk_contribution,
            mitre: mitre_match
                .and_then(|m| m.get("technique_id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            is_anomaly: cyberdna_result
                .and_then(|c| c.get("is_anomaly"))
                .is_some_and(is_truthy),
            drift_detected: cyberdna_result
                .and_then(|c| c.get("drift_detected"))
                .is_some_and(is_truthy),
        };

        let queue_arc = self.get_or_create_queue(entity_id);
        let mut queue = queue_arc.lock().expect("entity queue mutex poisoned");
        Self::prune_queue(&mut queue, self.window_seconds, now_ts);
        queue.push_back(record);
        Self::evaluate_slice(entity_id, self.window_seconds, &queue)
    }

    /// Evaluates active signals in the current window using the system clock.
    pub fn evaluate_correlation(&self, entity_id: &str) -> SignalCorrelationResult {
        self.evaluate_correlation_at(entity_id, Self::current_unix_ts())
    }

    /// Deterministic timestamp-injected variant of `evaluate_correlation`.
    pub fn evaluate_correlation_at(&self, entity_id: &str, now_ts: f64) -> SignalCorrelationResult {
        let Some(queue_arc) = self.get_queue(entity_id) else {
            return SignalCorrelationResult {
                entity_id: entity_id.to_string(),
                window_seconds: self.window_seconds,
                signal_count: 0,
                patterns_matched: Vec::new(),
                correlation_bonus_points: 0,
                has_correlation: false,
            };
        };

        let mut queue = queue_arc.lock().expect("entity queue mutex poisoned");
        Self::prune_queue(&mut queue, self.window_seconds, now_ts);
        Self::evaluate_slice(entity_id, self.window_seconds, &queue)
    }

    fn evaluate_slice(
        entity_id: &str,
        window_seconds: i64,
        signals: &VecDeque<SignalRecord>,
    ) -> SignalCorrelationResult {
        let mut patterns_matched = Vec::new();
        let mut bonus_points: i32 = 0;

        let mut auth_failures: usize = 0;
        let mut auth_successes: usize = 0;
        let mut has_anomaly = false;
        let mut has_drift = false;
        let mut has_suspicious_proc = false;
        let mut mitres: Vec<&str> = Vec::new();
        let mut seen_mitres: HashSet<&str> = HashSet::new();
        let mut unique_mitres_ordered: Vec<&str> = Vec::new();

        for s in signals {
            match s.event_id {
                Some(4625) => auth_failures += 1,
                Some(4624) => auth_successes += 1,
                _ => {}
            }
            if s.is_anomaly {
                has_anomaly = true;
            }
            if s.drift_detected {
                has_drift = true;
            }
            if s.signal_type == "suspicious_process"
                || matches!(
                    s.mitre.as_deref(),
                    Some("T1059.001" | "T1059.003" | "T1003.001")
                )
            {
                has_suspicious_proc = true;
            }
            if let Some(m) = s.mitre.as_deref().filter(|m| !m.is_empty()) {
                mitres.push(m);
                if seen_mitres.insert(m) {
                    unique_mitres_ordered.push(m);
                }
            }
        }

        // Pattern 1: Authentication Surge / Password Spray
        if auth_failures >= 3 {
            if auth_successes >= 1 {
                patterns_matched.push(MatchedPattern {
                    pattern: "Brute Force Followed by Successful Logon".to_string(),
                    severity: "HIGH".to_string(),
                    points: 30,
                    detail: format!(
                        "{auth_failures} failed logons followed by successful logon within {} min",
                        window_seconds / 60
                    ),
                });
                bonus_points += 30;
            } else {
                patterns_matched.push(MatchedPattern {
                    pattern: "Authentication Failure Burst".to_string(),
                    severity: "MEDIUM".to_string(),
                    points: 15,
                    detail: format!("{auth_failures} logon failures clustered within time window"),
                });
                bonus_points += 15;
            }
        }

        // Pattern 2: Behavioral Anomaly combined with Suspicious Execution
        if has_anomaly && has_suspicious_proc {
            let tech_label = mitres.first().copied().unwrap_or("Evasive Process");
            patterns_matched.push(MatchedPattern {
                pattern: "Correlated CyberDNA Anomaly & Evasive Execution".to_string(),
                severity: "HIGH".to_string(),
                points: 25,
                detail: format!(
                    "Statistical baseline outlier coincided with flagged execution technique ({tech_label})"
                ),
            });
            bonus_points += 25;
        }

        // Pattern 3: Behavioral Drift with Ongoing Telemetry Spikes
        if has_drift && signals.len() >= 4 {
            patterns_matched.push(MatchedPattern {
                pattern: "Persistent Behavioral Drift in Active Session".to_string(),
                severity: "MEDIUM".to_string(),
                points: 15,
                detail:
                    "Gradual behavioral baseline drift observed alongside repeated system activity"
                        .to_string(),
            });
            bonus_points += 15;
        }

        // Pattern 4: Multi-Stage Attack Sequence
        if unique_mitres_ordered.len() >= 2 {
            patterns_matched.push(MatchedPattern {
                pattern: "Multi-Stage Attack Sequence".to_string(),
                severity: "CRITICAL".to_string(),
                points: 35,
                detail: format!(
                    "Multiple distinct MITRE techniques observed ({})",
                    unique_mitres_ordered.join(", ")
                ),
            });
            bonus_points += 35;
        }

        SignalCorrelationResult {
            entity_id: entity_id.to_string(),
            window_seconds,
            signal_count: signals.len(),
            has_correlation: !patterns_matched.is_empty(),
            patterns_matched,
            correlation_bonus_points: bonus_points.min(Self::MAX_BONUS_POINTS),
        }
    }

    /// Clears correlation history for a specific entity or all entities.
    pub fn clear(&self, entity_id: Option<&str>) {
        let mut map = self
            .history
            .write()
            .expect("correlator history RwLock poisoned");
        match entity_id {
            Some(id) => {
                map.remove(id);
            }
            None => {
                map.clear();
            }
        }
    }

    /// Returns the number of tracked entity keys (for bounded-state diagnostics/tests).
    pub fn tracked_entity_count(&self) -> usize {
        self.history
            .read()
            .expect("correlator history RwLock poisoned")
            .len()
    }
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}
