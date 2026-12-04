//! CyberDNA Behavioral Profile Engine.
//!
//! Native Rust port of `backend/services/cyberdna/engine.py` (`CyberDNAEngine`),
//! implementing Welford's online mean/variance algorithm, EWMA short-term drift
//! detection, anomaly gating against baseline poisoning, and dual-layer
//! personal + peer-group baselines.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CyberDnaResult {
    pub entity_id: String,
    pub peer_group: String,
    pub metric_key: String,
    pub observation: f64,
    pub mean: f64,
    pub std_dev: f64,
    pub z_score: f64,
    pub is_anomaly: bool,
    pub peer_mean: f64,
    pub peer_std_dev: f64,
    pub peer_z_score: f64,
    pub peer_deviation: f64,
    pub peer_outlier: bool,
    pub drift_detected: bool,
    pub drift_score: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CyberDnaMetricProfile {
    pub sample_count: u64,
    pub mean: f64,
    pub std_dev: f64,
    pub short_term_mean: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_mean: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_std_dev: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CyberDnaEntityProfile {
    pub entity_id: String,
    pub peer_group: String,
    pub metrics: HashMap<String, CyberDnaMetricProfile>,
    pub metric_count: usize,
}

#[derive(Debug, Clone)]
struct BaselineState {
    sample_count: u64,
    mean: f64,
    m2: f64,
    variance: f64,
    std_dev: f64,
    peer_group: String,
    short_term_mean: f64,
}

#[derive(Debug, Clone, Copy)]
pub struct CyberDnaConfig {
    pub min_samples: u64,
    pub anomaly_threshold: f64,
    pub gate_threshold: f64,
}

impl Default for CyberDnaConfig {
    fn default() -> Self {
        Self {
            min_samples: 3,
            anomaly_threshold: 3.0,
            gate_threshold: 3.5,
        }
    }
}

type BaselineKey = (String, String);
type BaselineMap = HashMap<BaselineKey, Arc<Mutex<BaselineState>>>;

/// Thread-safe, in-memory CyberDNA behavioral profiling engine.
///
/// Baselines are keyed by `(metric_key, entity_id)` (and `(metric_key, "peer_group:{peer_group}")`
/// for cohort baselines) with per-key mutexes under an outer `RwLock` so distinct
/// devices/metrics update concurrently without lock contention or holding locks across `.await`.
#[derive(Debug)]
pub struct CyberDnaEngine {
    config: CyberDnaConfig,
    baselines: RwLock<BaselineMap>,
}

impl Default for CyberDnaEngine {
    fn default() -> Self {
        Self::new(CyberDnaConfig::default())
    }
}

impl CyberDnaEngine {
    pub const DEFAULT_PEER_GROUP: &'static str = "workstations";
    pub const DEFAULT_ALPHA: f64 = 0.3;

    pub fn new(config: CyberDnaConfig) -> Self {
        Self {
            config,
            baselines: RwLock::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> CyberDnaConfig {
        self.config
    }

    /// Evaluates an observation against personal and peer-group baselines,
    /// updating Welford statistics and short-term EWMA unless gated as poisoning.
    pub fn evaluate_and_update(
        &self,
        metric_key: &str,
        entity_id: &str,
        observation: f64,
        gate_anomalies: bool,
        peer_group: &str,
        alpha: f64,
    ) -> CyberDnaResult {
        // 1. Personal Baseline
        let (
            personal_snapshot,
            is_new_personal,
            personal_z,
            drift_detected,
            drift_score,
            p_updated,
        ) = self.evaluate_and_update_personal(
            metric_key,
            entity_id,
            observation,
            gate_anomalies,
            peer_group,
            alpha,
        );
        let _ = (personal_snapshot, is_new_personal);

        let is_anomaly = personal_z >= self.config.anomaly_threshold;

        // 2. Peer-Group Baseline (Cohort aggregation)
        let peer_entity_id = format!("peer_group:{peer_group}");
        let (peer_mean, peer_std, peer_z) = self.evaluate_and_update_peer(
            metric_key,
            &peer_entity_id,
            observation,
            gate_anomalies,
            peer_group,
        );

        let peer_deviation = round_decimals(observation - peer_mean, 2);
        let peer_outlier = peer_z >= self.config.anomaly_threshold;

        CyberDnaResult {
            entity_id: entity_id.to_string(),
            peer_group: peer_group.to_string(),
            metric_key: metric_key.to_string(),
            observation,
            mean: round_decimals(p_updated.mean, 2),
            std_dev: round_decimals(p_updated.std_dev, 2),
            z_score: round_decimals(personal_z, 2),
            is_anomaly,
            peer_mean: round_decimals(peer_mean, 2),
            peer_std_dev: round_decimals(peer_std, 2),
            peer_z_score: round_decimals(peer_z, 2),
            peer_deviation,
            peer_outlier,
            drift_detected,
            drift_score,
        }
    }

    /// Returns the behavioral CyberDNA profile for an entity, matching `get_profile`.
    pub fn get_profile(&self, entity_id: &str) -> CyberDnaEntityProfile {
        let entries: Vec<(String, BaselineState)> = {
            let map = self
                .baselines
                .read()
                .expect("cyberdna baselines RwLock poisoned");
            map.iter()
                .filter(|((_, eid), _)| eid == entity_id)
                .map(|((mkey, _), state_arc)| {
                    let s = state_arc
                        .lock()
                        .expect("baseline state mutex poisoned")
                        .clone();
                    (mkey.clone(), s)
                })
                .collect()
        };

        let mut peer_group = Self::DEFAULT_PEER_GROUP.to_string();
        let mut metrics = HashMap::new();
        for (mkey, state) in entries {
            if !state.peer_group.is_empty() {
                peer_group = state.peer_group.clone();
            }
            metrics.insert(
                mkey,
                CyberDnaMetricProfile {
                    sample_count: state.sample_count,
                    mean: round_decimals(state.mean, 2),
                    std_dev: round_decimals(state.std_dev, 2),
                    short_term_mean: round_decimals(state.short_term_mean, 2),
                    peer_mean: None,
                    peer_std_dev: None,
                },
            );
        }

        let peer_entity_id = format!("peer_group:{peer_group}");
        let peer_map: HashMap<String, (f64, f64)> = {
            let map = self
                .baselines
                .read()
                .expect("cyberdna baselines RwLock poisoned");
            map.iter()
                .filter(|((_, eid), _)| eid == &peer_entity_id)
                .map(|((mkey, _), state_arc)| {
                    let s = state_arc.lock().expect("baseline state mutex poisoned");
                    (mkey.clone(), (s.mean, s.std_dev))
                })
                .collect()
        };

        for (mkey, mdata) in &mut metrics {
            if let Some(&(pm, ps)) = peer_map.get(mkey) {
                mdata.peer_mean = Some(round_decimals(pm, 2));
                mdata.peer_std_dev = Some(round_decimals(ps, 2));
            }
        }

        let metric_count = metrics.len();
        CyberDnaEntityProfile {
            entity_id: entity_id.to_string(),
            peer_group,
            metrics,
            metric_count,
        }
    }

    /// Returns the number of tracked `(metric_key, entity_id)` baseline entries.
    pub fn tracked_baseline_count(&self) -> usize {
        self.baselines
            .read()
            .expect("cyberdna baselines RwLock poisoned")
            .len()
    }

    fn get_or_insert_state_mutex(
        &self,
        metric_key: &str,
        entity_id: &str,
        observation: f64,
        peer_group: &str,
    ) -> (Arc<Mutex<BaselineState>>, bool) {
        {
            let map = self
                .baselines
                .read()
                .expect("cyberdna baselines RwLock poisoned");
            if let Some(existing) = map.get(&(metric_key.to_string(), entity_id.to_string())) {
                return (Arc::clone(existing), false);
            }
        }

        let mut map = self
            .baselines
            .write()
            .expect("cyberdna baselines RwLock poisoned");
        let key = (metric_key.to_string(), entity_id.to_string());
        if let Some(existing) = map.get(&key) {
            return (Arc::clone(existing), false);
        }

        let seeded = Arc::new(Mutex::new(BaselineState {
            sample_count: 1,
            mean: observation,
            m2: 0.0,
            variance: 0.0,
            std_dev: 0.0,
            peer_group: peer_group.to_string(),
            short_term_mean: observation,
        }));
        map.insert(key, Arc::clone(&seeded));
        (seeded, true)
    }

    fn compute_z_score(&self, state: &BaselineState, is_new: bool, observation: f64) -> f64 {
        if !is_new && state.sample_count >= self.config.min_samples {
            if state.std_dev > 0.0001 {
                (observation - state.mean).abs() / state.std_dev
            } else if (observation - state.mean).abs() > 0.0001 {
                10.0
            } else {
                0.0
            }
        } else {
            0.0
        }
    }

    fn update_welford_in_place(state: &mut BaselineState, observation: f64, alpha: f64) {
        state.sample_count += 1;
        let delta = observation - state.mean;
        state.mean += delta / (state.sample_count as f64);
        let delta2 = observation - state.mean;
        state.m2 += delta * delta2;
        state.variance = if state.sample_count > 1 {
            state.m2 / ((state.sample_count - 1) as f64)
        } else {
            0.0
        };
        state.std_dev = state.variance.sqrt();
        state.short_term_mean = alpha * observation + (1.0 - alpha) * state.short_term_mean;
    }

    fn evaluate_and_update_personal(
        &self,
        metric_key: &str,
        entity_id: &str,
        observation: f64,
        gate_anomalies: bool,
        peer_group: &str,
        alpha: f64,
    ) -> (BaselineState, bool, f64, bool, f64, BaselineState) {
        let (state_arc, is_new) =
            self.get_or_insert_state_mutex(metric_key, entity_id, observation, peer_group);
        let mut state = state_arc.lock().expect("baseline state mutex poisoned");

        let pre_snapshot = state.clone();
        let personal_z = self.compute_z_score(&state, is_new, observation);

        let curr_st_mean = alpha * observation + (1.0 - alpha) * state.short_term_mean;
        let mut drift_detected = false;
        let mut drift_score = 0.0;

        if state.sample_count >= self.config.min_samples * 2 {
            let mean_denom = if state.mean.abs() > 0.0001 {
                state.mean.abs()
            } else {
                1.0
            };
            let relative_shift = (curr_st_mean - state.mean).abs() / mean_denom;
            let sigma_denom = if state.std_dev > 0.0001 {
                state.std_dev
            } else {
                1.0
            };
            let drift_sigma = (curr_st_mean - state.mean).abs() / sigma_denom;

            if drift_sigma >= 1.2 || relative_shift >= 0.25 {
                drift_detected = true;
                drift_score = round_decimals(
                    (drift_sigma * 20.0).max(relative_shift * 100.0).min(100.0),
                    1,
                );
            }
        }

        if !is_new && !(gate_anomalies && personal_z >= self.config.gate_threshold) {
            // Note: Python `_update_welford` uses its default `alpha = 0.3` for stored short_term_mean.
            Self::update_welford_in_place(&mut state, observation, Self::DEFAULT_ALPHA);
        }

        let updated_snapshot = state.clone();
        (
            pre_snapshot,
            is_new,
            personal_z,
            drift_detected,
            drift_score,
            updated_snapshot,
        )
    }

    fn evaluate_and_update_peer(
        &self,
        metric_key: &str,
        peer_entity_id: &str,
        observation: f64,
        gate_anomalies: bool,
        peer_group: &str,
    ) -> (f64, f64, f64) {
        let (state_arc, is_new) =
            self.get_or_insert_state_mutex(metric_key, peer_entity_id, observation, peer_group);
        let mut state = state_arc.lock().expect("baseline state mutex poisoned");

        let pre_peer_mean = state.mean;
        let pre_peer_std = state.std_dev;
        let peer_z = self.compute_z_score(&state, is_new, observation);

        if !is_new && !(gate_anomalies && peer_z >= self.config.gate_threshold) {
            Self::update_welford_in_place(&mut state, observation, Self::DEFAULT_ALPHA);
        }

        (pre_peer_mean, pre_peer_std, peer_z)
    }
}

fn round_decimals(val: f64, decimals: u32) -> f64 {
    let factor = 10_f64.powi(decimals as i32);
    (val * factor).round_ties_even() / factor
}
