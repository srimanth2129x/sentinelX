use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreEvaluateRequest {
    pub event_data: Value,
    #[serde(default)]
    pub behavioral_signals: Vec<String>,
    #[serde(default)]
    pub recent_connection_history: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreMatch {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalRecordRequest {
    pub entity_id: String,
    pub signal_type: String,
    pub event: Value,
    #[serde(default)]
    pub risk_contribution: i32,
    #[serde(default)]
    pub cyberdna_result: Option<CyberDnaResult>,
    #[serde(default)]
    pub mitre_match: Option<MitreMatch>,
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskCalculateRequest {
    pub event: Value,
    #[serde(default)]
    pub cyberdna_result: Option<CyberDnaResult>,
    #[serde(default)]
    pub correlation_result: Option<SignalCorrelationResult>,
    #[serde(default)]
    pub mitre_result: Option<MitreMatch>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskBreakdownItem {
    pub category: String,
    pub points: i32,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub risk_score: i32,
    pub score_type: String,
    #[serde(default)]
    pub contributors: Vec<RiskBreakdownItem>,
    pub severity: String,
    pub triage_level: String,
    pub gate_decision: String,
    pub trigger_propagation_analysis: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CyberDnaEvaluateRequest {
    pub metric_key: String,
    pub entity_id: String,
    pub observation: f64,
    #[serde(default = "default_true")]
    pub gate_anomalies: bool,
    #[serde(default)]
    pub db_path: Option<String>,
    #[serde(default = "default_peer_group")]
    pub peer_group: String,
    #[serde(default = "default_alpha")]
    pub alpha: f64,
}

fn default_true() -> bool {
    true
}

fn default_peer_group() -> String {
    "workstations".to_string()
}

fn default_alpha() -> f64 {
    0.3
}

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
