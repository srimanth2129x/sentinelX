use std::sync::Arc;

use async_trait::async_trait;
use sentineltwin_analytics_bridge::{
    AnalyticsBridgePool, CyberDnaResult as BridgeCyberDnaResult,
    MatchedPattern as BridgeMatchedPattern, MitreEvaluateRequest, MitreMatch,
    RiskCalculateRequest, SignalCorrelationResult, SignalRecordRequest,
};
use sentineltwin_detection::{CyberDnaEngine, MitreMapper, SignalCorrelator};
use sentineltwin_domain::TelemetryEventRecord;
use sentineltwin_risk::RiskEngine;
use serde_json::json;
use uuid::Uuid;

/// Observed evaluation output produced after durable telemetry persistence.
/// Used for structured logging and in-memory test verification without schema changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationSummary {
    pub org_id: Uuid,
    pub device_id: String,
    pub event_id: i32,
    pub record_id: Option<i64>,
    pub mitre_technique_id: Option<String>,
    pub correlation_bonus_points: i32,
    pub risk_score: i32,
    pub severity: String,
    pub triage_level: String,
}

pub type EvaluationObserver = Arc<dyn Fn(&EvaluationSummary) + Send + Sync>;

#[async_trait]
pub trait IntelligenceEvaluator: Send + Sync {
    async fn evaluate_event(
        &self,
        event: &TelemetryEventRecord,
    ) -> Result<Option<EvaluationSummary>, String>;
}

/// Default no-op evaluator used when `INGEST_ENABLE_ANALYTICS_BRIDGE=false`.
pub struct NoopIntelligenceEvaluator;

#[async_trait]
impl IntelligenceEvaluator for NoopIntelligenceEvaluator {
    async fn evaluate_event(
        &self,
        _event: &TelemetryEventRecord,
    ) -> Result<Option<EvaluationSummary>, String> {
        Ok(None)
    }
}

/// PyO3-backed intelligence evaluator running CyberDNA (native Rust when `use_native_cyberdna`
/// is enabled), MITRE mapping (native Rust when `use_native_mitre` is enabled, or PyO3 fallback),
/// signal correlation (native Rust when `use_native_correlator` is enabled, or PyO3 fallback),
/// and risk scoring (native Rust when `use_native_risk` is enabled, or PyO3 fallback).
pub struct PyO3IntelligenceEvaluator {
    pool: AnalyticsBridgePool,
    native_cyberdna: CyberDnaEngine,
    native_correlator: SignalCorrelator,
    use_native_mitre: bool,
    use_native_risk: bool,
    use_native_correlator: bool,
    use_native_cyberdna: bool,
}

impl PyO3IntelligenceEvaluator {
    pub fn new(pool: AnalyticsBridgePool) -> Self {
        Self::with_all_native_options(pool, false, false, false, false)
    }

    pub fn with_native_mitre(pool: AnalyticsBridgePool, use_native_mitre: bool) -> Self {
        Self::with_all_native_options(pool, use_native_mitre, false, false, false)
    }

    pub fn with_native_flags(
        pool: AnalyticsBridgePool,
        use_native_mitre: bool,
        use_native_risk: bool,
    ) -> Self {
        Self::with_all_native_options(pool, use_native_mitre, use_native_risk, false, false)
    }

    pub fn with_native_options(
        pool: AnalyticsBridgePool,
        use_native_mitre: bool,
        use_native_risk: bool,
        use_native_correlator: bool,
    ) -> Self {
        Self::with_all_native_options(
            pool,
            use_native_mitre,
            use_native_risk,
            use_native_correlator,
            false,
        )
    }

    pub fn with_all_native_options(
        pool: AnalyticsBridgePool,
        use_native_mitre: bool,
        use_native_risk: bool,
        use_native_correlator: bool,
        use_native_cyberdna: bool,
    ) -> Self {
        Self {
            pool,
            native_cyberdna: CyberDnaEngine::default(),
            native_correlator: SignalCorrelator::default(),
            use_native_mitre,
            use_native_risk,
            use_native_correlator,
            use_native_cyberdna,
        }
    }
}

#[async_trait]
impl IntelligenceEvaluator for PyO3IntelligenceEvaluator {
    async fn evaluate_event(
        &self,
        event: &TelemetryEventRecord,
    ) -> Result<Option<EvaluationSummary>, String> {
        let parent_process = event
            .raw_payload
            .get("parent_process")
            .and_then(|v| v.as_str())
            .or_else(|| {
                event
                    .raw_payload
                    .get("details")
                    .and_then(|d| d.get("ParentImage").or_else(|| d.get("parent_process")))
                    .and_then(|v| v.as_str())
            });
        let details = event.raw_payload.get("details");

        let event_json = json!({
            "event_id": event.event_id,
            "channel": event.channel,
            "source": event.source,
            "event_type": event.event_type,
            "hostname": event.hostname,
            "user": event.username,
            "username": event.username,
            "process_name": event.process_name,
            "parent_process": parent_process,
            "command_line": event.command_line,
            "source_ip": event.source_ip,
            "device_id": event.device_id,
            "record_id": event.record_id,
            "details": details,
        });

        let entity_key = format!("{}:{}", event.org_id, event.device_id);
        let cyberdna = if self.use_native_cyberdna {
            let metric_key = format!("evt_{}_freq", event.event_id);
            let peer_group = format!("{}:workstations", event.org_id);
            let observation = extract_cyberdna_observation(event);
            let cdna = self.native_cyberdna.evaluate_and_update(
                &metric_key,
                &entity_key,
                observation,
                true,
                &peer_group,
                CyberDnaEngine::DEFAULT_ALPHA,
            );
            Some(BridgeCyberDnaResult {
                entity_id: cdna.entity_id,
                peer_group: cdna.peer_group,
                metric_key: cdna.metric_key,
                observation: cdna.observation,
                mean: cdna.mean,
                std_dev: cdna.std_dev,
                z_score: cdna.z_score,
                is_anomaly: cdna.is_anomaly,
                peer_mean: cdna.peer_mean,
                peer_std_dev: cdna.peer_std_dev,
                peer_z_score: cdna.peer_z_score,
                peer_deviation: cdna.peer_deviation,
                peer_outlier: cdna.peer_outlier,
                drift_detected: cdna.drift_detected,
                drift_score: cdna.drift_score,
            })
        } else {
            None
        };
        let cyberdna_json = cyberdna
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| e.to_string())?;

        let mitre = if self.use_native_mitre {
            MitreMapper::evaluate(&event_json, &[], &[]).map(|m| MitreMatch {
                technique_id: m.technique_id,
                technique_name: m.technique_name,
                tactic: m.tactic,
                confidence: m.confidence,
            })
        } else {
            self.pool
                .evaluate_mitre(MitreEvaluateRequest {
                    event_data: event_json.clone(),
                    behavioral_signals: Vec::new(),
                    recent_connection_history: Vec::new(),
                })
                .await
                .map_err(|e| e.to_string())?
        };

        let signal_type = event
            .event_type
            .clone()
            .unwrap_or_else(|| format!("event_{}", event.event_id));
        let correlation = if self.use_native_correlator {
            let mitre_json = mitre
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|e| e.to_string())?;
            let native_corr = self.native_correlator.record_signal(
                &entity_key,
                &signal_type,
                &event_json,
                0,
                cyberdna_json.as_ref(),
                mitre_json.as_ref(),
            );
            SignalCorrelationResult {
                entity_id: native_corr.entity_id,
                window_seconds: native_corr.window_seconds,
                signal_count: native_corr.signal_count,
                patterns_matched: native_corr
                    .patterns_matched
                    .into_iter()
                    .map(|p| BridgeMatchedPattern {
                        pattern: p.pattern,
                        severity: p.severity,
                        points: p.points,
                        detail: p.detail,
                    })
                    .collect(),
                correlation_bonus_points: native_corr.correlation_bonus_points,
                has_correlation: native_corr.has_correlation,
            }
        } else {
            self.pool
                .record_signal(SignalRecordRequest {
                    entity_id: entity_key,
                    signal_type,
                    event: event_json.clone(),
                    risk_contribution: 0,
                    cyberdna_result: cyberdna.clone(),
                    mitre_match: mitre.clone(),
                })
                .await
                .map_err(|e| e.to_string())?
        };

        let (risk_score, severity, triage_level) = if self.use_native_risk {
            let corr_json = serde_json::to_value(&correlation).map_err(|e| e.to_string())?;
            let mitre_json = mitre
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|e| e.to_string())?;
            let risk = RiskEngine::new().calculate_risk(
                &event_json,
                cyberdna_json.as_ref(),
                Some(&corr_json),
                mitre_json.as_ref(),
            );
            (risk.risk_score, risk.severity, risk.triage_level)
        } else {
            let risk = self
                .pool
                .calculate_risk(RiskCalculateRequest {
                    event: event_json,
                    cyberdna_result: cyberdna,
                    correlation_result: Some(correlation.clone()),
                    mitre_result: mitre.clone(),
                })
                .await
                .map_err(|e| e.to_string())?;
            (risk.risk_score, risk.severity, risk.triage_level)
        };

        Ok(Some(EvaluationSummary {
            org_id: event.org_id,
            device_id: event.device_id.clone(),
            event_id: event.event_id,
            record_id: event.record_id,
            mitre_technique_id: mitre.map(|m| m.technique_id),
            correlation_bonus_points: correlation.correlation_bonus_points,
            risk_score,
            severity,
            triage_level,
        }))
    }
}

fn extract_cyberdna_observation(event: &TelemetryEventRecord) -> f64 {
    for key in ["observation", "metric_value", "bytes_sent", "duration_ms"] {
        if let Some(val) = event
            .raw_payload
            .get(key)
            .and_then(|v| v.as_f64())
            .filter(|f| f.is_finite())
        {
            return val;
        }
    }
    if let Some(cmd) = event.command_line.as_deref().filter(|s| !s.is_empty()) {
        return cmd.len() as f64;
    }
    1.0
}
