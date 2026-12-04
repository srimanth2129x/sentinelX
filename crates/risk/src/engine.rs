//! Explainable Point-Based Risk Engine & Triage Gate.
//!
//! Native Rust port of `backend/services/risk/engine.py` (`RiskEngine`),
//! preserving exact scoring, threshold, severity, triage gate, and contributor
//! formatting behavior.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskBreakdownItem {
    pub category: String,
    pub points: i32,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateEvaluation {
    pub triage_level: String,
    pub gate_decision: String,
    pub trigger_propagation_analysis: bool,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Default, Clone, Copy)]
pub struct RiskEngine;

impl RiskEngine {
    pub const GATE_LOW_MAX: i32 = 29;
    pub const GATE_MEDIUM_MAX: i32 = 69;
    pub const GATE_HIGH_MIN: i32 = 70;

    pub fn new() -> Self {
        Self
    }

    /// Evaluates the LOW / MEDIUM / HIGH Triage Gate for a given risk score.
    pub fn evaluate_gate(&self, risk_score: i32) -> GateEvaluation {
        if risk_score >= Self::GATE_HIGH_MIN {
            GateEvaluation {
                triage_level: "HIGH".to_string(),
                gate_decision: "TRIGGER_PROPAGATION_ANALYSIS".to_string(),
                trigger_propagation_analysis: true,
                description: "Risk score exceeded critical threshold (>=70). Triggering Digital Twin attack path simulation.".to_string(),
            }
        } else if risk_score > Self::GATE_LOW_MAX {
            GateEvaluation {
                triage_level: "MEDIUM".to_string(),
                gate_decision: "FLAG_SUSPICIOUS_ALERT".to_string(),
                trigger_propagation_analysis: false,
                description:
                    "Suspicious behavior (30-69). Generating security alert for SOC inspection."
                        .to_string(),
            }
        } else {
            GateEvaluation {
                triage_level: "LOW".to_string(),
                gate_decision: "LOG_ONLY".to_string(),
                trigger_propagation_analysis: false,
                description:
                    "Nominal activity (0-29). Ingesting for continuous baseline calculation."
                        .to_string(),
            }
        }
    }

    /// Calculates an explainable 0-100 point risk assessment from event telemetry
    /// and optional CyberDNA, signal correlation, and MITRE ATT&CK outputs.
    pub fn calculate_risk(
        &self,
        event: &Value,
        cyberdna_result: Option<&Value>,
        correlation_result: Option<&Value>,
        mitre_result: Option<&Value>,
    ) -> RiskAssessment {
        let mut breakdown: Vec<RiskBreakdownItem> = Vec::new();
        let mut total_points: i32 = 0;

        let cyberdna = cyberdna_result.filter(|v| is_truthy(v));

        // ---------------------------------------------------------
        // 1. CyberDNA Personal Baseline Anomaly
        // ---------------------------------------------------------
        if let Some(cdna) = cyberdna {
            if cdna.get("is_anomaly").is_some_and(is_truthy) {
                let (z, z_str) = number_or_default(cdna.get("z_score"), 0.0, "0.0");
                let pts = ((z * 8.0).trunc() as i32).clamp(15, 35);
                let metric_key = py_opt_display(cdna.get("metric_key"));
                breakdown.push(RiskBreakdownItem {
                    category: "Behavioral Anomaly (CyberDNA Personal)".to_string(),
                    points: pts,
                    detail: format!(
                        "Statistical metric '{metric_key}' deviated by {z_str} sigma from personal baseline"
                    ),
                });
                total_points += pts;
            }
        }

        // ---------------------------------------------------------
        // 2. CyberDNA Peer-Group Anomaly & Deviation
        // ---------------------------------------------------------
        if let Some(cdna) = cyberdna {
            if cdna.get("peer_outlier").is_some_and(is_truthy) {
                let (pz, pz_str) = number_or_default(cdna.get("peer_z_score"), 0.0, "0.0");
                let p_pts = ((pz * 4.0).trunc() as i32).clamp(10, 20);
                let peer_group = py_get_or_default(cdna.get("peer_group"), "workstation");
                breakdown.push(RiskBreakdownItem {
                    category: "Cohort Anomaly (CyberDNA Peer Group)".to_string(),
                    points: p_pts,
                    detail: format!(
                        "Activity deviated by {pz_str} sigma from {peer_group} peer cohort"
                    ),
                });
                total_points += p_pts;
            }
        }

        // ---------------------------------------------------------
        // 3. CyberDNA Behavioral Drift Detection
        // ---------------------------------------------------------
        if let Some(cdna) = cyberdna {
            if cdna.get("drift_detected").is_some_and(is_truthy) {
                let (d_score, d_str) = number_or_default(cdna.get("drift_score"), 20.0, "20.0");
                let d_pts = ((d_score * 0.2).trunc() as i32).clamp(5, 15);
                breakdown.push(RiskBreakdownItem {
                    category: "Behavioral Drift (CyberDNA)".to_string(),
                    points: d_pts,
                    detail: format!(
                        "Gradual behavioral drift detected against historical baseline (score: {d_str})"
                    ),
                });
                total_points += d_pts;
            }
        }

        // ---------------------------------------------------------
        // 4. Authentication Failure Spikes (Event 4625)
        // ---------------------------------------------------------
        let is_4625 = event
            .get("event_id")
            .and_then(|v| {
                v.as_i64()
                    .map(|n| n == 4625)
                    .or_else(|| v.as_f64().map(|f| f == 4625.0))
            })
            .unwrap_or(false);
        if is_4625 {
            let pts = 20;
            let user = py_get_or_default(event.get("user"), "Unknown");
            breakdown.push(RiskBreakdownItem {
                category: "Authentication Failure".to_string(),
                points: pts,
                detail: format!("Failed Windows Logon (4625) for user: {user}"),
            });
            total_points += pts;
        }

        // ---------------------------------------------------------
        // 5. Process & Command Line Mutation Analysis (Event 4688 / Sysmon 1)
        // ---------------------------------------------------------
        let proc = str_or_empty(event.get("process_name")).to_lowercase();
        let cmd = str_or_empty(event.get("command_line")).to_lowercase();
        let parent = str_or_empty(event.get("parent_process")).to_lowercase();

        const SCRIPT_INTERPRETERS: &[&str] = &[
            "powershell.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "certutil.exe",
        ];

        if SCRIPT_INTERPRETERS.iter().any(|si| proc.contains(si)) {
            const SUSPICIOUS_FLAGS: &[&str] = &[
                "-enc",
                "-encodedcommand",
                "-w hidden",
                "-windowstyle hidden",
                "-nop",
                "-noprofile",
                "-noni",
                "-ep bypass",
                "bypass",
                "iex",
                "downloadstring",
                "downloadfile",
                "mimikatz",
                "http://",
                "https://",
                "vssadmin",
                "invoke-expression",
            ];

            let matched_flags: Vec<&str> = SUSPICIOUS_FLAGS
                .iter()
                .copied()
                .filter(|flag| cmd.contains(flag))
                .collect();

            if !matched_flags.is_empty() {
                let pts = 30;
                breakdown.push(RiskBreakdownItem {
                    category: "Suspicious Process Execution".to_string(),
                    points: pts,
                    detail: format!(
                        "Detected evasive execution flags: {}",
                        matched_flags.join(", ")
                    ),
                });
                total_points += pts;
            }

            const UNUSUAL_PARENTS: &[&str] = &[
                "winword.exe",
                "excel.exe",
                "powerpnt.exe",
                "outlook.exe",
                "acrobat.exe",
                "acrord32.exe",
                "wmiprvse.exe",
                "explorer.exe",
            ];

            if UNUSUAL_PARENTS.iter().any(|p| parent.contains(p)) {
                let pts = 25;
                let raw_parent = py_opt_display(event.get("parent_process"));
                breakdown.push(RiskBreakdownItem {
                    category: "Anomalous Parent Process".to_string(),
                    points: pts,
                    detail: format!(
                        "Script interpreter spawned by unusual parent application: {raw_parent}"
                    ),
                });
                total_points += pts;
            }
        }

        // ---------------------------------------------------------
        // 6. MITRE ATT&CK Mapping
        // ---------------------------------------------------------
        if let Some(mitre) = mitre_result.filter(|v| is_truthy(v)) {
            let m_pts = 20;
            let technique_id = py_get_or_default(mitre.get("technique_id"), "");
            let technique_name =
                py_get_or_default(mitre.get("technique_name"), "Technique Matched");
            let reason = py_get_or_default(mitre.get("reason"), "");
            breakdown.push(RiskBreakdownItem {
                category: format!("MITRE ATT&CK ({technique_id})"),
                points: m_pts,
                detail: format!("{technique_name}: {reason}"),
            });
            total_points += m_pts;
        }

        // ---------------------------------------------------------
        // 7. Multi-Signal Threat Correlation
        // ---------------------------------------------------------
        if let Some(corr) = correlation_result.filter(|v| is_truthy(v)) {
            if corr.get("has_correlation").is_some_and(is_truthy) {
                if let Some(patterns) = corr.get("patterns_matched").and_then(Value::as_array) {
                    for pat in patterns {
                        let p_points = pat
                            .get("points")
                            .and_then(|v| v.as_i64())
                            .map(|n| n as i32)
                            .unwrap_or(15);
                        let pattern_name = py_opt_display(pat.get("pattern"));
                        let detail = py_get_or_default(pat.get("detail"), "");
                        breakdown.push(RiskBreakdownItem {
                            category: format!("Correlated Attack Pattern: {pattern_name}"),
                            points: p_points,
                            detail,
                        });
                        total_points += p_points;
                    }
                }
            }
        }

        let final_score = total_points.min(100);

        // ---------------------------------------------------------
        // 8. LOW / MEDIUM / HIGH Risk Triage Gate
        // ---------------------------------------------------------
        let gate = self.evaluate_gate(final_score);
        let severity = if final_score >= 75 {
            "Critical"
        } else if final_score >= 50 {
            "High"
        } else if final_score >= 25 {
            "Medium"
        } else {
            "Low"
        };

        RiskAssessment {
            risk_score: final_score,
            score_type: "Explainable Point Model (0-100 Points)".to_string(),
            contributors: breakdown,
            severity: severity.to_string(),
            triage_level: gate.triage_level,
            gate_decision: gate.gate_decision,
            trigger_propagation_analysis: gate.trigger_propagation_analysis,
        }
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

fn str_or_empty(value: Option<&Value>) -> &str {
    match value {
        Some(Value::String(s)) => s.as_str(),
        _ => "",
    }
}

fn py_opt_display(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(other) => other.to_string(),
    }
}

fn py_get_or_default(value: Option<&Value>, default: &str) -> String {
    match value {
        None => default.to_string(),
        Some(Value::Null) => "None".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(other) => other.to_string(),
    }
}

fn number_or_default(value: Option<&Value>, default_f: f64, default_str: &str) -> (f64, String) {
    match value {
        Some(Value::Number(n)) => (n.as_f64().unwrap_or(default_f), n.to_string()),
        _ => (default_f, default_str.to_string()),
    }
}
