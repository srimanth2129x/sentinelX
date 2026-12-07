use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreMatch {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: String,
    pub confidence: String,
    pub matched_rule: String,
    pub reason: String,
    pub supporting_event_ids: Vec<String>,
    pub status: String,
}

struct TechniqueMeta {
    id: &'static str,
    name: &'static str,
    tactic: &'static str,
    confidence: &'static str,
}

const T1059_001: TechniqueMeta = TechniqueMeta {
    id: "T1059.001",
    name: "Command and Scripting Interpreter: PowerShell",
    tactic: "Execution",
    confidence: "HIGH",
};
const T1059_003: TechniqueMeta = TechniqueMeta {
    id: "T1059.003",
    name: "Command and Scripting Interpreter: Windows Command Shell",
    tactic: "Execution",
    confidence: "HIGH",
};
const T1003_001: TechniqueMeta = TechniqueMeta {
    id: "T1003.001",
    name: "OS Credential Dumping: LSASS Memory",
    tactic: "Credential Access",
    confidence: "VERY HIGH",
};
const T1543_003: TechniqueMeta = TechniqueMeta {
    id: "T1543.003",
    name: "Create or Modify System Process: Windows Service",
    tactic: "Persistence / Privilege Escalation",
    confidence: "HIGH",
};
const T1070_001: TechniqueMeta = TechniqueMeta {
    id: "T1070.001",
    name: "Indicator Removal on Host: Clear Windows Event Logs",
    tactic: "Defense Evasion",
    confidence: "VERY HIGH",
};
const T1046: TechniqueMeta = TechniqueMeta {
    id: "T1046",
    name: "Network Service Discovery",
    tactic: "Discovery",
    confidence: "HIGH",
};
const T1082: TechniqueMeta = TechniqueMeta {
    id: "T1082",
    name: "System Information Discovery",
    tactic: "Discovery",
    confidence: "MEDIUM",
};
const T1041: TechniqueMeta = TechniqueMeta {
    id: "T1041",
    name: "Exfiltration Over C2 Channel",
    tactic: "Exfiltration",
    confidence: "MEDIUM",
};
const T1053_005: TechniqueMeta = TechniqueMeta {
    id: "T1053.005",
    name: "Scheduled Task/Job: Scheduled Task",
    tactic: "Persistence / Privilege Escalation",
    confidence: "HIGH",
};
const T1136_001: TechniqueMeta = TechniqueMeta {
    id: "T1136.001",
    name: "Create Account: Local Account",
    tactic: "Persistence",
    confidence: "HIGH",
};
const T1098: TechniqueMeta = TechniqueMeta {
    id: "T1098",
    name: "Account Manipulation: Privileged Group Addition",
    tactic: "Persistence / Privilege Escalation",
    confidence: "HIGH",
};

fn build_match(
    meta: TechniqueMeta,
    rule: &str,
    reason: String,
    supporting_event_ids: Vec<String>,
) -> MitreMatch {
    MitreMatch {
        technique_id: meta.id.to_string(),
        technique_name: meta.name.to_string(),
        tactic: meta.tactic.to_string(),
        confidence: meta.confidence.to_string(),
        matched_rule: rule.to_string(),
        reason,
        supporting_event_ids,
        status: "matched".to_string(),
    }
}

fn value_as_nonempty_string(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(if *b { "True" } else { "False" }.to_string()),
        _ => None,
    }
}

fn value_as_i64(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn first_str_ci(map: &serde_json::Map<String, Value>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = value_as_nonempty_string(map.get(*k)) {
            return s;
        }
    }
    String::new()
}

/// Native Rust port of `backend/services/mitre_mapping.py::MitreMapper`.
pub struct MitreMapper;

impl MitreMapper {
    pub fn evaluate(
        event_data: &Value,
        behavioral_signals: &[String],
        recent_connection_history: &[Value],
    ) -> Option<MitreMatch> {
        let obj = event_data.as_object()?;

        let event_id_raw = value_as_nonempty_string(obj.get("event_type"))
            .or_else(|| value_as_nonempty_string(obj.get("event_id")))
            .unwrap_or_default();
        let event_id = event_id_raw
            .replace("Sysmon_", "")
            .replace("Event_", "")
            .trim()
            .to_string();

        let (mut cmd_line, mut proc_name, target_proc, access_mask, outbound_bytes, dest_port) =
            match obj.get("details") {
                Some(Value::String(s)) => {
                    let lower = s.to_lowercase();
                    (
                        lower.clone(),
                        lower,
                        String::new(),
                        String::new(),
                        0i64,
                        0i64,
                    )
                }
                Some(Value::Object(details)) => (
                    first_str_ci(details, &["command_line", "CommandLine"]).to_lowercase(),
                    first_str_ci(details, &["process_name", "Image", "ParentImage"]).to_lowercase(),
                    first_str_ci(details, &["target_process", "TargetImage"]).to_lowercase(),
                    first_str_ci(details, &["granted_access", "GrantedAccess"]).to_uppercase(),
                    value_as_i64(
                        details
                            .get("bytes_sent")
                            .or_else(|| details.get("outbound_bytes")),
                    ),
                    value_as_i64(
                        details
                            .get("destination_port")
                            .or_else(|| details.get("DestinationPort")),
                    ),
                ),
                _ => (
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    0i64,
                    0i64,
                ),
            };

        if cmd_line.is_empty() {
            if let Some(s) = value_as_nonempty_string(obj.get("command_line")) {
                cmd_line = s.to_lowercase();
            }
        }
        if proc_name.is_empty() {
            if let Some(s) = value_as_nonempty_string(obj.get("process_name")) {
                proc_name = s.to_lowercase();
            }
        }

        let supporting_events =
            vec![value_as_nonempty_string(obj.get("id"))
                .unwrap_or_else(|| format!("evt-{event_id}"))];

        // Rule 1: T1059.001 - PowerShell (Execution)
        if proc_name.contains("powershell")
            || proc_name.contains("pwsh")
            || cmd_line.contains("powershell.exe")
        {
            let indicators = [
                "-enc",
                "downloadstring",
                "iex",
                "bypass",
                "-encodedcommand",
                "invoke-expression",
            ];
            if let Some(flag) = indicators.iter().find(|f| cmd_line.contains(**f)) {
                return Some(build_match(
                    T1059_001,
                    "Suspicious PowerShell Invocations",
                    format!("PowerShell spawned with dangerous parameter/behavior: '{flag}'."),
                    supporting_events,
                ));
            }
        }

        // Rule 2: T1059.003 - Windows Command Shell (Execution)
        if proc_name.contains("cmd.exe") || cmd_line.contains("cmd.exe") {
            let lotl_bins = ["certutil", "bitsadmin", "curl"];
            if let Some(bin) = lotl_bins.iter().find(|b| cmd_line.contains(**b)) {
                return Some(build_match(
                    T1059_003,
                    "Command Shell Living-off-the-Land Invocation",
                    format!("Windows Command Prompt executed with secondary utility: '{bin}'."),
                    supporting_events,
                ));
            }
        }

        // Rule 3: T1003.001 - LSASS Memory Dumping (Credential Access)
        if (event_id == "10" || event_id_raw.to_lowercase().contains("processaccess"))
            && (target_proc.contains("lsass.exe") || target_proc.contains("lsass"))
        {
            let dangerous_masks = ["0X1010", "0X1F0FFF", "0X1410", "0X143A"];
            if dangerous_masks.iter().any(|m| access_mask.contains(*m))
                || proc_name.contains("procdump")
            {
                return Some(build_match(
                    T1003_001,
                    "LSASS Process Handle Access Request",
                    format!(
                        "Process '{proc_name}' requested high-privilege memory access mask {access_mask} against lsass.exe."
                    ),
                    supporting_events,
                ));
            }
        }

        // Rule 4: T1543.003 - Windows Service Creation
        let base_proc = proc_name
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(proc_name.as_str());
        let is_sc_proc = base_proc == "sc"
            || base_proc == "sc.exe"
            || cmd_line.starts_with("sc ")
            || cmd_line.starts_with("sc.exe ");
        if event_id == "7045"
            || (is_sc_proc && cmd_line.contains("create"))
            || cmd_line.contains("new-service")
        {
            return Some(build_match(
                T1543_003,
                "Service Installation Signature",
                "Observed creation of a new Windows Service binary path or service registration."
                    .to_string(),
                supporting_events,
            ));
        }

        // Rule 5: T1070.001 - Clear Windows Event Logs
        if (event_id == "1102"
            || event_id == "104"
            || proc_name.contains("wevtutil")
            || cmd_line.contains("wevtutil"))
            && (cmd_line.contains("cl")
                || cmd_line.contains("clear-log")
                || event_id == "1102"
                || event_id == "104")
        {
            return Some(build_match(
                T1070_001,
                "Security/System Audit Log Cleared",
                format!(
                    "Audit log destruction activity detected (Event ID: {event_id} or wevtutil cl)."
                ),
                supporting_events,
            ));
        }

        // Rule 6: T1046 - Network Service Discovery
        if behavioral_signals
            .iter()
            .any(|s| s == "PORT_SCAN_DETECTED" || s == "NETWORK_SWEEP")
        {
            return Some(build_match(
                T1046,
                "Rapid Multi-Host/Port Sweep",
                "Behavioral telemetry registered rapid sequential connections across multiple destination endpoints/ports.".to_string(),
                supporting_events,
            ));
        }

        if !recent_connection_history.is_empty() {
            let unique_targets: HashSet<String> = recent_connection_history
                .iter()
                .map(|c| {
                    let ip = c
                        .get("dest_ip")
                        .and_then(|v| match v {
                            Value::String(s) => Some(s.clone()),
                            Value::Null => None,
                            other => Some(other.to_string()),
                        })
                        .unwrap_or_else(|| "None".to_string());
                    let port = c
                        .get("dest_port")
                        .and_then(|v| match v {
                            Value::String(s) => Some(s.clone()),
                            Value::Number(n) => Some(n.to_string()),
                            Value::Null => None,
                            other => Some(other.to_string()),
                        })
                        .unwrap_or_else(|| "None".to_string());
                    format!("{ip}:{port}")
                })
                .collect();
            if unique_targets.len() >= 5 {
                return Some(build_match(
                    T1046,
                    "Sequential Connection Anomaly",
                    format!(
                        "Host established {} distinct network endpoints within the detection window.",
                        unique_targets.len()
                    ),
                    supporting_events,
                ));
            }
        }

        // Rule 7: T1082 - System Information Discovery (whoami.exe excluded)
        if proc_name.contains("systeminfo.exe")
            || cmd_line.contains("systeminfo.exe")
            || proc_name.trim() == "systeminfo"
        {
            return Some(build_match(
                T1082,
                "System Profiling Discovery Utility",
                "Execution of systeminfo.exe to query host architecture, OS build, and patch level."
                    .to_string(),
                supporting_events,
            ));
        }

        // Rule 8: T1041 - Exfiltration Over C2 Channel
        if behavioral_signals
            .iter()
            .any(|s| s == "HIGH_OUTBOUND_ANOMALY")
            || (outbound_bytes > 5_000_000 && !matches!(dest_port, 80 | 443 | 8080))
        {
            let mb = ((outbound_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0;
            return Some(build_match(
                T1041,
                "Outbound Data Anomaly",
                format!(
                    "Unusual volumetric outbound transfer ({mb} MB) to port {dest_port} outside baseline."
                ),
                supporting_events,
            ));
        }

        // Rule 9: T1053.005 - Scheduled Task
        let schtasks_persistence = (proc_name.contains("schtasks") || cmd_line.contains("schtasks"))
            && (cmd_line.contains("/create")
                || cmd_line.contains("/change")
                || cmd_line.contains("/xml")
                || cmd_line.contains("-create")
                || cmd_line.contains("register-scheduledtask"));
        if event_id == "4698"
            || event_id == "scheduled_task_created"
            || schtasks_persistence
        {
            return Some(build_match(
                T1053_005,
                "Scheduled Task Persistence / Execution",
                "Creation or modification of a Windows scheduled task for persistence (Event 4698 / schtasks.exe).".to_string(),
                supporting_events,
            ));
        }

        // Rule 10: T1136.001 - Create Account: Local Account
        if event_id == "4720"
            || event_id == "account_created"
            || (proc_name.contains("net")
                && cmd_line.contains("user")
                && (cmd_line.contains("/add") || cmd_line.contains("-add")))
        {
            return Some(build_match(
                T1136_001,
                "Local Account Creation",
                "A new local user account was created on the system (Event 4720 / net user /add)."
                    .to_string(),
                supporting_events,
            ));
        }

        // Rule 11: T1098 - Account Manipulation
        if event_id == "4732"
            || event_id == "group_membership_change"
            || (cmd_line.contains("localgroup")
                && (cmd_line.contains("admin") || cmd_line.contains("/add")))
        {
            return Some(build_match(
                T1098,
                "Privileged Group Membership Addition",
                "A user account was added to a privileged security group (Event 4732 / net localgroup administrators).".to_string(),
                supporting_events,
            ));
        }

        None
    }
}
