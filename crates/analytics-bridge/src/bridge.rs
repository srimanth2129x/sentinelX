use std::path::Path;

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use serde::de::DeserializeOwned;

use crate::contracts::{
    CyberDnaEvaluateRequest, CyberDnaResult, MitreEvaluateRequest, MitreMatch,
    RiskAssessment, RiskCalculateRequest, SignalCorrelationResult, SignalRecordRequest,
};
use crate::error::BridgeError;

fn ensure_sys_path(py: Python<'_>, repo_root: &Path) -> Result<(), BridgeError> {
    let sys = py.import("sys").map_err(|e| map_py_err(py, e))?;
    let sys_path_obj = sys.getattr("path").map_err(|e| map_py_err(py, e))?;
    let sys_path = sys_path_obj
        .cast::<PyList>()
        .map_err(|_| BridgeError::InvalidOutput("sys.path is not a list".to_string()))?;

    let root_str = repo_root.to_string_lossy().to_string();
    let already_present = sys_path
        .iter()
        .any(|item| item.extract::<String>().map(|s| s == root_str).unwrap_or(false));
    if !already_present {
        sys_path
            .insert(0, root_str)
            .map_err(|e| map_py_err(py, e))?;
    }
    Ok(())
}

/// Sanitize Python exceptions so raw stack traces, local file paths, and sensitive details
/// are never exposed externally. Detailed diagnostics are logged internally at debug level only.
fn map_py_err(py: Python<'_>, err: PyErr) -> BridgeError {
    let exc_type = err
        .get_type(py)
        .name()
        .and_then(|n| n.extract::<String>())
        .unwrap_or_else(|_| "PythonError".to_string());
    let summary = err.value(py).to_string();
    let first_line = summary.lines().next().unwrap_or("execution failed").trim();
    tracing::debug!(exc_type = %exc_type, detail = %first_line, "Python bridge exception");
    BridgeError::PythonException(exc_type)
}

fn json_loads<'py>(
    py: Python<'py>,
    json_mod: &Bound<'py, PyModule>,
    raw_json: &str,
) -> Result<Bound<'py, PyAny>, BridgeError> {
    json_mod
        .call_method1("loads", (raw_json,))
        .map_err(|e| map_py_err(py, e))
}

fn json_dumps_parse<T: DeserializeOwned>(
    py: Python<'_>,
    json_mod: &Bound<'_, PyModule>,
    obj: &Bound<'_, PyAny>,
) -> Result<T, BridgeError> {
    let dumped: String = json_mod
        .call_method1("dumps", (obj,))
        .map_err(|e| map_py_err(py, e))?
        .extract()
        .map_err(|_| BridgeError::InvalidOutput("json.dumps did not return str".to_string()))?;

    serde_json::from_str::<T>(&dumped)
        .map_err(|e| BridgeError::InvalidOutput(format!("failed to decode Python JSON: {e}")))
}

pub fn eval_mitre_sync(
    repo_root: &Path,
    req: &MitreEvaluateRequest,
) -> Result<Option<MitreMatch>, BridgeError> {
    let event_json =
        serde_json::to_string(&req.event_data).map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let signals_json = serde_json::to_string(&req.behavioral_signals)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let history_json = serde_json::to_string(&req.recent_connection_history)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;

    Python::attach(|py| {
        ensure_sys_path(py, repo_root)?;
        let json_mod = py.import("json").map_err(|e| map_py_err(py, e))?;
        let mitre_mod = py
            .import("backend.services.mitre_mapping")
            .map_err(|e| map_py_err(py, e))?;
        let mapper = mitre_mod
            .getattr("MitreMapper")
            .map_err(|e| map_py_err(py, e))?;

        let event_py = json_loads(py, &json_mod, &event_json)?;
        let signals_py = json_loads(py, &json_mod, &signals_json)?;
        let history_py = json_loads(py, &json_mod, &history_json)?;

        let result = mapper
            .call_method1("evaluate", (event_py, signals_py, history_py))
            .map_err(|e| map_py_err(py, e))?;

        if result.is_none() {
            return Ok(None);
        }
        let parsed: MitreMatch = json_dumps_parse(py, &json_mod, &result)?;
        Ok(Some(parsed))
    })
}

pub fn record_signal_sync(
    repo_root: &Path,
    req: &SignalRecordRequest,
) -> Result<SignalCorrelationResult, BridgeError> {
    let event_json =
        serde_json::to_string(&req.event).map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let cyberdna_json = serde_json::to_string(&req.cyberdna_result)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let mitre_json = serde_json::to_string(&req.mitre_match)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;

    Python::attach(|py| {
        ensure_sys_path(py, repo_root)?;
        let json_mod = py.import("json").map_err(|e| map_py_err(py, e))?;
        let sc_mod = py
            .import("backend.services.detection.signal_correlator")
            .map_err(|e| map_py_err(py, e))?;
        let correlator = sc_mod
            .getattr("signal_correlator")
            .map_err(|e| map_py_err(py, e))?;

        let event_py = json_loads(py, &json_mod, &event_json)?;
        let cyberdna_py = json_loads(py, &json_mod, &cyberdna_json)?;
        let mitre_py = json_loads(py, &json_mod, &mitre_json)?;

        let result = correlator
            .call_method1(
                "record_signal",
                (
                    &req.entity_id,
                    &req.signal_type,
                    event_py,
                    req.risk_contribution,
                    cyberdna_py,
                    mitre_py,
                ),
            )
            .map_err(|e| map_py_err(py, e))?;

        json_dumps_parse(py, &json_mod, &result)
    })
}

pub fn calculate_risk_sync(
    repo_root: &Path,
    req: &RiskCalculateRequest,
) -> Result<RiskAssessment, BridgeError> {
    let event_json =
        serde_json::to_string(&req.event).map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let cyberdna_json = serde_json::to_string(&req.cyberdna_result)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let corr_json = serde_json::to_string(&req.correlation_result)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let mitre_json = serde_json::to_string(&req.mitre_result)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;

    Python::attach(|py| {
        ensure_sys_path(py, repo_root)?;
        let json_mod = py.import("json").map_err(|e| map_py_err(py, e))?;
        let risk_mod = py
            .import("backend.services.risk.engine")
            .map_err(|e| map_py_err(py, e))?;
        let engine = risk_mod
            .getattr("risk_engine")
            .map_err(|e| map_py_err(py, e))?;

        let event_py = json_loads(py, &json_mod, &event_json)?;
        let cyberdna_py = json_loads(py, &json_mod, &cyberdna_json)?;
        let corr_py = json_loads(py, &json_mod, &corr_json)?;
        let mitre_py = json_loads(py, &json_mod, &mitre_json)?;

        let result = engine
            .call_method1(
                "calculate_risk",
                (event_py, cyberdna_py, corr_py, mitre_py),
            )
            .map_err(|e| map_py_err(py, e))?;

        json_dumps_parse(py, &json_mod, &result)
    })
}

pub fn eval_cyberdna_sync(
    repo_root: &Path,
    req: &CyberDnaEvaluateRequest,
) -> Result<CyberDnaResult, BridgeError> {
    Python::attach(|py| {
        ensure_sys_path(py, repo_root)?;
        let json_mod = py.import("json").map_err(|e| map_py_err(py, e))?;
        let cdna_mod = py
            .import("backend.services.cyberdna.engine")
            .map_err(|e| map_py_err(py, e))?;
        let engine = cdna_mod
            .getattr("cyberdna_engine")
            .map_err(|e| map_py_err(py, e))?;

        let kwargs = PyDict::new(py);
        kwargs
            .set_item("gate_anomalies", req.gate_anomalies)
            .map_err(|e| map_py_err(py, e))?;
        if let Some(ref db_path) = req.db_path {
            kwargs
                .set_item("db_path", db_path)
                .map_err(|e| map_py_err(py, e))?;
        }
        kwargs
            .set_item("peer_group", &req.peer_group)
            .map_err(|e| map_py_err(py, e))?;
        kwargs
            .set_item("alpha", req.alpha)
            .map_err(|e| map_py_err(py, e))?;

        let result = engine
            .call_method(
                "evaluate_and_update",
                (&req.metric_key, &req.entity_id, req.observation),
                Some(&kwargs),
            )
            .map_err(|e| map_py_err(py, e))?;

        json_dumps_parse(py, &json_mod, &result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyo3::exceptions::PyFileNotFoundError;

    #[test]
    fn path_bearing_python_exception_is_sanitized_to_class_name_only() {
        Python::attach(|py| {
            let err = PyFileNotFoundError::new_err(
                "No such file or directory: 'C:\\Users\\secret_admin\\data\\sentineltwin.db'",
            );
            let mapped = map_py_err(py, err);
            match mapped {
                BridgeError::PythonException(msg) => {
                    assert_eq!(msg, "FileNotFoundError");
                    assert!(!msg.contains("Users"));
                    assert!(!msg.contains("secret_admin"));
                    assert!(!msg.contains("sentineltwin.db"));
                    assert!(!msg.contains("Traceback"));
                }
                other => panic!("expected PythonException, got {other:?}"),
            }
        });
    }

    #[test]
    fn malformed_python_output_returns_invalid_output() {
        Python::attach(|py| {
            let json_mod = py.import("json").unwrap();
            let obj = json_mod.call_method1("loads", ("{\"unexpected\": 123}",)).unwrap();
            let res: Result<MitreMatch, BridgeError> = json_dumps_parse(py, &json_mod, &obj);
            assert!(matches!(res, Err(BridgeError::InvalidOutput(_))));
        });
    }
}
