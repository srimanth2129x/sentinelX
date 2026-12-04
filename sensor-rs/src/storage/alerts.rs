//! Persistent system alerts queue and Win32 Application Event Log notification.
//!
//! Subsystem owned by `spill-engine`.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::fmt;

use super::schema::now_rfc3339;

/// Severity classification for persistent system alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertSeverity {
    Critical,
    High,
    Warning,
}

impl AlertSeverity {
    /// Returns the database string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Warning => "WARNING",
        }
    }

    /// Parses from database string representation.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "CRITICAL" => Some(Self::Critical),
            "HIGH" => Some(Self::High),
            "WARNING" => Some(Self::Warning),
            _ => None,
        }
    }
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Delivery status for persistent system alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertStatus {
    Pending,
    Sent,
}

impl AlertStatus {
    /// Returns the database string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Sent => "SENT",
        }
    }

    /// Parses from database string representation.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "PENDING" => Some(Self::Pending),
            "SENT" => Some(Self::Sent),
            _ => None,
        }
    }
}

impl fmt::Display for AlertStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// A persistent system alert record stored in `pending_system_alerts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRecord {
    pub alert_id: String,
    pub alert_type: String,
    pub severity: AlertSeverity,
    pub details_json: String,
    pub created_at: String,
    pub status: AlertStatus,
}

/// Generates a unique alert ID with timestamp and pseudorandom hex suffix.
pub fn generate_alert_id(alert_type: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let clean_type: String = alert_type
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    format!("alt_{}_{:x}", clean_type.to_lowercase(), nanos)
}

/// Persists a new system alert to `pending_system_alerts`.
///
/// Returns the generated `alert_id`.
pub fn persist_alert(
    conn: &Connection,
    alert_type: &str,
    severity: AlertSeverity,
    details_json: &str,
) -> rusqlite::Result<String> {
    let alert_id = generate_alert_id(alert_type);
    let now = now_rfc3339();

    conn.execute(
        "INSERT INTO pending_system_alerts (
            alert_id, alert_type, severity, details_json, created_at, status
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'PENDING')",
        params![alert_id, alert_type, severity.as_str(), details_json, now],
    )?;

    Ok(alert_id)
}

/// Inserts an explicit `AlertRecord` into `pending_system_alerts`.
pub fn insert_alert(conn: &Connection, alert: &AlertRecord) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO pending_system_alerts (
            alert_id, alert_type, severity, details_json, created_at, status
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(alert_id) DO UPDATE SET
            alert_type = excluded.alert_type,
            severity = excluded.severity,
            details_json = excluded.details_json,
            status = excluded.status",
        params![
            alert.alert_id,
            alert.alert_type,
            alert.severity.as_str(),
            alert.details_json,
            alert.created_at,
            alert.status.as_str(),
        ],
    )?;
    Ok(())
}

/// Retrieves a specific alert by its `alert_id`.
pub fn get_alert(conn: &Connection, alert_id: &str) -> rusqlite::Result<Option<AlertRecord>> {
    conn.query_row(
        "SELECT alert_id, alert_type, severity, details_json, created_at, status
         FROM pending_system_alerts WHERE alert_id = ?1",
        [alert_id],
        |row| {
            let sev_str: String = row.get(2)?;
            let stat_str: String = row.get(5)?;
            Ok(AlertRecord {
                alert_id: row.get(0)?,
                alert_type: row.get(1)?,
                severity: AlertSeverity::parse(&sev_str).unwrap_or(AlertSeverity::Warning),
                details_json: row.get(3)?,
                created_at: row.get(4)?,
                status: AlertStatus::parse(&stat_str).unwrap_or(AlertStatus::Pending),
            })
        },
    )
    .optional()
}

/// Retrieves up to `limit` pending alerts ordered chronologically by `created_at ASC`.
pub fn get_pending_alerts(conn: &Connection, limit: usize) -> rusqlite::Result<Vec<AlertRecord>> {
    let mut stmt = conn.prepare(
        "SELECT alert_id, alert_type, severity, details_json, created_at, status
         FROM pending_system_alerts
         WHERE status = 'PENDING'
         ORDER BY created_at ASC
         LIMIT ?1",
    )?;

    let rows = stmt.query_map(params![limit as i64], |row| {
        let sev_str: String = row.get(2)?;
        let stat_str: String = row.get(5)?;
        Ok(AlertRecord {
            alert_id: row.get(0)?,
            alert_type: row.get(1)?,
            severity: AlertSeverity::parse(&sev_str).unwrap_or(AlertSeverity::Warning),
            details_json: row.get(3)?,
            created_at: row.get(4)?,
            status: AlertStatus::parse(&stat_str).unwrap_or(AlertStatus::Pending),
        })
    })?;

    let mut alerts = Vec::new();
    for alert in rows {
        alerts.push(alert?);
    }
    Ok(alerts)
}

/// Marks an alert as `SENT`. Returns `true` if an alert was updated.
pub fn mark_alert_sent(conn: &Connection, alert_id: &str) -> rusqlite::Result<bool> {
    let affected = conn.execute(
        "UPDATE pending_system_alerts SET status = 'SENT' WHERE alert_id = ?1",
        [alert_id],
    )?;
    Ok(affected > 0)
}

/// Counts total pending alerts.
pub fn count_pending_alerts(conn: &Connection) -> rusqlite::Result<usize> {
    conn.query_row(
        "SELECT COUNT(*) FROM pending_system_alerts WHERE status = 'PENDING'",
        [],
        |row| row.get(0),
    )
}

/// Prunes alerts in `SENT` status up to `limit`. Returns the count of deleted rows.
pub fn prune_sent_alerts(conn: &Connection, limit: usize) -> rusqlite::Result<usize> {
    let affected = conn.execute(
        "DELETE FROM pending_system_alerts
         WHERE alert_id IN (
             SELECT alert_id FROM pending_system_alerts
             WHERE status = 'SENT'
             ORDER BY created_at ASC
             LIMIT ?1
         )",
        params![limit as i64],
    )?;
    Ok(affected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::schema::initialize_schema;

    fn setup_test_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        initialize_schema(&conn).unwrap();
        conn
    }

    #[test]
    fn test_persist_and_retrieve_alert() {
        let conn = setup_test_db();
        let alert_id = persist_alert(
            &conn,
            "LOST_PARTITION",
            AlertSeverity::Critical,
            r#"{"partition_id": "part_1", "reason": "missing on disk"}"#,
        )
        .unwrap();

        assert!(alert_id.starts_with("alt_lost_partition_"));
        assert_eq!(count_pending_alerts(&conn).unwrap(), 1);

        let pending = get_pending_alerts(&conn, 10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].alert_id, alert_id);
        assert_eq!(pending[0].alert_type, "LOST_PARTITION");
        assert_eq!(pending[0].severity, AlertSeverity::Critical);
        assert_eq!(pending[0].status, AlertStatus::Pending);

        let retrieved = get_alert(&conn, &alert_id).unwrap().unwrap();
        assert_eq!(retrieved.alert_id, alert_id);

        let marked = mark_alert_sent(&conn, &alert_id).unwrap();
        assert!(marked);
        assert_eq!(count_pending_alerts(&conn).unwrap(), 0);

        let pruned = prune_sent_alerts(&conn, 10).unwrap();
        assert_eq!(pruned, 1);
        assert!(get_alert(&conn, &alert_id).unwrap().is_none());
    }

    #[test]
    fn test_alert_severity_and_status_parsing() {
        assert_eq!(
            AlertSeverity::parse("CRITICAL"),
            Some(AlertSeverity::Critical)
        );
        assert_eq!(AlertSeverity::parse("HIGH"), Some(AlertSeverity::High));
        assert_eq!(
            AlertSeverity::parse("WARNING"),
            Some(AlertSeverity::Warning)
        );
        assert_eq!(AlertSeverity::parse("INVALID"), None);

        assert_eq!(AlertStatus::parse("PENDING"), Some(AlertStatus::Pending));
        assert_eq!(AlertStatus::parse("SENT"), Some(AlertStatus::Sent));
        assert_eq!(AlertStatus::parse("INVALID"), None);
    }
}
