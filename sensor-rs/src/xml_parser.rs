//! Pure-Rust Windows Event Log XML parser, normalizer, and quarantine builder.

use crate::model::{
    DEFAULT_MAX_SUPPORTED_VERSION, FinalProcessingDisposition, MAX_PARSER_ERROR_CHARS,
    MAX_RAW_XML_BYTES, NoopDeduplicator, NormalizedEvent, ParseContext, ParseOutcome,
    QuarantineCategory, QuarantineRecord, RecordDeduplicator, WatchedEventKey,
};
use roxmltree::{Document, Node, ParsingOptions};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

#[derive(Debug, Clone, Copy)]
enum UsernameRule {
    TargetOrSubject,
    TargetNonDashOrSubject,
    SubjectOnly,
    SysmonUser,
}

#[derive(Debug, Clone, Copy)]
struct EventSpec {
    channel: &'static str,
    event_id: i32,
    source: &'static str,
    event_type: &'static str,
    username_rule: UsernameRule,
    process_name_key: Option<&'static str>,
    parent_process_key: Option<&'static str>,
    command_line_key: Option<&'static str>,
    file_path_key: Option<&'static str>,
    source_ip_key: Option<&'static str>,
    destination_ip_key: Option<&'static str>,
    destination_port_key: Option<&'static str>,
    logon_type_key: Option<&'static str>,
    status_key: Option<&'static str>,
}

const fn spec(
    channel: &'static str,
    event_id: i32,
    source: &'static str,
    event_type: &'static str,
    username_rule: UsernameRule,
) -> EventSpec {
    EventSpec {
        channel,
        event_id,
        source,
        event_type,
        username_rule,
        process_name_key: None,
        parent_process_key: None,
        command_line_key: None,
        file_path_key: None,
        source_ip_key: None,
        destination_ip_key: None,
        destination_port_key: None,
        logon_type_key: None,
        status_key: None,
    }
}

const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";

/// Authoritative 15-event default watch table (11 Security + 4 Sysmon) per Decision D4.
const WATCHED_EVENT_SPECS: &[EventSpec] = &[
    EventSpec {
        process_name_key: Some("ProcessName"),
        source_ip_key: Some("IpAddress"),
        logon_type_key: Some("LogonType"),
        ..spec(
            "Security",
            4624,
            "Security",
            "logon",
            UsernameRule::TargetOrSubject,
        )
    },
    EventSpec {
        process_name_key: Some("ProcessName"),
        source_ip_key: Some("IpAddress"),
        logon_type_key: Some("LogonType"),
        status_key: Some("Status"),
        ..spec(
            "Security",
            4625,
            "Security",
            "failed_logon",
            UsernameRule::TargetOrSubject,
        )
    },
    EventSpec {
        logon_type_key: Some("LogonType"),
        ..spec(
            "Security",
            4634,
            "Security",
            "logoff",
            UsernameRule::TargetOrSubject,
        )
    },
    EventSpec {
        process_name_key: Some("ProcessName"),
        source_ip_key: Some("IpAddress"),
        ..spec(
            "Security",
            4648,
            "Security",
            "explicit_logon",
            UsernameRule::TargetOrSubject,
        )
    },
    EventSpec {
        process_name_key: Some("NewProcessName"),
        parent_process_key: Some("ParentProcessName"),
        command_line_key: Some("CommandLine"),
        ..spec(
            "Security",
            4688,
            "Security",
            "process_creation",
            UsernameRule::TargetNonDashOrSubject,
        )
    },
    EventSpec {
        process_name_key: Some("ProcessName"),
        status_key: Some("Status"),
        ..spec(
            "Security",
            4689,
            "Security",
            "process_exit",
            UsernameRule::SubjectOnly,
        )
    },
    spec(
        "Security",
        4698,
        "Security",
        "scheduled_task_created",
        UsernameRule::SubjectOnly,
    ),
    spec(
        "Security",
        4720,
        "Security",
        "account_created",
        UsernameRule::TargetOrSubject,
    ),
    spec(
        "Security",
        4722,
        "Security",
        "account_enabled",
        UsernameRule::TargetOrSubject,
    ),
    spec(
        "Security",
        4726,
        "Security",
        "account_deleted",
        UsernameRule::TargetOrSubject,
    ),
    spec(
        "Security",
        4732,
        "Security",
        "group_membership_change",
        UsernameRule::SubjectOnly,
    ),
    EventSpec {
        process_name_key: Some("Image"),
        parent_process_key: Some("ParentImage"),
        command_line_key: Some("CommandLine"),
        ..spec(
            SYSMON_CHANNEL,
            1,
            "Sysmon",
            "process_creation",
            UsernameRule::SysmonUser,
        )
    },
    EventSpec {
        process_name_key: Some("Image"),
        source_ip_key: Some("SourceIp"),
        destination_ip_key: Some("DestinationIp"),
        destination_port_key: Some("DestinationPort"),
        ..spec(
            SYSMON_CHANNEL,
            3,
            "Sysmon",
            "network_connection",
            UsernameRule::SysmonUser,
        )
    },
    EventSpec {
        process_name_key: Some("Image"),
        file_path_key: Some("TargetFilename"),
        ..spec(
            SYSMON_CHANNEL,
            11,
            "Sysmon",
            "file_created",
            UsernameRule::SysmonUser,
        )
    },
    EventSpec {
        process_name_key: Some("Image"),
        status_key: Some("QueryStatus"),
        ..spec(
            SYSMON_CHANNEL,
            22,
            "Sysmon",
            "dns_query",
            UsernameRule::SysmonUser,
        )
    },
];

/// Returns all 15 default watched `(channel, event_id)` keys.
pub fn default_watched_events() -> Vec<WatchedEventKey> {
    WATCHED_EVENT_SPECS
        .iter()
        .map(|s| WatchedEventKey {
            channel: s.channel,
            event_id: s.event_id,
        })
        .collect()
}

/// Parses and normalizes a single raw Windows Event Log XML string without cross-event deduplication.
pub fn parse_windows_event_xml(raw_xml: &str, ctx: &ParseContext<'_>) -> ParseOutcome {
    let mut noop = NoopDeduplicator;
    parse_windows_event_xml_with_dedup(raw_xml, ctx, &mut noop)
}

/// Parses and normalizes a Windows Event Log XML string using a `(channel, record_id)` deduplicator.
pub fn parse_windows_event_xml_with_dedup(
    raw_xml: &str,
    ctx: &ParseContext<'_>,
    dedup: &mut impl RecordDeduplicator,
) -> ParseOutcome {
    let now_utc = current_utc_z();

    // Reject DTD / entity declarations before building DOM so entity bombs are never expanded.
    if contains_hostile_dtd(raw_xml) {
        return build_quarantine_outcome(
            FinalProcessingDisposition::QuarantineMalformedXml,
            QuarantineCategory::HostileXml,
            "Rejected XML containing DTD/ENTITY declaration prior to DOM parsing",
            raw_xml,
            PartialHeader::from_raw_and_context(raw_xml, ctx),
            now_utc,
        );
    }

    let doc = match Document::parse_with_options(
        raw_xml,
        ParsingOptions {
            allow_dtd: false,
            ..ParsingOptions::default()
        },
    ) {
        Ok(doc) => doc,
        Err(err) => {
            let msg = err.to_string();
            let (category, label) = if is_dtd_parse_error(&msg) {
                (
                    QuarantineCategory::HostileXml,
                    format!("Hostile DTD rejected: {msg}"),
                )
            } else {
                (
                    QuarantineCategory::MalformedXml,
                    format!("Malformed XML syntax: {msg}"),
                )
            };
            return build_quarantine_outcome(
                FinalProcessingDisposition::QuarantineMalformedXml,
                category,
                &label,
                raw_xml,
                PartialHeader::from_raw_and_context(raw_xml, ctx),
                now_utc,
            );
        }
    };

    let root = doc.root_element();
    if root.tag_name().name() != "Event" {
        return build_quarantine_outcome(
            FinalProcessingDisposition::QuarantineMissingRequiredField,
            QuarantineCategory::UnexpectedXmlStructure,
            &format!(
                "Expected root <Event> element, found <{}>",
                root.tag_name().name()
            ),
            raw_xml,
            PartialHeader::from_raw_and_context(raw_xml, ctx),
            now_utc,
        );
    }

    let Some(system_node) = find_child_element(root, "System") else {
        return build_quarantine_outcome(
            FinalProcessingDisposition::QuarantineMissingRequiredField,
            QuarantineCategory::UnexpectedXmlStructure,
            "Missing required <System> element under <Event>",
            raw_xml,
            PartialHeader::from_raw_and_context(raw_xml, ctx),
            now_utc,
        );
    };

    let header = match extract_system_header(system_node, ctx) {
        Ok(header) => header,
        Err(HeaderError { message, partial }) => {
            return build_quarantine_outcome(
                FinalProcessingDisposition::QuarantineMissingRequiredField,
                QuarantineCategory::MissingRequiredField,
                &message,
                raw_xml,
                partial,
                now_utc,
            );
        }
    };

    let Some(spec) = lookup_watched_spec(&header.channel, header.event_id, ctx.watched_events)
    else {
        return ParseOutcome {
            disposition: FinalProcessingDisposition::IntentionallyFiltered,
            normalized_event: None,
            quarantine_record: None,
        };
    };

    let max_version = ctx
        .max_supported_version
        .unwrap_or(DEFAULT_MAX_SUPPORTED_VERSION);
    if header.version > max_version {
        return build_quarantine_outcome(
            FinalProcessingDisposition::DiagnosticUnsupportedVersion,
            QuarantineCategory::UnsupportedEventVersion,
            &format!(
                "Unsupported event schema <Version>{}</Version> (max supported {max_version}) for channel={} event_id={}",
                header.version, header.channel, header.event_id
            ),
            raw_xml,
            PartialHeader {
                channel: header.channel,
                record_id: Some(header.record_id),
                event_id: Some(header.event_id),
                event_timestamp: Some(header.timestamp_utc),
            },
            now_utc,
        );
    }

    if dedup.check_and_record(&header.channel, header.record_id) {
        return ParseOutcome {
            disposition: FinalProcessingDisposition::DuplicateIdempotent,
            normalized_event: None,
            quarantine_record: None,
        };
    }

    let metadata = extract_event_data(root);
    let normalized = build_normalized_event(header, spec, metadata, ctx);
    ParseOutcome {
        disposition: FinalProcessingDisposition::PersistOrDeliver,
        normalized_event: Some(normalized),
        quarantine_record: None,
    }
}

struct SystemHeader {
    channel: String,
    event_id: i32,
    record_id: i64,
    version: u32,
    timestamp_utc: String,
    computer: String,
}

#[derive(Debug, Clone)]
struct PartialHeader {
    channel: String,
    record_id: Option<i64>,
    event_id: Option<i32>,
    event_timestamp: Option<String>,
}

impl PartialHeader {
    fn from_raw_and_context(raw_xml: &str, ctx: &ParseContext<'_>) -> Self {
        let channel = ctx
            .wevtapi_channel_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| extract_simple_ascii_tag(raw_xml, "Channel"))
            .unwrap_or_else(|| "Unknown".to_string());

        let record_id = ctx.wevtapi_record_id_hint.or_else(|| {
            extract_simple_ascii_tag(raw_xml, "EventRecordID")?
                .parse::<i64>()
                .ok()
        });

        Self {
            channel,
            record_id,
            event_id: None,
            event_timestamp: None,
        }
    }
}

struct HeaderError {
    message: String,
    partial: PartialHeader,
}

fn extract_system_header(
    system: Node<'_, '_>,
    ctx: &ParseContext<'_>,
) -> Result<SystemHeader, HeaderError> {
    let channel_opt = child_trimmed_text(system, "Channel");
    let record_id_opt =
        child_trimmed_text(system, "EventRecordID").and_then(|s| s.parse::<i64>().ok());
    let event_id_opt = child_trimmed_text(system, "EventID").and_then(|s| s.parse::<i32>().ok());
    let timestamp_opt = find_child_element(system, "TimeCreated")
        .and_then(|n| n.attribute("SystemTime"))
        .and_then(|raw| normalize_utc_z(raw).ok());

    let partial = PartialHeader {
        channel: channel_opt
            .clone()
            .or_else(|| {
                ctx.wevtapi_channel_hint
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "Unknown".to_string()),
        record_id: record_id_opt.or(ctx.wevtapi_record_id_hint),
        event_id: event_id_opt,
        event_timestamp: timestamp_opt.clone(),
    };

    let Some(channel) = channel_opt else {
        return Err(HeaderError {
            message: "Missing or empty required <Channel> in <System>".to_string(),
            partial,
        });
    };
    let Some(record_id) = record_id_opt else {
        return Err(HeaderError {
            message: "Missing or non-integer required <EventRecordID> in <System>".to_string(),
            partial,
        });
    };
    let Some(event_id) = event_id_opt else {
        return Err(HeaderError {
            message: "Missing or non-integer required <EventID> in <System>".to_string(),
            partial,
        });
    };
    let Some(timestamp_utc) = timestamp_opt else {
        return Err(HeaderError {
            message: "Missing or invalid RFC3339 <TimeCreated SystemTime=...> in <System>"
                .to_string(),
            partial,
        });
    };

    let version = match child_trimmed_text(system, "Version") {
        Some(raw) => raw.parse::<u32>().map_err(|_| HeaderError {
            message: format!("Non-integer <Version>{raw}</Version> in <System>"),
            partial: partial.clone(),
        })?,
        None => 0,
    };

    let computer = child_trimmed_text(system, "Computer")
        .unwrap_or_else(|| ctx.os_hostname_fallback.trim().to_string());

    Ok(SystemHeader {
        channel,
        event_id,
        record_id,
        version,
        timestamp_utc,
        computer,
    })
}

fn lookup_watched_spec(
    channel: &str,
    event_id: i32,
    override_keys: Option<&[WatchedEventKey]>,
) -> Option<&'static EventSpec> {
    if let Some(allowed) = override_keys
        && !allowed
            .iter()
            .any(|k| k.channel == channel && k.event_id == event_id)
    {
        return None;
    }

    WATCHED_EVENT_SPECS
        .iter()
        .find(|s| s.channel == channel && s.event_id == event_id)
}

fn extract_event_data(root: Node<'_, '_>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(event_data) = find_child_element(root, "EventData") else {
        return map;
    };

    for child in event_data
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Data")
    {
        if let Some(name) = child
            .attribute("Name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let value = element_text(child);
            map.insert(name.to_string(), value);
        }
    }
    map
}

fn build_normalized_event(
    header: SystemHeader,
    spec: &'static EventSpec,
    metadata: BTreeMap<String, String>,
    ctx: &ParseContext<'_>,
) -> NormalizedEvent {
    let username = resolve_username(spec.username_rule, &metadata);
    let process_name = get_meta_or_empty(&metadata, spec.process_name_key);
    let parent_process = get_meta_or_empty(&metadata, spec.parent_process_key);
    let command_line = get_meta_or_empty(&metadata, spec.command_line_key);
    let file_path = get_meta_or_empty(&metadata, spec.file_path_key);
    let destination_ip = get_meta_or_empty(&metadata, spec.destination_ip_key);
    let status = get_meta_or_empty(&metadata, spec.status_key);

    let source_ip = spec
        .source_ip_key
        .and_then(|k| metadata.get(k))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "-")
        .map(str::to_string);

    let destination_port = spec
        .destination_port_key
        .and_then(|k| metadata.get(k))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "-")
        .and_then(|s| s.parse::<u16>().ok())
        .map(i64::from);

    let logon_type = spec
        .logon_type_key
        .and_then(|k| metadata.get(k))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    NormalizedEvent {
        timestamp: header.timestamp_utc.clone(),
        event_timestamp: header.timestamp_utc,
        channel: header.channel,
        source: spec.source.to_string(),
        event_id: header.event_id,
        record_id: header.record_id,
        event_type: spec.event_type.to_string(),
        hostname: header.computer.clone(),
        computer: header.computer,
        device_id: ctx.device_id.to_string(),
        username: username.clone(),
        user: username,
        process_name,
        parent_process,
        command_line,
        file_path,
        source_ip,
        destination_ip,
        destination_port,
        logon_type,
        status,
        metadata,
    }
}

fn resolve_username(rule: UsernameRule, metadata: &BTreeMap<String, String>) -> String {
    let get = |key: &str| -> Option<&str> {
        metadata
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    };

    let selected = match rule {
        UsernameRule::TargetOrSubject => get("TargetUserName").or_else(|| get("SubjectUserName")),
        UsernameRule::TargetNonDashOrSubject => get("TargetUserName")
            .filter(|v| *v != "-")
            .or_else(|| get("SubjectUserName")),
        UsernameRule::SubjectOnly => get("SubjectUserName"),
        UsernameRule::SysmonUser => get("User"),
    };

    selected.unwrap_or("Unknown").to_string()
}

fn get_meta_or_empty(metadata: &BTreeMap<String, String>, key: Option<&'static str>) -> String {
    key.and_then(|k| metadata.get(k))
        .cloned()
        .unwrap_or_default()
}

fn find_child_element<'a, 'input>(
    parent: Node<'a, 'input>,
    name: &str,
) -> Option<Node<'a, 'input>> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

fn element_text(node: Node<'_, '_>) -> String {
    node.children()
        .filter(|c| c.is_text())
        .filter_map(|c| c.text())
        .collect::<String>()
}

fn child_trimmed_text(parent: Node<'_, '_>, name: &str) -> Option<String> {
    let child = find_child_element(parent, name)?;
    let text = element_text(child);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn contains_hostile_dtd(raw_xml: &str) -> bool {
    let prefix = raw_xml.get(..raw_xml.len().min(8192)).unwrap_or(raw_xml);
    let upper = prefix.to_ascii_uppercase();
    upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY")
}

fn is_dtd_parse_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("dtd") || lower.contains("entity")
}

fn extract_simple_ascii_tag(raw_xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = raw_xml.find(&open)? + open.len();
    let end_rel = raw_xml[start..].find(&close)?;
    let val = raw_xml[start..start + end_rel].trim();
    if val.is_empty() || val.contains('<') || val.contains('&') {
        None
    } else {
        Some(val.to_string())
    }
}

fn normalize_utc_z(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty timestamp");
    }

    let dt = OffsetDateTime::parse(trimmed, &Rfc3339).map_err(|_| "invalid RFC3339 timestamp")?;
    let utc = dt.to_offset(UtcOffset::UTC);

    if let Some(stem) = trimmed.strip_suffix('Z') {
        return Ok(format!("{stem}Z"));
    }
    if let Some(stem) = trimmed.strip_suffix('z') {
        return Ok(format!("{stem}Z"));
    }

    format_offset_datetime_utc_z(utc).map_err(|_| "timestamp formatting failed")
}

fn format_offset_datetime_utc_z(utc: OffsetDateTime) -> Result<String, time::error::Format> {
    if utc.nanosecond() == 0 {
        return Ok(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            utc.year(),
            u8::from(utc.month()),
            utc.day(),
            utc.hour(),
            utc.minute(),
            utc.second(),
        ));
    }
    utc.format(&Rfc3339)
}

fn current_utc_z() -> String {
    let now = OffsetDateTime::now_utc();
    format_offset_datetime_utc_z(now).unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn build_quarantine_outcome(
    disposition: FinalProcessingDisposition,
    error_category: QuarantineCategory,
    parser_error: &str,
    raw_xml: &str,
    partial: PartialHeader,
    quarantined_at: String,
) -> ParseOutcome {
    let raw_bytes = raw_xml.len();
    let record = QuarantineRecord {
        channel: partial.channel,
        record_id: partial.record_id,
        event_id: partial.event_id,
        event_timestamp: partial.event_timestamp,
        error_category,
        parser_error: truncate_chars(parser_error, MAX_PARSER_ERROR_CHARS),
        raw_xml_bounded: truncate_utf8_bytes(raw_xml, MAX_RAW_XML_BYTES),
        raw_xml_bytes: raw_bytes,
        raw_xml_sha256: sha256_hex(raw_xml.as_bytes()),
        quarantined_at,
    };

    ParseOutcome {
        disposition,
        normalized_event: None,
        quarantine_record: Some(record),
    }
}

/// Computes lowercase hex SHA-256 of raw UTF-8/byte input for quarantine integrity checks.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_truncation_respects_multibyte_boundaries() {
        let sample = format!("{}éé", "a".repeat(MAX_RAW_XML_BYTES - 1));
        let bounded = truncate_utf8_bytes(&sample, MAX_RAW_XML_BYTES);
        assert!(bounded.len() <= MAX_RAW_XML_BYTES);
        assert_eq!(bounded.len(), MAX_RAW_XML_BYTES - 1);
        assert!(std::str::from_utf8(bounded.as_bytes()).is_ok());
    }

    #[test]
    fn timestamp_offset_converts_cleanly_to_utc_z() {
        assert_eq!(
            normalize_utc_z("2026-11-11T15:00:00+05:30").unwrap(),
            "2026-11-11T09:30:00Z"
        );
        assert_eq!(
            normalize_utc_z("2026-11-11T09:15:30.1234567Z").unwrap(),
            "2026-11-11T09:15:30.1234567Z"
        );
        assert_eq!(
            normalize_utc_z("2026-11-11T09:20:00z").unwrap(),
            "2026-11-11T09:20:00Z"
        );
    }

    #[test]
    fn default_watched_table_has_exactly_15_entries() {
        let keys = default_watched_events();
        assert_eq!(keys.len(), 15);
    }
}
