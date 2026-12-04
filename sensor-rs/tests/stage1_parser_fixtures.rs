//! Stage 1 validation suite exercising all 30 synthetic fixtures (15 watched + 15 edge cases)
//! against their authoritative `expected_json/*.json` contracts.

use sentineltwin_sensor::{
    FinalProcessingDisposition, InMemoryDeduplicator, MAX_PARSER_ERROR_CHARS, MAX_RAW_XML_BYTES,
    ParseContext, ParseOutcome, QuarantineCategory, WatchedEventKey, default_watched_events,
    parse_windows_event_xml, parse_windows_event_xml_with_dedup, sha256_hex,
};
use serde::Deserialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

const TEST_DEVICE_ID: &str = "ST-DEVICE-TEST0001";
const DEFAULT_OS_HOSTNAME_FALLBACK: &str = "WORKSTATION-FALLBACK";

#[derive(Debug, Deserialize)]
struct FixtureManifest {
    watched_event_ids_count: usize,
    edge_cases_count: usize,
    total_fixtures: usize,
    fixtures: Vec<ManifestEntry>,
}

#[derive(Debug, Deserialize)]
struct ManifestEntry {
    fixture_id: String,
    fixture_filename: String,
    expected_json_filename: String,
    category: String,
    final_processing_disposition: FinalProcessingDisposition,
    quarantine_category: Option<QuarantineCategory>,
}

#[derive(Debug, Deserialize, Default)]
struct RuntimeContextFixture {
    os_hostname_fallback: Option<String>,
    wevtapi_channel_hint: Option<String>,
    wevtapi_record_id_hint: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ExpectedCheckpointDisposition {
    advances_collected_cp: bool,
    requires_backend_delivery: bool,
    quarantine_required: bool,
}

#[derive(Debug, Deserialize)]
struct ExpectedQuarantineContract {
    channel: String,
    record_id: Option<i64>,
    event_id: Option<i32>,
    event_timestamp: Option<String>,
    error_category: QuarantineCategory,
    parser_error_nonempty: bool,
    raw_xml_preserved: bool,
    raw_xml_bytes: usize,
    raw_xml_sha256: String,
    raw_xml_bounded_max_bytes: usize,
    quarantined_at_utc_z_required: bool,
}

#[derive(Debug, Deserialize)]
struct ExpectedFixtureEnvelope {
    fixture_id: String,
    source_xml_file: String,
    category: String,
    #[serde(default)]
    runtime_context: RuntimeContextFixture,
    checkpoint_disposition: ExpectedCheckpointDisposition,
    normalized_event: Option<Value>,
    quarantine_record: Option<ExpectedQuarantineContract>,
    final_processing_disposition: FinalProcessingDisposition,
    quarantine_category: Option<QuarantineCategory>,
}

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn assert_is_canonical_utc_z(ts: &str) {
    assert!(ts.ends_with('Z'), "timestamp must end in 'Z', got {ts:?}");
    let parsed = time::OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339)
        .expect("timestamp must be valid RFC3339");
    assert_eq!(parsed.offset(), time::UtcOffset::UTC);
}

fn verify_fixture_outcome(
    entry: &ManifestEntry,
    raw_xml: &str,
    expected: &ExpectedFixtureEnvelope,
    outcome: ParseOutcome,
    strict_expected_hash: bool,
) {
    assert_eq!(entry.fixture_id, expected.fixture_id);
    assert_eq!(entry.fixture_filename, expected.source_xml_file);
    assert_eq!(entry.category, expected.category);
    assert_eq!(
        entry.final_processing_disposition, expected.final_processing_disposition,
        "manifest vs expected_json disposition drift on {}",
        entry.fixture_id
    );
    assert_eq!(
        outcome.disposition, expected.final_processing_disposition,
        "parser disposition mismatch on {}",
        entry.fixture_id
    );
    assert_eq!(
        entry.quarantine_category, expected.quarantine_category,
        "manifest vs expected_json quarantine category drift on {}",
        entry.fixture_id
    );

    assert!(
        expected.checkpoint_disposition.advances_collected_cp,
        "every Stage 1 terminal outcome must cleanly advance collected_cp on {}",
        entry.fixture_id
    );
    assert_eq!(
        outcome.normalized_event.is_some(),
        expected.checkpoint_disposition.requires_backend_delivery,
        "normalized_event presence mismatch on {}",
        entry.fixture_id
    );
    assert_eq!(
        outcome.quarantine_record.is_some(),
        expected.checkpoint_disposition.quarantine_required,
        "quarantine_record presence mismatch on {}",
        entry.fixture_id
    );

    match (&outcome.normalized_event, &expected.normalized_event) {
        (Some(actual), Some(expected_val)) => {
            let actual_val = serde_json::to_value(actual).expect("serialize NormalizedEvent");
            assert_eq!(
                &actual_val, expected_val,
                "NormalizedEvent deep JSON mismatch on {}",
                entry.fixture_id
            );
            assert_is_canonical_utc_z(&actual.timestamp);
            assert_eq!(actual.timestamp, actual.event_timestamp);
            assert_eq!(actual.username, actual.user);
            assert_eq!(actual.hostname, actual.computer);
        }
        (None, None) => {}
        (actual, exp) => panic!(
            "normalized_event Option mismatch on {}: actual={actual:?} expected={exp:?}",
            entry.fixture_id
        ),
    }

    match (&outcome.quarantine_record, &expected.quarantine_record) {
        (Some(actual_q), Some(exp_q)) => {
            assert_eq!(Some(actual_q.error_category), expected.quarantine_category);
            assert_eq!(actual_q.channel, exp_q.channel, "{}", entry.fixture_id);
            assert_eq!(actual_q.record_id, exp_q.record_id, "{}", entry.fixture_id);
            assert_eq!(actual_q.event_id, exp_q.event_id, "{}", entry.fixture_id);
            assert_eq!(
                actual_q.event_timestamp, exp_q.event_timestamp,
                "{}",
                entry.fixture_id
            );
            assert_eq!(
                actual_q.error_category, exp_q.error_category,
                "{}",
                entry.fixture_id
            );
            if exp_q.parser_error_nonempty {
                assert!(
                    !actual_q.parser_error.trim().is_empty(),
                    "{}",
                    entry.fixture_id
                );
            }
            assert!(
                actual_q.parser_error.chars().count() <= MAX_PARSER_ERROR_CHARS,
                "{}",
                entry.fixture_id
            );
            assert_eq!(
                actual_q.raw_xml_bytes,
                raw_xml.len(),
                "{}",
                entry.fixture_id
            );
            assert_eq!(
                actual_q.raw_xml_sha256,
                sha256_hex(raw_xml.as_bytes()),
                "{}",
                entry.fixture_id
            );
            if strict_expected_hash {
                assert_eq!(
                    actual_q.raw_xml_bytes, exp_q.raw_xml_bytes,
                    "{}",
                    entry.fixture_id
                );
                assert_eq!(
                    actual_q.raw_xml_sha256, exp_q.raw_xml_sha256,
                    "{}",
                    entry.fixture_id
                );
            }
            assert!(
                actual_q.raw_xml_bounded.len() <= exp_q.raw_xml_bounded_max_bytes
                    && actual_q.raw_xml_bounded.len() <= MAX_RAW_XML_BYTES,
                "{}",
                entry.fixture_id
            );
            if exp_q.raw_xml_preserved && raw_xml.len() <= MAX_RAW_XML_BYTES {
                assert_eq!(actual_q.raw_xml_bounded, raw_xml, "{}", entry.fixture_id);
            }
            if exp_q.quarantined_at_utc_z_required {
                assert_is_canonical_utc_z(&actual_q.quarantined_at);
            }
        }
        (None, None) => {}
        (actual, exp) => panic!(
            "quarantine_record Option mismatch on {}: actual={actual:?} expected={exp:?}",
            entry.fixture_id
        ),
    }
}

#[test]
fn all_30_stage1_fixtures_match_expected_contracts() {
    let root = fixtures_root();
    let manifest_raw = fs::read_to_string(root.join("manifest.json")).expect("read manifest.json");
    let manifest: FixtureManifest = serde_json::from_str(&manifest_raw).expect("parse manifest");

    assert_eq!(manifest.watched_event_ids_count, 15);
    assert_eq!(manifest.edge_cases_count, 15);
    assert_eq!(manifest.total_fixtures, 30);
    assert_eq!(manifest.fixtures.len(), 30);

    let mut dedup = InMemoryDeduplicator::new();

    for entry in &manifest.fixtures {
        let xml_path = root.join(&entry.fixture_filename);
        let expected_path = root.join(&entry.expected_json_filename);

        let raw_xml = fs::read_to_string(&xml_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", xml_path.display()));
        let expected_raw = fs::read_to_string(&expected_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", expected_path.display()));
        let expected: ExpectedFixtureEnvelope = serde_json::from_str(&expected_raw)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", expected_path.display()));

        let fallback_host = expected
            .runtime_context
            .os_hostname_fallback
            .as_deref()
            .unwrap_or(DEFAULT_OS_HOSTNAME_FALLBACK);

        let mut ctx = ParseContext::new(TEST_DEVICE_ID, fallback_host);
        ctx.wevtapi_channel_hint = expected.runtime_context.wevtapi_channel_hint.as_deref();
        ctx.wevtapi_record_id_hint = expected.runtime_context.wevtapi_record_id_hint;

        // First run against raw disk bytes (CRLF on Windows) to verify exact parser byte conservation.
        let disk_outcome = parse_windows_event_xml_with_dedup(&raw_xml, &ctx, &mut dedup);
        let has_crlf = raw_xml.contains("\r\n");
        verify_fixture_outcome(entry, &raw_xml, &expected, disk_outcome, !has_crlf);

        // When disk XML uses Windows CRLF, also verify normalized LF bytes match the package's
        // canonical LF byte count and SHA-256 digests verbatim (for quarantine cases without dedup replay).
        if has_crlf && expected.quarantine_record.is_some() {
            let lf_xml = raw_xml.replace("\r\n", "\n");
            let lf_outcome = parse_windows_event_xml(&lf_xml, &ctx);
            verify_fixture_outcome(entry, &lf_xml, &expected, lf_outcome, true);
        }
    }
}

#[test]
fn stage1_4624_golden_rules_never_invent_host_ip_when_absent_or_dash() {
    let root = fixtures_root();
    let ctx = ParseContext::new(TEST_DEVICE_ID, DEFAULT_OS_HOSTNAME_FALLBACK);

    for rel in [
        "xml_edge_cases/edge_01_4624_local_service_logon.xml",
        "xml_edge_cases/edge_02_4624_ipaddress_dash.xml",
    ] {
        let xml = fs::read_to_string(root.join(rel)).expect("read 4624 fixture");
        let outcome = parse_windows_event_xml(&xml, &ctx);
        assert_eq!(
            outcome.disposition,
            FinalProcessingDisposition::PersistOrDeliver
        );
        let ev = outcome.normalized_event.expect("normalized event");
        assert_eq!(ev.event_id, 4624);
        assert_eq!(ev.source_ip, None);
    }
}

#[test]
fn oversized_malformed_xml_truncates_utf8_safely_and_hashes_full_payload() {
    let huge_padding = "A".repeat(MAX_RAW_XML_BYTES + 2048);
    let broken_xml = format!(
        "<Event><System><Channel>Security</Channel><EventRecordID>5555</EventRecordID></System><Broken>{huge_padding}"
    );
    let ctx = ParseContext::new(TEST_DEVICE_ID, DEFAULT_OS_HOSTNAME_FALLBACK);
    let outcome = parse_windows_event_xml(&broken_xml, &ctx);

    assert_eq!(
        outcome.disposition,
        FinalProcessingDisposition::QuarantineMalformedXml
    );
    let q = outcome.quarantine_record.expect("quarantine record");
    assert_eq!(q.error_category, QuarantineCategory::MalformedXml);
    assert_eq!(q.channel, "Security");
    assert_eq!(q.record_id, Some(5555));
    assert_eq!(q.raw_xml_bytes, broken_xml.len());
    assert!(q.raw_xml_bytes > MAX_RAW_XML_BYTES);
    assert_eq!(q.raw_xml_bounded.len(), MAX_RAW_XML_BYTES);
    assert_eq!(q.raw_xml_sha256.len(), 64);
    assert_is_canonical_utc_z(&q.quarantined_at);
}

#[test]
fn custom_watched_allowlist_can_restrict_to_4624_only() {
    let root = fixtures_root();
    let xml_4624 =
        fs::read_to_string(root.join("xml_watched/01_security_4624_remote_logon.xml")).unwrap();
    let xml_4625 =
        fs::read_to_string(root.join("xml_watched/02_security_4625_failed_logon.xml")).unwrap();

    let only_4624 = [WatchedEventKey {
        channel: "Security",
        event_id: 4624,
    }];
    let mut ctx = ParseContext::new(TEST_DEVICE_ID, DEFAULT_OS_HOSTNAME_FALLBACK);
    ctx.watched_events = Some(&only_4624);

    assert_eq!(default_watched_events().len(), 15);
    assert_eq!(
        parse_windows_event_xml(&xml_4624, &ctx).disposition,
        FinalProcessingDisposition::PersistOrDeliver
    );
    assert_eq!(
        parse_windows_event_xml(&xml_4625, &ctx).disposition,
        FinalProcessingDisposition::IntentionallyFiltered
    );
}

#[test]
fn quarantine_recovers_inline_channel_and_record_id_without_wevtapi_hints() {
    let root = fixtures_root();
    let ctx = ParseContext::new(TEST_DEVICE_ID, DEFAULT_OS_HOSTNAME_FALLBACK);

    for (rel, expected_rec, expected_cat) in [
        (
            "xml_edge_cases/edge_10_malformed_truncated_xml.xml",
            9110,
            QuarantineCategory::MalformedXml,
        ),
        (
            "xml_edge_cases/edge_11_hostile_dtd_entity_xml.xml",
            9111,
            QuarantineCategory::HostileXml,
        ),
    ] {
        let xml = fs::read_to_string(root.join(rel)).expect("read fixture");
        let outcome = parse_windows_event_xml(&xml, &ctx);
        let q = outcome.quarantine_record.expect("quarantine record");
        assert_eq!(q.error_category, expected_cat);
        assert_eq!(q.channel, "Security");
        assert_eq!(q.record_id, Some(expected_rec));
        assert_eq!(q.event_id, None);
    }
}

#[test]
fn missing_system_vs_partial_header_recovery_preserve_diagnostic_precision() {
    let ctx = ParseContext::new(TEST_DEVICE_ID, DEFAULT_OS_HOSTNAME_FALLBACK);

    let no_system =
        "<Event><EventData><Data Name=\"TargetUserName\">alice</Data></EventData></Event>";
    let res_no_sys = parse_windows_event_xml(no_system, &ctx);
    assert_eq!(
        res_no_sys.disposition,
        FinalProcessingDisposition::QuarantineMissingRequiredField
    );
    assert_eq!(
        res_no_sys.quarantine_record.unwrap().error_category,
        QuarantineCategory::UnexpectedXmlStructure
    );

    let missing_ts = r#"<Event><System><EventID>4624</EventID><EventRecordID>777</EventRecordID><Channel>Security</Channel></System></Event>"#;
    let res_missing_ts = parse_windows_event_xml(missing_ts, &ctx);
    assert_eq!(
        res_missing_ts.disposition,
        FinalProcessingDisposition::QuarantineMissingRequiredField
    );
    let q = res_missing_ts.quarantine_record.unwrap();
    assert_eq!(q.error_category, QuarantineCategory::MissingRequiredField);
    assert_eq!(q.channel, "Security");
    assert_eq!(q.record_id, Some(777));
    assert_eq!(q.event_id, Some(4624));
    assert_eq!(q.event_timestamp, None);
}
