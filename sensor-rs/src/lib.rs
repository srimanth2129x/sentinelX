//! SentinelTwin Phase 2A-1 Stage 1: isolated pure-Rust Windows Event Log XML parser
//! and canonical normalizer.
//!
//! Stage 1 implements pure XML parsing, field normalization, DTD/malformed rejection,
//! 6-way disposition routing, and 10-field quarantine records without live Windows Event Log
//! handles, SQLite persistence, or backend HTTP delivery.

pub mod model;
pub mod storage;
pub mod xml_parser;

pub use model::{
    DEFAULT_MAX_SUPPORTED_VERSION, FinalProcessingDisposition, InMemoryDeduplicator,
    MAX_PARSER_ERROR_CHARS, MAX_RAW_XML_BYTES, NormalizedEvent, ParseContext, ParseOutcome,
    QuarantineCategory, QuarantineRecord, RecordDeduplicator, WatchedEventKey,
};
pub use storage::{GapKind, QueueStore, TerminalDisposition, Watermarks};
pub use xml_parser::{
    default_watched_events, parse_windows_event_xml, parse_windows_event_xml_with_dedup, sha256_hex,
};
