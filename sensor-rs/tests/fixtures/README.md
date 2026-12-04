# Stage 1 Synthetic Fixture Corpus (`fixtures/`)

- `xml_watched/`: `15` synthetic XML fixtures (11 Security + 4 Sysmon default `WATCHED_EVENT_IDS`).
- `xml_edge_cases/`: `15` synthetic XML edge/negative/quarantine fixtures.
- `expected_json/`: `30` paired expectation envelopes (`field_normalization_result`, `final_processing_disposition`, `checkpoint_disposition`, `quarantine_category`, `quarantine_record`, `quarantine_verification`, `package_provenance`).
- `MANIFEST.md` & `manifest.json`: human- and machine-readable manifests with stable requirement trace IDs.

Run `validate_fixtures.py` from `../validate_fixtures.py` to verify structure (`Rust parser NOT RUN`).
