//! Golden tests for subject formatting: every `tests/fixtures/subjects/*.der`
//! certificate must format to the line in the matching `.txt` file.
//!
//! The format must reproduce what the Windows tool printed (CertNameToStrW),
//! so existing `cert_subject` values keep working. Add real pairs from a
//! Windows machine (check W2): the public `.cer` (DER) and its line from
//! `list-my-certs`, anonymized; see tests/fixtures/subjects/README.md.

use std::fs;
use std::path::Path;

use sap_http_session_initializer::cert;

#[test]
fn subjects_match_the_golden_data() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/subjects");
    let mut checked = 0;
    let mut failures = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("der" | "cer")) {
            continue;
        }
        let expected_path = path.with_extension("txt");
        let expected = fs::read_to_string(&expected_path)
            .unwrap_or_else(|e| panic!("{}: {e}", expected_path.display()));
        let expected = expected.trim_end_matches(['\r', '\n']);
        let info = cert::parse(&fs::read(&path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e:#}", path.display()));
        if info.subject != expected {
            failures.push(format!(
                "{}:\n  expected: {expected}\n  actual:   {}",
                path.file_name().unwrap().to_string_lossy(),
                info.subject
            ));
        }
        checked += 1;
    }
    assert!(
        checked >= 9,
        "only {checked} fixtures found in {}",
        dir.display()
    );
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
