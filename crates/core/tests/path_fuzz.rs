//! Property-based fuzzing of the path grammar (`fbagent_core::path`).
//! Every accepted path must already be clean, in bounds and free of control
//! characters, and the validator must never panic, whatever the input.
//! Raise the case count with `PROPTEST_CASES=1000000`.

// Test-only crate: failures should panic loudly.
#![allow(clippy::unwrap_used)]

use fbagent_core::path::{
    self, MAX_NAME_BYTES, MAX_PATH_BYTES, PathError, VPath, valid_name, valid_root_name,
};
use proptest::prelude::*;

/// Go's `path.Clean`, reduced to absolute paths: what filebrowser applies.
fn clean(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    format!("/{}", out.join("/"))
}

/// Checks every invariant an accepted path must satisfy.
fn check_accepted(p: &str, v: &VPath<'_>) {
    assert!(p.len() <= MAX_PATH_BYTES);
    assert!(!p.chars().any(char::is_control), "{p:?}");
    assert_eq!(clean(p), p, "accepted an unclean path");
    match v {
        VPath::Top => assert_eq!(p, "/"),
        VPath::InRoot { root, rel } => {
            assert!(valid_root_name(root));
            for c in rel {
                assert!(valid_name(c), "component {c:?} of {p:?}");
                assert!(c.len() <= MAX_NAME_BYTES);
            }
            let mut rebuilt = format!("/{root}");
            for c in rel {
                rebuilt = path::join(&rebuilt, c);
            }
            assert_eq!(rebuilt, p);
        }
    }
}

/// Strings built from the characters that matter to a path parser.
fn pathish() -> impl Strategy<Value = String> {
    let atoms = prop::sample::select(vec![
        "/", "/", "/", ".", "..", "a", "r", "é", " ", "\0", "\n", "\\", "%2e", "\u{202e}",
    ]);
    prop::collection::vec(atoms, 0..24).prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    #[test]
    fn never_panics_on_any_string(s in any::<String>()) {
        if let Ok(v) = path::parse(&s) {
            check_accepted(&s, &v);
        }
    }

    #[test]
    fn pathish_inputs_hold_the_invariants(s in pathish()) {
        match path::parse(&s) {
            Ok(v) => check_accepted(&s, &v),
            // Whatever is refused, `clean` must differ, or the input breaks
            // a non-cleaning rule (control, length, root grammar).
            Err(PathError::NotClean) => prop_assert_ne!(clean(&s), s),
            Err(_) => {}
        }
    }

    #[test]
    fn bytes_lossily_decoded(b in prop::collection::vec(any::<u8>(), 0..300)) {
        let s = String::from_utf8_lossy(&b);
        if let Ok(v) = path::parse(&s) {
            check_accepted(&s, &v);
        }
    }

    #[test]
    fn valid_names_join_and_parse(n in "[^/\\x00-\\x1f]{1,40}") {
        if valid_name(&n) {
            let p = path::join("/r", &n);
            let v = path::parse(&p).expect("a valid name under a root parses");
            prop_assert_eq!(v.name(), n.as_str());
        }
    }
}
