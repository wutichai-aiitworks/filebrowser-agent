//! The path grammar both ends enforce on every file RPC (P2).
//!
//! The control plane names files by a *virtual* path: `/` is the list of
//! roots the agent exports, and `/<root>/a/b` is inside one. A path must:
//!
//! - start with `/`, and be exactly `/` or not end with `/`;
//! - survive `path.Clean` unchanged: no empty, `.` or `..` component;
//! - contain no control character (NUL included);
//! - be at most [`MAX_PATH_BYTES`], with each component at most
//!   [`MAX_NAME_BYTES`];
//! - name a root matching [`valid_root_name`] as its first component.
//!
//! Anything else is rejected before it reaches a filesystem call. Proto
//! `string` fields are UTF-8 by construction (prost refuses anything else).
//!
//! The hub and filebrowser also re-check every name an agent returns with
//! [`valid_name`]: a compromised agent must not be able to smuggle `/`, `..`
//! or control characters into the control plane.

/// Cap on a whole virtual path, in bytes.
pub const MAX_PATH_BYTES: usize = 4096;
/// Cap on one path component (a file name), in bytes.
pub const MAX_NAME_BYTES: usize = 255;
/// Cap on a root name, in bytes.
pub const MAX_ROOT_NAME_BYTES: usize = 64;

/// Why a path was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("path is empty")]
    Empty,
    #[error("path exceeds {MAX_PATH_BYTES} bytes")]
    TooLong,
    #[error("path must start with /")]
    NotAbsolute,
    #[error("path is not clean (empty, '.' or '..' component, or trailing /)")]
    NotClean,
    #[error("path contains a control character")]
    Control,
    #[error("a path component exceeds {MAX_NAME_BYTES} bytes")]
    NameTooLong,
    #[error("the first component must be a root name ([A-Za-z0-9._-], at most 64)")]
    BadRoot,
}

/// A validated virtual path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VPath<'a> {
    /// `/`: the list of exported roots.
    Top,
    /// `/<root>` (`rel` empty) or `/<root>/<rel…>`.
    InRoot { root: &'a str, rel: Vec<&'a str> },
}

impl VPath<'_> {
    /// The last component: the root name, or "" for [`VPath::Top`].
    pub fn name(&self) -> &str {
        match self {
            VPath::Top => "",
            VPath::InRoot { root, rel } => rel.last().copied().unwrap_or(root),
        }
    }
}

/// Validates `p` against the grammar and splits it.
pub fn parse(p: &str) -> Result<VPath<'_>, PathError> {
    if p.is_empty() {
        return Err(PathError::Empty);
    }
    if p.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }
    if p.chars().any(char::is_control) {
        return Err(PathError::Control);
    }
    let Some(rest) = p.strip_prefix('/') else {
        return Err(PathError::NotAbsolute);
    };
    if rest.is_empty() {
        return Ok(VPath::Top);
    }
    let mut parts = rest.split('/');
    let mut comps = Vec::new();
    for c in parts.by_ref() {
        if c.is_empty() || c == "." || c == ".." {
            return Err(PathError::NotClean);
        }
        if c.len() > MAX_NAME_BYTES {
            return Err(PathError::NameTooLong);
        }
        comps.push(c);
    }
    let root = comps.remove(0);
    if !valid_root_name(root) {
        return Err(PathError::BadRoot);
    }
    Ok(VPath::InRoot { root, rel: comps })
}

/// A root name: 1-64 of `[A-Za-z0-9._-]`, and not `.` or `..`.
pub fn valid_root_name(n: &str) -> bool {
    (1..=MAX_ROOT_NAME_BYTES).contains(&n.len())
        && n != "."
        && n != ".."
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A single file name as an agent may return it: non-empty, at most
/// [`MAX_NAME_BYTES`], not `.` or `..`, and without `/` or control
/// characters.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME_BYTES
        && n != "."
        && n != ".."
        && !n.contains('/')
        && !n.chars().any(char::is_control)
}

/// Joins a validated directory path and a [`valid_name`].
pub fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_clean_paths() {
        assert_eq!(parse("/"), Ok(VPath::Top));
        assert_eq!(
            parse("/logs"),
            Ok(VPath::InRoot {
                root: "logs",
                rel: vec![]
            })
        );
        let p = parse("/www/a b/ç.txt").unwrap();
        assert_eq!(
            p,
            VPath::InRoot {
                root: "www",
                rel: vec!["a b", "ç.txt"]
            }
        );
        assert_eq!(p.name(), "ç.txt");
        assert_eq!(parse("/logs").unwrap().name(), "logs");
        assert_eq!(VPath::Top.name(), "");
        // Dots inside names are fine; only whole '.'/'..' components aren't.
        assert!(parse("/r/..a/.b/c..").is_ok());
        let max = format!("/r/{}", "a".repeat(MAX_NAME_BYTES));
        assert!(parse(&max).is_ok());
    }

    #[test]
    fn rejects_everything_else() {
        let long_name = format!("/r/{}", "a".repeat(MAX_NAME_BYTES + 1));
        let long_path = format!("/r{}", "/abcdefgh".repeat(MAX_PATH_BYTES / 9 + 1));
        for (p, want) in [
            ("", PathError::Empty),
            ("r/a", PathError::NotAbsolute),
            ("./r", PathError::NotAbsolute),
            ("//", PathError::NotClean),
            ("/r/", PathError::NotClean),
            ("/r//a", PathError::NotClean),
            ("/r/./a", PathError::NotClean),
            ("/r/../etc", PathError::NotClean),
            ("/..", PathError::NotClean),
            ("/r/a/..", PathError::NotClean),
            ("/r/a\0b", PathError::Control),
            ("/r/a\nb", PathError::Control),
            ("/r/a\u{7f}", PathError::Control),
            ("/r/a\u{85}", PathError::Control),
            (long_name.as_str(), PathError::NameTooLong),
            (long_path.as_str(), PathError::TooLong),
            ("/bad root/a", PathError::BadRoot),
            ("/r:x/a", PathError::BadRoot),
            ("/ünï/a", PathError::BadRoot),
        ] {
            assert_eq!(parse(p), Err(want), "{p:?}");
        }
        let long_root = format!("/{}", "a".repeat(MAX_ROOT_NAME_BYTES + 1));
        assert_eq!(parse(&long_root), Err(PathError::BadRoot));
    }

    #[test]
    fn names() {
        for ok in ["a", "a b", ".hidden", "..x", "ç", "a\\b"] {
            assert!(valid_name(ok), "{ok:?}");
        }
        let long = "a".repeat(MAX_NAME_BYTES + 1);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "/",
            "a\0",
            "a\n",
            "\u{1b}[31m",
            long.as_str(),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert!(valid_root_name("logs-1.v_2"));
        for bad in ["", ".", "..", "a/b", "a b"] {
            assert!(!valid_root_name(bad), "{bad:?}");
        }
        assert_eq!(join("/", "logs"), "/logs");
        assert_eq!(join("/logs", "a"), "/logs/a");
    }
}
