//! TOML paths of diagnostics (`local.zone."lab.lan"."*.dev".A[1]`).
//!
//! Every key segment of an error or warning path is written by [`key`] (or
//! [`join`], which uses it), so a path always round-trips through
//! [`parse`] and `Sources::locate` finds its line.

/// One segment of a TOML path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Seg {
    Key(String),
    Index(usize),
}

/// A key segment: bare when it is a non-empty run of `A-Za-z0-9_-`, else
/// quoted with `\` and `"` escaped.
pub(crate) fn key(k: &str) -> String {
    let bare = !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if bare {
        k.to_owned()
    } else {
        format!("\"{}\"", k.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// `base.<key>`, with the key quoted as needed.
pub(crate) fn join(base: &str, k: &str) -> String {
    format!("{base}.{}", key(k))
}

pub(crate) fn fmt(segs: &[Seg]) -> String {
    let mut out = String::new();
    for s in segs {
        match s {
            Seg::Index(i) => out.push_str(&format!("[{i}]")),
            Seg::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(&key(k));
            }
        }
    }
    out
}

/// Parse a path such as `local.records[2].value` or `clients.names."192.0.2.1"`.
pub(crate) fn parse(p: &str) -> Option<Vec<Seg>> {
    let mut segs = Vec::new();
    let mut chars = p.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            '.' => {
                chars.next();
            }
            '[' => {
                chars.next();
                let mut n = String::new();
                for d in chars.by_ref() {
                    if d == ']' {
                        break;
                    }
                    n.push(d);
                }
                segs.push(Seg::Index(n.parse().ok()?));
            }
            '"' => {
                chars.next();
                let mut k = String::new();
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => k.push(chars.next()?),
                        d => k.push(d),
                    }
                }
                segs.push(Seg::Key(k));
            }
            _ => {
                let mut k = String::new();
                while let Some(&d) = chars.peek() {
                    if d == '.' || d == '[' {
                        break;
                    }
                    k.push(d);
                    chars.next();
                }
                segs.push(Seg::Key(k));
            }
        }
    }
    Some(segs)
}
