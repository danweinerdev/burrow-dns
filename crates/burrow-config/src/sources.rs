//! Loading the main file and its includes (PRD § Configuration and
//! Operation, Format and Merging).
//!
//! Each file is parsed twice: into a `toml::Table` for its values and into a
//! span-keeping `toml_edit` document for its lines. The tables are merged at
//! the value level while a parallel provenance tree records, for every TOML
//! path of the merged config, the file and line it came from (appended array
//! entries are renumbered to their merged index). The merged table is then
//! re-serialised and validated, with the tree as the [`Origin`] of every
//! path, so rules that compare two definitions know their files; the errors
//! keep their TOML paths and [`Sources::locate`] turns such a path back into
//! `file:line`.
//!
//! A main file without `include` is validated from its original text.
//!
//! Every diagnostic is located once: messages never embed the file and line
//! they are reported at.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::ops::Range;
use std::path::{Path, PathBuf};

use toml_edit::{ImDocument, Item, Table, TableLike, Value};

use crate::path::{self, Seg};
use crate::validate::{self, Origin};
use crate::{Config, ConfigError, ConfigErrors, raw};

/// Paths whose arrays append across files; every other value set twice is a
/// conflict. Keep in step with the list and table fields of `raw`.
const APPEND: &[&[&str]] = &[
    &["local", "records"],
    &["forward"],
    &["blocking", "lists"],
    &["blocking", "deny"],
    &["blocking", "allow"],
];

/// Tables whose entries are whole definitions: an entry name in two files
/// conflicts, even when both values are tables.
const NAMED: &[&[&str]] = &[&["local", "hosts"], &["local", "zone"]];

/// The files a config was loaded from, where each TOML path came from, and
/// the located diagnostics of the load.
#[derive(Debug, Clone)]
pub struct Sources {
    main: PathBuf,
    files: Vec<PathBuf>,
    tree: Node,
    /// Errors of the load, each with the place it was raised at, or `None`
    /// to locate it by its path.
    errors: Vec<(ConfigError, Option<Loc>)>,
    /// Non-fatal findings, located the same way.
    warnings: Vec<(ConfigError, Option<Loc>)>,
}

/// A position in one of the loaded files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location<'a> {
    pub file: &'a Path,
    /// 1-based; `None` when only the file is known.
    pub line: Option<usize>,
}

impl fmt::Display for Location<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(l) => write!(f, "{}:{l}", self.file.display()),
            None => write!(f, "{}", self.file.display()),
        }
    }
}

impl Sources {
    fn new(main: &Path) -> Self {
        Sources {
            main: main.to_path_buf(),
            files: Vec::new(),
            tree: Node::default(),
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// The main file, as given to the loader.
    pub fn main(&self) -> &Path {
        &self.main
    }

    /// Every file read, in load order: the main file first, then the includes.
    /// Also filled when the load fails, up to the files it reached.
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// Every error of the load, in order, with where it comes from. Holds the
    /// same errors as the `ConfigErrors` the load returned.
    pub fn errors(&self) -> Vec<(Location<'_>, &ConfigError)> {
        self.located(&self.errors)
    }

    /// Non-fatal warnings of the load, with where each comes from: an include
    /// glob that matches no files (also when the load fails), and, for a
    /// config that loaded, findings such as a zone-block target without a dot.
    pub fn warnings(&self) -> Vec<(Location<'_>, &ConfigError)> {
        self.located(&self.warnings)
    }

    fn located<'a>(
        &'a self,
        list: &'a [(ConfigError, Option<Loc>)],
    ) -> Vec<(Location<'a>, &'a ConfigError)> {
        list.iter()
            .map(|(e, at)| {
                let loc = match at {
                    Some(l) => self.location(*l),
                    None => self.locate(e),
                };
                (loc, e)
            })
            .collect()
    }

    /// Where the TOML path of `err` comes from: the line that path was set
    /// on, else that of the nearest ancestor path, else the main file. For
    /// errors raised against the loaded config afterwards, such as those of
    /// [`Config::check_files`]; the load's own errors are located by
    /// [`Sources::errors`].
    pub fn locate(&self, err: &ConfigError) -> Location<'_> {
        self.locate_path(&err.path)
    }

    fn locate_path(&self, p: &str) -> Location<'_> {
        match self.find(p) {
            Some(loc) => self.location(loc),
            None => Location {
                file: &self.main,
                line: None,
            },
        }
    }

    /// The deepest recorded place on `p`'s way down the provenance tree.
    fn find(&self, p: &str) -> Option<Loc> {
        find(&self.tree, &path::parse(p)?)
    }

    fn location(&self, loc: Loc) -> Location<'_> {
        Location {
            file: self.files.get(loc.file).unwrap_or(&self.main),
            line: loc.line,
        }
    }

    fn at(&self, loc: Option<Loc>) -> String {
        match loc {
            Some(l) => self.location(l).to_string(),
            None => self.main.display().to_string(),
        }
    }

    fn error(&mut self, path: impl Into<String>, message: impl Into<String>, at: Option<Loc>) {
        self.errors.push((
            ConfigError {
                path: path.into(),
                message: message.into(),
            },
            at,
        ));
    }

    fn result(&self, config: Option<Config>) -> Result<Config, ConfigErrors> {
        match config {
            Some(c) if self.errors.is_empty() => Ok(c),
            _ => Err(ConfigErrors(
                self.errors.iter().map(|(e, _)| e.clone()).collect(),
            )),
        }
    }

    /// Validate `text`, the config the tree describes. `file` is the file
    /// the text is (single-file mode), so a TOML error's span gives its line;
    /// `None` for the merged text, whose spans no file has.
    fn validate(&mut self, text: &str, file: Option<usize>) -> Option<Config> {
        let root: raw::Root = match toml::from_str(text) {
            Ok(r) => r,
            Err(e) => {
                let t = toml_error(text, &e);
                let at = file.map(|file| Loc {
                    file,
                    line: t.pos.map(|(l, _)| l),
                });
                self.error(t.path, t.message, at);
                return None;
            }
        };
        match validate::convert_root(root, self) {
            Ok((config, warnings)) => {
                self.warnings
                    .extend(warnings.into_iter().map(|w| (w, None)));
                Some(config)
            }
            Err(errors) => {
                self.errors.extend(errors.0.into_iter().map(|e| (e, None)));
                None
            }
        }
    }
}

/// Validation sees the paths of the config being loaded through the tree.
impl Origin for Sources {
    fn file(&self, path: &str) -> Option<usize> {
        self.find(path).map(|l| l.file)
    }

    fn at(&self, path: &str) -> String {
        self.locate_path(path).to_string()
    }

    fn order(&self, path: &str) -> Option<(usize, usize)> {
        self.find(path).map(|l| (l.file, l.line.unwrap_or(0)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Loc {
    /// Index into `Sources::files`.
    file: usize,
    line: Option<usize>,
}

/// Provenance of one TOML path and its children.
#[derive(Debug, Clone, Default)]
struct Node {
    at: Option<Loc>,
    children: BTreeMap<Seg, Node>,
}

fn find(tree: &Node, segs: &[Seg]) -> Option<Loc> {
    let mut node = tree;
    let mut found = None;
    for s in segs {
        match node.children.get(s) {
            Some(n) => {
                node = n;
                found = n.at.or(found);
            }
            None => break,
        }
    }
    found
}

fn is(path: &[Seg], set: &[&[&str]]) -> bool {
    set.iter().any(|p| {
        p.len() == path.len()
            && p.iter()
                .zip(path)
                .all(|(a, b)| matches!(b, Seg::Key(k) if k == a))
    })
}

/// Byte offset to 1-based line.
struct Lines(Vec<usize>);

impl Lines {
    fn new(text: &str) -> Self {
        Lines(text.match_indices('\n').map(|(i, _)| i).collect())
    }

    fn line(&self, offset: usize) -> usize {
        self.0.partition_point(|&nl| nl < offset) + 1
    }
}

/// One element of a `toml_edit` document.
#[derive(Clone, Copy)]
enum Elem<'a> {
    Item(&'a Item),
    Value(&'a Value),
    Table(&'a Table),
}

impl<'a> Elem<'a> {
    fn span(self) -> Option<Range<usize>> {
        match self {
            Elem::Item(i) => i.span(),
            Elem::Value(v) => v.span(),
            Elem::Table(t) => t.span(),
        }
    }

    fn is_table_like(self) -> bool {
        match self {
            Elem::Item(i) => i.is_table_like(),
            Elem::Value(v) => v.is_inline_table(),
            Elem::Table(_) => true,
        }
    }

    /// Children with the span of their key, if they have one.
    fn children(self) -> Vec<(Seg, Option<Range<usize>>, Elem<'a>)> {
        let table: Option<&'a dyn TableLike> = match self {
            Elem::Item(i) => i.as_table_like(),
            Elem::Value(v) => v.as_inline_table().map(|t| t as &dyn TableLike),
            Elem::Table(t) => Some(t),
        };
        if let Some(t) = table {
            return t
                .iter()
                .filter_map(|(k, _)| t.get_key_value(k))
                .map(|(k, v)| (Seg::Key(k.get().to_owned()), k.span(), Elem::Item(v)))
                .collect();
        }
        let array = match self {
            Elem::Item(Item::ArrayOfTables(a)) => {
                return a
                    .iter()
                    .enumerate()
                    .map(|(i, t)| (Seg::Index(i), None, Elem::Table(t)))
                    .collect();
            }
            Elem::Item(Item::Value(v)) | Elem::Value(v) => v.as_array(),
            _ => None,
        };
        array
            .map(|a| {
                a.iter()
                    .enumerate()
                    .map(|(i, v)| (Seg::Index(i), None, Elem::Value(v)))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn child(self, seg: &Seg) -> Option<Elem<'a>> {
        self.children()
            .into_iter()
            .find(|(s, _, _)| s == seg)
            .map(|(_, _, c)| c)
    }

    fn get(self, segs: &[Seg]) -> Option<Elem<'a>> {
        segs.iter().try_fold(self, |e, s| e.child(s))
    }
}

/// Provenance tree of one file.
fn file_tree(e: Elem<'_>, key: Option<Range<usize>>, file: usize, lines: &Lines) -> Node {
    let children: BTreeMap<Seg, Node> = e
        .children()
        .into_iter()
        .map(|(s, k, c)| (s, file_tree(c, k, file, lines)))
        .collect();
    let line = key
        .or_else(|| e.span())
        .map(|s| lines.line(s.start))
        // An implicit table (only a parent of a header) takes its first child's line.
        .or_else(|| children.values().filter_map(|n| n.at?.line).min());
    Node {
        at: Some(Loc { file, line }),
        children,
    }
}

/// The deepest path whose text contains `offset`: first by the element's own
/// key and span, else by the deepest table whose text (with everything
/// below it) contains it.
fn path_at(e: Elem<'_>, offset: usize, out: &mut Vec<Seg>) {
    direct(e, offset, out);
    if out.is_empty() {
        containing(e, offset, out);
    }
}

#[cfg(test)]
pub(crate) fn path_at_for_test(doc: &ImDocument<&str>, offset: usize, out: &mut Vec<Seg>) {
    path_at(Elem::Item(doc.as_item()), offset, out);
}

fn direct(e: Elem<'_>, offset: usize, out: &mut Vec<Seg>) {
    for (seg, key, child) in e.children() {
        let span = child.span();
        let start = key.as_ref().or(span.as_ref()).map(|r| r.start);
        let end = span.as_ref().or(key.as_ref()).map(|r| r.end);
        let inside = matches!((start, end), (Some(s), Some(e)) if s <= offset && offset < e);
        // A table's span covers only its own body, not sub-tables defined
        // under later headers, so look inside every child.
        let mut sub = Vec::new();
        direct(child, offset, &mut sub);
        if inside || !sub.is_empty() {
            out.push(seg);
            out.extend(sub);
            return;
        }
    }
}

/// The span of an element with its key and everything below it.
fn extent(e: Elem<'_>, key: Option<Range<usize>>) -> Option<Range<usize>> {
    let union = |a: Option<Range<usize>>, b: Option<Range<usize>>| match (a, b) {
        (Some(a), Some(b)) => Some(a.start.min(b.start)..a.end.max(b.end)),
        (a, b) => a.or(b),
    };
    e.children()
        .into_iter()
        .fold(union(key, e.span()), |r, (_, k, c)| union(r, extent(c, k)))
}

fn containing(e: Elem<'_>, offset: usize, out: &mut Vec<Seg>) {
    for (seg, key, child) in e.children() {
        if child.is_table_like() && extent(child, key).is_some_and(|r| r.contains(&offset)) {
            out.push(seg);
            containing(child, offset, out);
            return;
        }
    }
}

/// A hint for a TOML schema error at `segs` that has a likely cause.
fn hint(root: Elem<'_>, segs: &[Seg]) -> Option<String> {
    let key = |i: usize| match segs.get(i) {
        Some(Seg::Key(k)) => Some(k.as_str()),
        _ => None,
    };
    match (key(0)?, key(1)?) {
        // `nas.lan = "…"` under [local.hosts] is a table `nas` holding `lan`.
        ("local", "hosts") => {
            let name = key(2)?;
            let at = root.get(&segs[..3])?;
            let (Seg::Key(next), _, _) = at.children().into_iter().next()? else {
                return None;
            };
            Some(format!(
                "quote names that contain dots: \"{name}.{next}\" = …"
            ))
        }
        // `web = "192.168.1.30"` in a zone block, where a type table belongs.
        ("local", "zone") if segs.len() == 4 => {
            let rel = key(3)?;
            if root.get(segs)?.is_table_like() {
                return None;
            }
            Some(format!("write `{} = {{ A = \"…\" }}`", path::key(rel)))
        }
        _ => None,
    }
}

/// A TOML syntax or schema error as a diagnostic.
pub(crate) struct TomlError {
    /// Path of the value at the error (empty for a syntax error).
    pub path: String,
    /// The parser's message, with a hint where one applies.
    pub message: String,
    /// 1-based line and column of the error in its text.
    pub pos: Option<(usize, usize)>,
}

/// The one reading of a `toml` error, for a file and for `from_toml_str`.
pub(crate) fn toml_error(text: &str, e: &toml::de::Error) -> TomlError {
    let mut message = e.message().to_string();
    let mut segs = Vec::new();
    let pos = e.span().map(|span| {
        let before = &text[..span.start.min(text.len())];
        let line = before.matches('\n').count() + 1;
        let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
        (line, col)
    });
    if let (Some(span), Ok(doc)) = (e.span(), ImDocument::parse(text)) {
        let root = Elem::Item(doc.as_item());
        path_at(root, span.start, &mut segs);
        if let Some(h) = hint(root, &segs) {
            message = format!("{message}; {h}");
        }
    }
    TomlError {
        path: path::fmt(&segs),
        message,
        pos,
    }
}

/// One parsed file.
struct Parsed {
    text: String,
    table: toml::Table,
    tree: Node,
}

/// Parse file number `file`. A syntax error is pinned to its line, with the
/// column in the message.
fn parse(text: String, file: usize) -> Result<Parsed, (ConfigError, Loc)> {
    let table: toml::Table = toml::from_str(&text).map_err(|e| {
        let t = toml_error(&text, &e);
        let message = match t.pos {
            Some((_, col)) => format!("{} (column {col})", t.message),
            None => t.message,
        };
        let at = Loc {
            file,
            line: t.pos.map(|(l, _)| l),
        };
        (
            ConfigError {
                path: t.path,
                message,
            },
            at,
        )
    })?;
    let lines = Lines::new(&text);
    let tree = match ImDocument::parse(text.as_str()) {
        Ok(doc) => file_tree(Elem::Item(doc.as_item()), None, file, &lines),
        // Unreachable in practice: `toml` parses with the same parser.
        Err(_) => Node {
            at: Some(Loc { file, line: None }),
            children: BTreeMap::new(),
        },
    };
    Ok(Parsed { text, table, tree })
}

/// Paths of `include` keys below the top level: misplaced includes. A key
/// named `include` that is a name (a host, a zone, a zone entry or an
/// upstream group called `include`) is left to validation.
fn nested_includes(t: &toml::Table, path: &mut Vec<Seg>, out: &mut Vec<Vec<Seg>>) {
    for (k, v) in t {
        path.push(Seg::Key(k.clone()));
        if k == "include" && path.len() > 1 && !is_name(&path[..path.len() - 1], v) {
            out.push(path.clone());
        }
        match v {
            toml::Value::Table(sub) => nested_includes(sub, path, out),
            toml::Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    if let toml::Value::Table(sub) = x {
                        path.push(Seg::Index(i));
                        nested_includes(sub, path, out);
                        path.pop();
                    }
                }
            }
            _ => {}
        }
        path.pop();
    }
}

/// Whether a key under `parent` with value `v` is a name the schema allows.
fn is_name(parent: &[Seg], v: &toml::Value) -> bool {
    let ip = |v: &toml::Value| v.as_str().is_some_and(|s| s.parse::<IpAddr>().is_ok());
    let k = |i: usize| match parent.get(i) {
        Some(Seg::Key(k)) => k.as_str(),
        _ => "",
    };
    match (parent.len(), k(0), k(1)) {
        (2, "local", "hosts") => {
            ip(v)
                || v.as_array()
                    .is_some_and(|a| !a.is_empty() && a.iter().all(ip))
        }
        (2 | 3, "local", "zone") | (1, "upstreams", _) => v.is_table(),
        _ => false,
    }
}

/// Load the main file and everything it includes, then validate the merged config.
pub(crate) fn load(main: &Path) -> (Result<Config, ConfigErrors>, Sources) {
    let mut sources = Sources::new(main);
    let config = load_into(&mut sources, main);
    (sources.result(config), sources)
}

fn load_into(sources: &mut Sources, main: &Path) -> Option<Config> {
    let main_at = Loc {
        file: 0,
        line: None,
    };
    let text = match std::fs::read_to_string(main) {
        Ok(t) => t,
        Err(e) => {
            sources.error("", format!("cannot read: {e}"), Some(main_at));
            return None;
        }
    };
    sources.files.push(main.to_path_buf());
    let Parsed {
        text,
        mut table,
        mut tree,
    } = match parse(text, 0) {
        Ok(p) => p,
        Err((e, at)) => {
            sources.errors.push((e, Some(at)));
            return None;
        }
    };
    misplaced(
        sources,
        &table,
        &tree,
        "`include` must be at the top of the main file, before the first [table]",
    );

    let Some(include) = table.remove("include") else {
        sources.tree = tree;
        if !sources.errors.is_empty() {
            return None;
        }
        // Single file: validate its own text, so a TOML error has its line.
        let mut config = sources.validate(&text, Some(0))?;
        config.resolve_paths(base(main));
        return Some(config);
    };
    let include_tree = tree
        .children
        .remove(&Seg::Key("include".into()))
        .unwrap_or_default();

    let paths = expand(sources, main, &include, &include_tree, main_at);

    let mut path = Vec::new();
    let mut errs = Vec::new();
    for Included { file: p, entry, at } in paths {
        let text = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) => {
                let m = format!("cannot read `{}`: {e}", p.display());
                sources.error(format!("include[{entry}]"), m, Some(at));
                continue;
            }
        };
        let file = sources.files.len();
        sources.files.push(p.clone());
        let Parsed {
            table: mut t,
            tree: mut n,
            ..
        } = match parse(text, file) {
            Ok(x) => x,
            Err((e, at)) => {
                sources.errors.push((e, Some(at)));
                continue;
            }
        };
        if t.remove("include").is_some() {
            let at = n
                .children
                .remove(&Seg::Key("include".into()))
                .and_then(|n| n.at)
                .unwrap_or(Loc { file, line: None });
            sources.error("include", "only the main file may `include`", Some(at));
        }
        misplaced(sources, &t, &n, "only the main file may `include`");
        merge(&mut table, &mut tree, t, n, &mut path, sources, &mut errs);
    }
    sources.tree = tree;
    sources.errors.extend(errs);
    if !sources.errors.is_empty() {
        return None;
    }

    let text = match toml::to_string(&table) {
        Ok(t) => t,
        Err(e) => {
            let m = format!("cannot merge the config files: {e}");
            sources.error("", m, Some(main_at));
            return None;
        }
    };
    // A TOML error carries a span into the merged text, which no file has:
    // it is located by the TOML path at that span instead.
    let mut config = sources.validate(&text, None)?;
    config.resolve_paths(base(main));
    Some(config)
}

/// The directory relative paths resolve against: the main file's, as given.
fn base(main: &Path) -> &Path {
    main.parent().unwrap_or(Path::new(""))
}

/// Report every `include` below the top level of a file.
fn misplaced(sources: &mut Sources, table: &toml::Table, tree: &Node, message: &str) {
    let mut found = Vec::new();
    nested_includes(table, &mut Vec::new(), &mut found);
    for segs in found {
        let at = find(tree, &segs);
        sources.error(path::fmt(&segs), message, at);
    }
}

/// A file to load, and the `include` entry that named it.
struct Included {
    file: PathBuf,
    /// Index into the `include` list.
    entry: usize,
    at: Loc,
}

/// The include list, expanded into files in load order (main file excluded,
/// each file once).
fn expand(
    sources: &mut Sources,
    main: &Path,
    include: &toml::Value,
    tree: &Node,
    main_at: Loc,
) -> Vec<Included> {
    let line_of = |seg: Option<Seg>| {
        let n = match seg {
            Some(s) => tree.children.get(&s).unwrap_or(tree),
            None => tree,
        };
        n.at.unwrap_or(main_at)
    };
    let Some(list) = include.as_array() else {
        let at = line_of(None);
        sources.error("include", "must be a list of paths or globs", Some(at));
        return Vec::new();
    };
    let base = base(main);
    let mut seen = HashSet::new();
    if let Ok(c) = std::fs::canonicalize(main) {
        seen.insert(c);
    }
    let mut out = Vec::new();
    let mut add = |file: PathBuf, entry: usize, at: Loc, out: &mut Vec<Included>| {
        let key = std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
        if seen.insert(key) {
            out.push(Included { file, entry, at });
        }
    };
    for (i, v) in list.iter().enumerate() {
        let at = line_of(Some(Seg::Index(i)));
        let path = format!("include[{i}]");
        let Some(pat) = v.as_str() else {
            sources.error(path, "must be a string", Some(at));
            continue;
        };
        if !pat.contains(['*', '?', '[']) {
            // A literal path is never filtered, but must be a regular file,
            // so reading it can never block (a fifo) or fail (a directory).
            let p = base.join(pat);
            match std::fs::metadata(&p) {
                Ok(m) if m.is_file() => add(p, i, at, &mut out),
                Ok(_) => {
                    let m = format!("`{}` is not a regular file", p.display());
                    sources.error(path, m, Some(at));
                }
                Err(e) => sources.error(path, stat_error(&p, &e), Some(at)),
            }
            continue;
        }
        let full = if Path::new(pat).is_absolute() || base.as_os_str().is_empty() {
            pat.to_owned()
        } else {
            match base.to_str() {
                Some(b) => format!("{}/{pat}", glob::Pattern::escape(b)),
                None => {
                    sources.error(path, "the main file's directory is not UTF-8", Some(at));
                    continue;
                }
            }
        };
        // A leading `.` must be matched literally, so globs skip dot-files
        // and dot-directories (also under `**`).
        let opts = glob::MatchOptions {
            case_sensitive: true,
            require_literal_separator: true,
            require_literal_leading_dot: true,
        };
        let matches = match glob::glob_with(&full, opts) {
            Ok(m) => m,
            Err(e) => {
                sources.error(path, format!("bad glob `{pat}`: {e}"), Some(at));
                continue;
            }
        };
        let (mut files, mut failed) = (Vec::new(), false);
        for m in matches {
            let p = match m {
                Ok(p) => p,
                Err(e) => {
                    let m = format!("cannot read `{}`: {}", e.path().display(), e.error());
                    sources.error(path.clone(), m, Some(at));
                    failed = true;
                    continue;
                }
            };
            match std::fs::metadata(&p) {
                Ok(m) if m.is_file() => files.push(p),
                // A matching directory is not a config file.
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    let m = format!("`{}` is not a regular file", p.display());
                    sources.error(path.clone(), m, Some(at));
                    failed = true;
                }
                Err(e) => {
                    sources.error(path.clone(), stat_error(&p, &e), Some(at));
                    failed = true;
                }
            }
        }
        if files.is_empty() && !failed {
            let w = ConfigError {
                path: path.clone(),
                message: format!("glob `{pat}` matches no files"),
            };
            sources.warnings.push((w, Some(at)));
        }
        files.sort();
        for f in files {
            add(f, i, at, &mut out);
        }
    }
    out
}

fn stat_error(p: &Path, e: &std::io::Error) -> String {
    let dangling = e.kind() == ErrorKind::NotFound
        && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_symlink());
    if dangling {
        format!("`{}` is a symlink to a missing file", p.display())
    } else if e.kind() == ErrorKind::NotFound {
        format!("`{}` does not exist", p.display())
    } else {
        format!("cannot stat `{}`: {e}", p.display())
    }
}

/// Merge `src` (with provenance `snode`) into `dst` (with provenance `dnode`).
fn merge(
    dst: &mut toml::Table,
    dnode: &mut Node,
    src: toml::Table,
    mut snode: Node,
    path: &mut Vec<Seg>,
    sources: &Sources,
    errs: &mut Vec<(ConfigError, Option<Loc>)>,
) {
    for (k, v) in src {
        let seg = Seg::Key(k.clone());
        let sn = snode.children.remove(&seg).unwrap_or(Node {
            at: snode.at,
            children: BTreeMap::new(),
        });
        path.push(seg.clone());
        if let Some(existing) = dst.get_mut(&k) {
            let parent_at = dnode.at;
            let dn = dnode.children.entry(seg).or_insert_with(|| Node {
                at: parent_at,
                children: BTreeMap::new(),
            });
            match (existing, v) {
                (toml::Value::Array(a), toml::Value::Array(b)) if is(path, APPEND) => {
                    let offset = a.len();
                    let mut sn = sn;
                    for (i, item) in b.into_iter().enumerate() {
                        let child = sn.children.remove(&Seg::Index(i)).unwrap_or(Node {
                            at: sn.at,
                            children: BTreeMap::new(),
                        });
                        dn.children.insert(Seg::Index(offset + i), child);
                        a.push(item);
                    }
                }
                (toml::Value::Table(a), toml::Value::Table(b))
                    if !is(&path[..path.len() - 1], NAMED) =>
                {
                    merge(a, dn, b, sn, path, sources, errs);
                }
                _ => {
                    let message = format!(
                        "set in both {} and {}",
                        sources.at(dn.at),
                        sources.at(sn.at)
                    );
                    errs.push((
                        ConfigError {
                            path: path::fmt(path),
                            message,
                        },
                        sn.at,
                    ));
                }
            }
        } else {
            dst.insert(k, v);
            dnode.children.insert(seg, sn);
        }
        path.pop();
    }
}
