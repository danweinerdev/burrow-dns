//! Tests for includes and merging (`Config::load_with_sources`); selected by
//! `cargo test -- include`.

use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::*;

const UPSTREAM: &str = r#"
[upstreams.default]
servers = [{ url = "udp://10.0.0.53" }]
"#;

struct Dir(TempDir);

impl Dir {
    fn new() -> Self {
        Dir(TempDir::new().unwrap())
    }

    fn p(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, content: &str) -> &Self {
        let p = self.p(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
        self
    }

    fn load(&self) -> (Config, Sources) {
        match Config::load_with_sources(&self.p("main.toml")) {
            (Ok(c), s) => (c, s),
            (Err(e), _) => panic!("load failed: {e}"),
        }
    }

    fn fail(&self) -> (ConfigErrors, Sources) {
        match Config::load_with_sources(&self.p("main.toml")) {
            (Ok(_), _) => panic!("load should fail"),
            (Err(e), s) => (e, s),
        }
    }

    /// File names of the loaded files, relative to the directory.
    fn names(&self, s: &Sources) -> Vec<String> {
        s.files().iter().map(|f| rel(f, self.0.path())).collect()
    }
}

fn rel(f: &Path, base: &Path) -> String {
    f.strip_prefix(base).unwrap_or(f).display().to_string()
}

fn main_with(include: &str, rest: &str) -> String {
    format!("include = {include}\n{UPSTREAM}{rest}")
}

fn record(name: &str, ip: &str) -> String {
    format!("[[local.records]]\nname = \"{name}\"\ntype = \"A\"\nvalue = \"{ip}\"\n")
}

fn names(c: &Config) -> Vec<&str> {
    c.local.records.iter().map(|r| r.name.as_str()).collect()
}

#[test]
fn include_glob_matches_load_in_sorted_order_pattern_by_pattern() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["conf.d/*.toml", "extra.toml"]"#,
            &record("main.lan", "192.0.2.1"),
        ),
    )
    .write("conf.d/20-b.toml", &record("b.lan", "192.0.2.3"))
    .write("conf.d/10-a.toml", &record("a.lan", "192.0.2.2"))
    .write("conf.d/notes.txt", "not toml")
    .write("conf.d/.hidden.toml", "this is not = valid toml [")
    .write("extra.toml", &record("extra.lan", "192.0.2.4"));
    let (c, s) = d.load();
    assert_eq!(
        d.names(&s),
        [
            "main.toml",
            "conf.d/10-a.toml",
            "conf.d/20-b.toml",
            "extra.toml"
        ]
    );
    assert_eq!(names(&c), ["main.lan", "a.lan", "b.lan", "extra.lan"]);
}

#[test]
fn include_file_matched_twice_is_loaded_once() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["conf.d/a.toml", "conf.d/*.toml", "./conf.d/a.toml", "*.toml"]"#,
            "",
        ),
    )
    .write("conf.d/a.toml", &record("a.lan", "192.0.2.2"))
    .write("conf.d/b.toml", &record("b.lan", "192.0.2.3"));
    let (c, s) = d.load();
    // `*.toml` matches the main file itself, which is already loaded.
    assert_eq!(d.names(&s), ["main.toml", "conf.d/a.toml", "conf.d/b.toml"]);
    assert_eq!(names(&c), ["a.lan", "b.lan"]);
}

#[test]
fn include_empty_glob_is_fine() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(r#"["conf.d/*.toml", "none/*"]"#, ""),
    );
    let (c, s) = d.load();
    assert_eq!(d.names(&s), ["main.toml"]);
    assert!(c.local.records.is_empty());
}

#[test]
fn include_missing_literal_path_is_an_error() {
    let d = Dir::new();
    d.write(
        "main.toml",
        "include = [\n  \"conf.d/*.toml\",\n  \"missing.toml\",\n]\n",
    );
    let (e, s) = d.fail();
    assert_eq!(e.0.len(), 1, "{e}");
    assert_eq!(e.0[0].path, "include[1]");
    assert!(
        e.0[0].message.contains("missing.toml` does not exist"),
        "{e}"
    );
    let loc = s.errors()[0].0;
    assert_eq!(
        (rel(loc.file, d.0.path()).as_str(), loc.line),
        ("main.toml", Some(3))
    );
}

#[test]
fn include_in_an_included_file_is_an_error() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["a.toml"]"#, ""))
        .write("a.toml", "# nested\ninclude = [\"b.toml\"]\n")
        .write("b.toml", "");
    let (e, s) = d.fail();
    assert_eq!(e.0.len(), 1, "{e}");
    assert_eq!(e.0[0].path, "include");
    assert_eq!(e.0[0].message, "only the main file may `include`", "{e}");
    let loc = s.errors()[0].0;
    assert_eq!(
        (rel(loc.file, d.0.path()).as_str(), loc.line),
        ("a.toml", Some(2))
    );
    // b.toml is never reached.
    assert_eq!(d.names(&s), ["main.toml", "a.toml"]);
}

#[test]
fn include_append_keys_append_in_load_order() {
    let d = Dir::new();
    let main = r#"
[[forward]]
name = "corp.example"
group = "default"

[blocking]
lists = ["https://lists.example/main.txt"]
deny = ["deny-main.example"]
allow = ["allow-main.example"]
"#;
    let inc = r#"
[[forward]]
name = "lab.example"
group = "default"

[[local.records]]
name = "a.lan"
type = "A"
value = "192.0.2.2"

[blocking]
lists = [{ url = "https://lists.example/inc.txt" }]
deny = ["deny-inc.example"]
allow = ["allow-inc.example"]
"#;
    d.write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            &format!("{main}{}", record("main.lan", "192.0.2.1")),
        ),
    )
    .write("inc.toml", inc);
    let (c, _) = d.load();
    assert_eq!(names(&c), ["main.lan", "a.lan"]);
    let fwd: Vec<_> = c.forward.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(fwd, ["corp.example", "lab.example"]);
    let lists: Vec<_> = c
        .blocking
        .lists
        .iter()
        .map(ListSource::display_name)
        .collect();
    assert_eq!(
        lists,
        [
            "https://lists.example/main.txt",
            "https://lists.example/inc.txt"
        ]
    );
    assert_eq!(c.blocking.deny, ["deny-main.example", "deny-inc.example"]);
    assert_eq!(
        c.blocking.allow,
        ["allow-main.example", "allow-inc.example"]
    );
}

#[test]
fn include_tables_merge_across_files() {
    let d = Dir::new();
    d.write(
        "main.toml",
        "include = [\"inc.toml\"]\n[server]\ninstance = \"dns-a\"\n[upstreams.default]\nservers = [{ url = \"udp://10.0.0.53\" }]\n",
    )
    .write(
        "inc.toml",
        "[server]\ndoh_path = \"/q\"\n[cache]\ncapacity = 7\n[upstreams.other]\nservers = [{ url = \"udp://10.0.0.54\" }]\n",
    );
    let (c, _) = d.load();
    assert_eq!(c.server.instance, "dns-a");
    assert_eq!(c.server.doh_path, "/q");
    assert_eq!(c.cache.capacity, 7);
    assert_eq!(c.upstreams.keys().collect::<Vec<_>>(), ["default", "other"]);
}

#[test]
fn include_scalar_set_twice_names_both_files_and_lines() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(r#"["inc.toml"]"#, "\n[cache]\ncapacity = 5\n"),
    )
    .write("inc.toml", "# x\n[cache]\ncapacity = 6\n");
    let (e, s) = d.fail();
    assert_eq!(e.0.len(), 1, "{e}");
    assert_eq!(e.0[0].path, "cache.capacity");
    let main = d.p("main.toml").display().to_string();
    let inc = d.p("inc.toml").display().to_string();
    assert_eq!(e.0[0].message, format!("set in both {main}:7 and {inc}:3"));
    let loc = s.errors()[0].0;
    assert_eq!(
        (rel(loc.file, d.0.path()).as_str(), loc.line),
        ("inc.toml", Some(3))
    );
}

#[test]
fn include_hosts_and_zone_names_conflict_across_files() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            "[local.hosts]\nnas = \"192.0.2.10\"\n[local.zone.\"example.lan\"]\nwww = \"192.0.2.11\"\n",
        ),
    )
    .write(
        "inc.toml",
        "[local.hosts]\nnas = \"192.0.2.12\"\nprinter = \"192.0.2.13\"\n[local.zone.\"example.lan\"]\nmail = \"192.0.2.14\"\n",
    );
    let (e, _) = d.fail();
    let got: Vec<_> = e.iter().map(|e| e.path.as_str()).collect();
    // Different zone keys still conflict: a zone is one definition, not merged.
    assert_eq!(
        got,
        ["local.hosts.nas", "local.zone.\"example.lan\""],
        "{e}"
    );
    assert!(
        e.iter().all(|e| e.message.starts_with("set in both ")),
        "{e}"
    );
}

#[test]
fn include_validation_error_in_appended_record_is_located_in_its_file() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            &format!(
                "{}{}",
                record("one.lan", "192.0.2.1"),
                record("two.lan", "192.0.2.2")
            ),
        ),
    )
    .write(
        "inc.toml",
        &format!(
            "{}\n[[local.records]]\nname = \"bad.lan\"\ntype = \"A\"\nvalue = \"not-an-ip\"\n",
            record("ok.lan", "192.0.2.3")
        ),
    );
    let (e, s) = d.fail();
    assert_eq!(e.0.len(), 1, "{e}");
    assert_eq!(e.0[0].path, "local.records[3].value");
    let loc = s.locate(&e.0[0]);
    assert_eq!(
        (rel(loc.file, d.0.path()).as_str(), loc.line),
        ("inc.toml", Some(9))
    );
    // An unknown deeper path falls back to its nearest ancestor: the record header.
    let deeper = ConfigError {
        path: "local.records[3].value.nope[9]".into(),
        message: String::new(),
    };
    let loc = s.locate(&deeper);
    assert_eq!(
        (rel(loc.file, d.0.path()).as_str(), loc.line),
        ("inc.toml", Some(9))
    );
    let header = ConfigError {
        path: "local.records[3]".into(),
        message: String::new(),
    };
    assert_eq!(s.locate(&header).line, Some(6));
    let unknown = ConfigError {
        path: "export.influxdb".into(),
        message: String::new(),
    };
    assert_eq!(s.locate(&unknown).file, d.p("main.toml"));
    assert_eq!(s.locate(&unknown).line, None);
}

#[test]
fn include_structural_error_in_included_file_is_located_in_it() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write(
            "inc.toml",
            "[[local.records]]\nname = \"a.lan\"\ntype = \"A\"\nvalue = \"192.0.2.1\"\nnmae = \"typo\"\n",
        );
    let (e, s) = d.fail();
    assert_eq!(e.0.len(), 1, "{e}");
    assert_eq!(e.0[0].path, "local.records[0].nmae", "{e:?}");
    assert!(e.0[0].message.contains("nmae"), "{e}");
    let loc = s.locate(&e.0[0]);
    assert_eq!(rel(loc.file, d.0.path()), "inc.toml");
    assert_eq!(loc.line, Some(5), "{loc}");
}

#[test]
fn include_syntax_error_in_included_file_names_it() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write("inc.toml", "\n\n[cache\n");
    let (e, s) = d.fail();
    assert_eq!(e.0.len(), 1, "{e}");
    // The location is the prefix, printed once: the message has no file and
    // no line, only the column.
    assert!(!e.0[0].message.contains("inc.toml"), "{e}");
    assert!(e.0[0].message.ends_with("(column 7)"), "{e}");
    let (loc, _) = s.errors()[0];
    assert_eq!(loc.file, d.p("inc.toml"));
    assert_eq!(loc.line, Some(3));
}

#[test]
fn include_paths_are_relative_to_the_main_files_directory() {
    let d = Dir::new();
    d.write(
        "etc/main.toml",
        &main_with(r#"["conf.d/*.toml", "one.toml"]"#, ""),
    )
    .write("etc/conf.d/a.toml", &record("a.lan", "192.0.2.2"))
    .write("etc/one.toml", &record("one.lan", "192.0.2.3"))
    // Same names next to the working directory's `etc` must not be used.
    .write("conf.d/a.toml", &record("wrong.lan", "192.0.2.9"));
    let (c, s) = Config::load_with_sources(&d.p("etc/main.toml"));
    let c = c.unwrap();
    assert_eq!(names(&c), ["a.lan", "one.lan"]);
    assert_eq!(s.files()[1], d.p("etc/conf.d/a.toml"));

    // Absolute patterns are used as given.
    let abs = d.p("conf.d/*.toml").display().to_string();
    d.write("etc/abs.toml", &main_with(&format!("[{abs:?}]"), ""));
    let c = Config::load_with_sources(&d.p("etc/abs.toml")).0.unwrap();
    assert_eq!(names(&c), ["wrong.lan"]);
}

#[test]
fn include_absent_keeps_single_file_behaviour() {
    let d = Dir::new();
    d.write("main.toml", &format!("{UPSTREAM}[cache]\ncapacity = 0\n"));
    let (e, s) = d.fail();
    let single = Config::from_toml_str(&std::fs::read_to_string(d.p("main.toml")).unwrap());
    assert_eq!(Some(&e), single.as_ref().err());
    assert_eq!(e.0[0].path, "cache.capacity");
    assert_eq!(s.locate(&e.0[0]).line, Some(5));
    assert_eq!(d.names(&s), ["main.toml"]);
    // `Config::load` reads the includes too.
    d.write("main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write("inc.toml", &record("a.lan", "192.0.2.2"));
    assert_eq!(names(&Config::load(&d.p("main.toml")).unwrap()), ["a.lan"]);
}

#[test]
fn include_unreadable_main_file_lists_no_files() {
    let d = Dir::new();
    let (e, s) = d.fail();
    assert!(e.0[0].message.starts_with("cannot read: "), "{e}");
    assert!(s.files().is_empty());
    assert_eq!(s.errors()[0].0.file, d.p("main.toml"));
}

#[test]
fn include_warnings_are_located_in_the_file_that_causes_them() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["conf.d/*.toml"]"#, ""))
        .write("conf.d/10.toml", "")
        .write(
            "conf.d/20.toml",
            "[local.zone.\"lab.lan\"]\nok = { A = \"192.0.2.1\" }\nweb = { CNAME = \"nas\" }\n",
        );
    let (_, s) = d.load();
    let w: Vec<String> = s
        .warnings()
        .iter()
        .map(|(at, w)| format!("{at}: {w}"))
        .collect();
    assert_eq!(w.len(), 1, "{w:?}");
    let prefix = format!(
        "{}:3: local.zone.\"lab.lan\".web.CNAME: ",
        d.p("conf.d/20.toml").display()
    );
    assert!(w[0].starts_with(&prefix), "{}", w[0]);

    // A single file without `include` reports its own file too.
    d.write(
        "main.toml",
        &format!("{UPSTREAM}[local.zone.\"lab.lan\"]\nweb = {{ CNAME = \"nas\" }}\n"),
    );
    let (_, s) = d.load();
    let w = s.warnings();
    assert_eq!(
        w[0].0.to_string(),
        format!("{}:5", d.p("main.toml").display())
    );
}

#[test]
fn include_file_list_is_displayed_as_written_and_read_from_the_resolved_path() {
    let d = Dir::new();
    d.write(
        "etc/main.toml",
        &format!("{UPSTREAM}[blocking]\nlists = [\"lists/ads.txt\", \"./lists/ads.txt\"]\n"),
    );
    let c = Config::load(&d.p("etc/main.toml")).unwrap();
    let lists = &c.blocking.lists;
    // Two texts, two display names, even though they name one file.
    assert_eq!(lists[0].display_name(), "lists/ads.txt");
    assert_eq!(lists[1].display_name(), "./lists/ads.txt");
    assert_eq!(lists[0].as_file(), Some(d.p("etc/lists/ads.txt").as_path()));
    assert_eq!(
        lists[1].as_file(),
        Some(d.p("etc/./lists/ads.txt").as_path())
    );

    // An absolute path is shown, and read, as written.
    let abs = d.p("abs.txt").display().to_string();
    d.write(
        "etc/main.toml",
        &format!("{UPSTREAM}[blocking]\nlists = [{abs:?}]\n"),
    );
    let c = Config::load(&d.p("etc/main.toml")).unwrap();
    assert_eq!(c.blocking.lists[0].display_name(), abs);
    assert_eq!(c.blocking.lists[0].as_file(), Some(Path::new(&abs)));
}

#[test]
fn include_duplicate_on_one_line_does_not_name_the_same_place_twice() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &format!("{UPSTREAM}[blocking]\nlists = [\"a.txt\", \"a.txt\"]\n"),
    );
    let (e, _) = d.fail();
    let main = d.p("main.toml").display().to_string();
    let m = &e.0[0].message;
    assert_eq!(e.0[0].path, "blocking.lists[1]");
    assert!(
        !m.contains(&format!("both {main}:5 and {main}:5")),
        "same place named twice: {m}"
    );
    assert!(m.contains(&format!("{main}:5")), "{m}");
    assert!(
        m.contains("blocking.lists[0]") && m.contains("blocking.lists[1]"),
        "{m}"
    );
}
