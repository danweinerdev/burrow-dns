//! Tests for the include review fixes (PRD § Configuration and Operation ›
//! Format; § Forwarding and Upstreams › Groups; § Local Records › One record
//! set, three forms); selected by `cargo test -- review_fix`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::*;
use crate::path::{self as tpath, Seg};

const UPSTREAM: &str = "[upstreams.default]\nservers = [{ url = \"udp://10.0.0.53\" }]\n";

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

    /// Every error of a failed load as `<file relative to the dir>:<line>: <path>: <message>`.
    fn fail(&self) -> (Vec<String>, Sources) {
        let (r, s) = Config::load_with_sources(&self.p("main.toml"));
        let e = r.expect_err("load should fail");
        let lines = self.lines(s.errors());
        assert_eq!(lines.len(), e.0.len());
        (lines, s)
    }

    fn lines(&self, list: Vec<(Location<'_>, &ConfigError)>) -> Vec<String> {
        list.into_iter()
            .map(|(at, e)| self.rel(&format!("{at}: {e}")))
            .collect()
    }

    /// `s` with the directory prefix of every path removed.
    fn rel(&self, s: &str) -> String {
        s.replace(&format!("{}/", self.0.path().display()), "")
    }

    fn at(&self, l: Location<'_>) -> String {
        self.rel(&l.to_string())
    }
}

fn record(name: &str, kind: &str, value: &str) -> String {
    format!("[[local.records]]\nname = \"{name}\"\ntype = \"{kind}\"\nvalue = \"{value}\"\n")
}

fn main_with(include: &str, rest: &str) -> String {
    format!("include = {include}\n{UPSTREAM}{rest}")
}

/// Fails unless permission bits stop this process. Root (and a filesystem
/// with unusable permission bits such as an ACL that grants access anyway)
/// would let every permission test pass without exercising anything, so the
/// suite refuses to run there rather than skip silently.
fn permissions_apply(d: &Dir) {
    let probe = d.p("perm-probe");
    std::fs::write(&probe, "").unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o000)).unwrap();
    let applies = std::fs::read(&probe).is_err();
    std::fs::remove_file(&probe).unwrap();
    assert!(
        applies,
        "permission bits do not apply to this process (running as root?): \
         do not run the suite as root; run it as an unprivileged user"
    );
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

// ---- A1: duplicate forwarding rules ----

#[test]
fn review_fix_duplicate_forward_rule_in_one_file() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &format!(
            "{UPSTREAM}[[forward]]\nname = \"*.corp.example\"\ngroup = \"default\"\n\
             [[forward]]\nname = \"*.CORP.example.\"\ngroup = \"default\"\n"
        ),
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "main.toml:7: forward[1].name: a forwarding rule for `*.corp.example` is defined \
          in both main.toml:4 and main.toml:7"
        ]
    );
    // Without a file, the message names the paths.
    let text = std::fs::read_to_string(d.p("main.toml")).unwrap();
    let err = Config::from_toml_str(&text).unwrap_err();
    assert_eq!(
        err.0[0].message,
        "a forwarding rule for `*.corp.example` is defined in both forward[0].name and forward[1].name"
    );
}

#[test]
fn review_fix_duplicate_forward_rule_across_files() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["conf.d/*.toml"]"#,
            "[[forward]]\nname = \"lab.example\"\ngroup = \"default\"\n",
        ),
    )
    .write(
        "conf.d/10.toml",
        "# drop-in\n[[forward]]\nname = \"Lab.Example.\"\ngroup = \"default\"\n",
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "conf.d/10.toml:3: forward[1].name: a forwarding rule for `lab.example` is \
          defined in both main.toml:5 and conf.d/10.toml:3"
        ]
    );
}

// ---- A2: one place per name ----

#[test]
fn review_fix_one_place_records_and_hosts_in_one_file() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &format!(
            "{UPSTREAM}{}[local.hosts]\n\"NAS.lan.\" = \"192.0.2.2\"\n",
            record("nas.lan", "A", "192.0.2.1")
        ),
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "main.toml:8: local.hosts.\"NAS.lan.\": `nas.lan` is defined in both main.toml:4 \
          and main.toml:8; a name gets its records from one form ([[local.records]], \
          [local.hosts] or [local.zone]) in one file"
        ]
    );
}

#[test]
fn review_fix_one_place_wildcard_zone_and_hosts() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &format!(
            "{UPSTREAM}[local.hosts]\n\"*.dev.lab.lan\" = \"192.0.2.2\"\n\
             [local.zone.\"lab.lan\"]\n\"*.dev\" = {{ A = \"192.0.2.3\" }}\n"
        ),
    );
    let (e, _) = d.fail();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with(
            "main.toml:6: local.zone.\"lab.lan\".\"*.dev\": `*.dev.lab.lan` is defined in both main.toml:4 and main.toml:6"
        ),
        "{e:?}"
    );
}

#[test]
fn review_fix_one_place_records_across_files_is_an_error() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(r#"["inc.toml"]"#, &record("web.lan", "A", "192.0.2.1")),
    )
    .write("inc.toml", &record("WEB.lan", "TXT", "v=1"));
    let (e, _) = d.fail();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with(
            "inc.toml:2: local.records[1].name: `web.lan` is defined in both main.toml:5 and inc.toml:2"
        ),
        "{e:?}"
    );
}

#[test]
fn review_fix_one_place_records_in_one_included_file_combine() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write(
            "inc.toml",
            &format!(
                "{}{}{}",
                record("web.lan", "A", "192.0.2.1"),
                record("web.lan", "A", "192.0.2.2"),
                record("Web.lan.", "TXT", "v=1")
            ),
        );
    let (c, _) = d.load();
    assert_eq!(c.local.records.len(), 3);
    assert!(c.local.records.iter().all(|r| r.name == "web.lan"));
}

#[test]
fn review_fix_one_place_two_hosts_or_zone_entries_for_one_name() {
    let d = Dir::new();
    // Two zone entries reaching the same name, from two zones.
    d.write(
        "main.toml",
        &format!(
            "{UPSTREAM}[local.zone.\"lan\"]\n\"web.lab\" = {{ A = \"192.0.2.1\" }}\n\
             [local.zone.\"lab.lan\"]\nweb = {{ TXT = \"x\" }}\n"
        ),
    );
    let (e, _) = d.fail();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with(
            "main.toml:6: local.zone.\"lab.lan\".web: `web.lab.lan` is defined in both main.toml:4 and main.toml:6"
        ),
        "{e:?}"
    );
}

#[test]
fn review_fix_one_place_generated_ptr_is_not_a_place() {
    // A hosts address generates a PTR; an explicit PTR for the same reverse
    // name elsewhere is allowed (the explicit one wins at serve time).
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            "[local.hosts]\n\"nas.lan\" = \"192.0.2.10\"\n",
        ),
    )
    .write(
        "inc.toml",
        &record("10.2.0.192.in-addr.arpa", "PTR", "storage.lan"),
    );
    let (c, _) = d.load();
    assert_eq!(c.local.records.len(), 2);
}

// ---- A3: normalised cross-file conflicts ----

#[test]
fn review_fix_hosts_names_compare_normalised_across_files() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            "[local.hosts]\n\"nas.lan\" = \"192.0.2.1\"\n",
        ),
    )
    .write("inc.toml", "[local.hosts]\n\"NAS.LAN.\" = \"192.0.2.2\"\n");
    let (e, _) = d.fail();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with(
            "inc.toml:2: local.hosts.\"NAS.LAN.\": `nas.lan` is defined in both main.toml:5 and inc.toml:2"
        ),
        "{e:?}"
    );
}

#[test]
fn review_fix_zone_names_compare_normalised_across_files() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            "[local.zone.\"lab.lan\"]\nweb = { A = \"192.0.2.1\" }\n",
        ),
    )
    .write(
        "inc.toml",
        "[local.zone.\"LAB.lan.\"]\nmail = { A = \"192.0.2.2\" }\n",
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "inc.toml:1: local.zone.\"LAB.lan.\": zone `lab.lan` is defined in both main.toml:4 \
          and inc.toml:1"
        ]
    );
}

#[test]
fn review_fix_client_names_compare_as_ips() {
    // Within one file.
    let d = Dir::new();
    d.write(
        "main.toml",
        &format!("{UPSTREAM}[clients.names]\n\"::1\" = \"a\"\n\"0::1\" = \"b\"\n"),
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "main.toml:5: clients.names.\"0::1\": a name for client `::1` is defined in both \
          main.toml:4 and main.toml:5"
        ]
    );
    // Across files.
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            "[clients.names]\n\"192.0.2.7\" = \"a\"\n",
        ),
    )
    .write(
        "inc.toml",
        "[clients.names]\n\"::ffff:192.0.2.7\" = \"b\"\n",
    );
    // An IPv4-mapped IPv6 address is a different address: no conflict.
    d.load();
    d.write("inc.toml", "[clients.names]\n\"0:0::1\" = \"b\"\n")
        .write(
            "main.toml",
            &main_with(r#"["inc.toml"]"#, "[clients.names]\n\"::1\" = \"a\"\n"),
        );
    let (e, _) = d.fail();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with("inc.toml:2: clients.names.\"0:0::1\": "),
        "{e:?}"
    );
    assert!(
        e[0].ends_with("defined in both main.toml:5 and inc.toml:2"),
        "{e:?}"
    );
}

// ---- A4: relative paths ----

fn pair() -> (String, String) {
    let kp = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["dns.lan".to_string()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    (cert.pem(), kp.serialize_pem())
}

#[test]
fn review_fix_relative_paths_resolve_against_the_main_files_directory() {
    let d = Dir::new();
    let (cert, key) = pair();
    let (ca, _) = pair();
    d.write("etc/tls/cert.pem", &cert)
        .write("etc/tls/key.pem", &key)
        .write("etc/ca.pem", &ca)
        .write("etc/secrets/es", "k\n")
        .write("etc/secrets/influx", "t\n")
        .write("etc/lists/a.txt", "0.0.0.0 ads.example\n")
        .write("etc/lists/b.txt", "0.0.0.0 ads.example\n")
        .write(
            "etc/main.toml",
            &format!(
                "include = [\"conf.d/*.toml\"]\n{UPSTREAM}\
                 [tls]\ncert = \"tls/cert.pem\"\nkey = \"tls/key.pem\"\n\
                 [blocking]\nlists = [\"lists/a.txt\"]\n"
            ),
        )
        // A drop-in's relative paths resolve against the main file's
        // directory too, not its own.
        .write(
            "etc/conf.d/exporters.toml",
            "[blocking]\nlists = [\"lists/b.txt\"]\n\
             [export.elasticsearch]\nurl = \"https://es.lan:9200\"\napi_key_file = \"secrets/es\"\nca = \"ca.pem\"\n\
             [export.influxdb]\nurl = \"https://influx.lan:8086\"\norg = \"o\"\nbucket = \"b\"\n\
             token_file = \"secrets/influx\"\nca = \"./ca.pem\"\n",
        );
    let c = Config::load(&d.p("etc/main.toml")).unwrap();
    let etc = d.p("etc");
    let tls = c.tls.as_ref().unwrap();
    assert_eq!(tls.cert, etc.join("tls/cert.pem"));
    assert_eq!(tls.key, etc.join("tls/key.pem"));
    // Read from the resolved paths, but displayed by the paths as written.
    let lists: Vec<_> = c
        .blocking
        .lists
        .iter()
        .map(|l| l.as_file().unwrap().to_path_buf())
        .collect();
    assert_eq!(lists, [etc.join("lists/a.txt"), etc.join("lists/b.txt")]);
    assert_eq!(
        c.blocking
            .lists
            .iter()
            .map(ListSource::display_name)
            .collect::<Vec<_>>(),
        ["lists/a.txt", "lists/b.txt"]
    );
    let es = c.export.elasticsearch.as_ref().unwrap();
    assert_eq!(es.auth, EsAuth::ApiKeyFile(etc.join("secrets/es")));
    assert_eq!(es.ca, Some(etc.join("ca.pem")));
    let inf = c.export.influxdb.as_ref().unwrap();
    assert_eq!(inf.token_file, etc.join("secrets/influx"));
    assert_eq!(inf.ca, Some(etc.join("./ca.pem")));
    // The working directory is not `etc`, so this passes only on the resolved paths.
    c.check_files().unwrap();

    // `password_file` too; an absolute path is kept.
    d.write("etc/secrets/pw", "p\n").write(
        "etc/main.toml",
        &format!(
            "{UPSTREAM}[export.elasticsearch]\nurl = \"https://es.lan:9200\"\n\
             username = \"u\"\npassword_file = \"secrets/pw\"\nca = \"{}\"\n",
            d.p("etc/ca.pem").display()
        ),
    );
    let c = Config::load(&d.p("etc/main.toml")).unwrap();
    let es = c.export.elasticsearch.as_ref().unwrap();
    assert_eq!(
        es.auth,
        EsAuth::Basic {
            username: "u".into(),
            password_file: etc.join("secrets/pw")
        }
    );
    assert_eq!(es.ca, Some(d.p("etc/ca.pem")));
    c.check_files().unwrap();
}

#[test]
fn review_fix_relative_paths_kept_as_written_without_a_file() {
    let c = Config::from_toml_str(&format!(
        "{UPSTREAM}[blocking]\nlists = [\"lists/a.txt\"]\n"
    ))
    .unwrap();
    assert_eq!(c.blocking.lists, [ListSource::file("lists/a.txt")]);
}

#[test]
fn review_fix_relative_paths_use_the_main_path_as_given() {
    // The main file is a symlink into another directory: paths resolve
    // against the symlink's directory, which is the path given.
    let d = Dir::new();
    d.write("real/main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write("real/inc.toml", &record("wrong.lan", "A", "192.0.2.9"))
        .write("link/inc.toml", &record("right.lan", "A", "192.0.2.1"));
    std::os::unix::fs::symlink(d.p("real/main.toml"), d.p("link/main.toml")).unwrap();
    let (c, s) = Config::load_with_sources(&d.p("link/main.toml"));
    let c = c.unwrap();
    assert_eq!(c.local.records[0].name, "right.lan");
    assert_eq!(s.files(), [d.p("link/main.toml"), d.p("link/inc.toml")]);
}

// ---- A5: globs ----

#[test]
fn review_fix_glob_matching_nothing_warns_at_its_entry() {
    let d = Dir::new();
    d.write(
        "main.toml",
        "include = [\n  \"conf.d/*.toml\",\n  \"none/*.toml\",\n]\n[upstreams.default]\nservers = [{ url = \"udp://10.0.0.53\" }]\n",
    )
    .write("conf.d/a.toml", "");
    let (_, s) = d.load();
    assert_eq!(
        d.lines(s.warnings()),
        ["main.toml:3: include[1]: glob `none/*.toml` matches no files"]
    );
    // Also kept when the load fails.
    d.write("conf.d/a.toml", "[cache]\ncapacity = 0\n");
    let (e, s) = d.fail();
    assert_eq!(e.len(), 1);
    assert_eq!(s.warnings().len(), 1);
}

#[test]
fn review_fix_glob_dangling_symlink_is_an_error() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["conf.d/*.toml"]"#, ""))
        .write("conf.d/a.toml", "");
    std::os::unix::fs::symlink(d.p("gone.toml"), d.p("conf.d/b.toml")).unwrap();
    let (e, _) = d.fail();
    assert_eq!(
        e,
        ["main.toml:1: include[0]: `conf.d/b.toml` is a symlink to a missing file"]
    );
}

#[test]
fn review_fix_glob_entry_that_cannot_be_stated_is_an_error() {
    let d = Dir::new();
    permissions_apply(&d);
    d.write("main.toml", &main_with(r#"["conf.d/*.toml"]"#, ""))
        .write("conf.d/a.toml", "");
    // Readable but not searchable: the names list, but no entry can be stat'ed.
    chmod(&d.p("conf.d"), 0o600);
    let r = Config::load_with_sources(&d.p("main.toml"));
    chmod(&d.p("conf.d"), 0o755);
    let e = d.lines(r.1.errors());
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with("main.toml:1: include[0]: cannot stat `conf.d/a.toml`: "),
        "{e:?}"
    );

    // Not readable: the directory cannot be listed.
    chmod(&d.p("conf.d"), 0o000);
    let r = Config::load_with_sources(&d.p("main.toml"));
    chmod(&d.p("conf.d"), 0o755);
    let e = d.lines(r.1.errors());
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with("main.toml:1: include[0]: cannot read `conf.d`: "),
        "{e:?}"
    );
}

#[test]
fn review_fix_glob_skips_directories_dot_files_and_dot_directories() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(r#"["conf.d/*.toml", "conf.d/**/*.toml"]"#, ""),
    )
    .write("conf.d/a.toml", &record("a.lan", "A", "192.0.2.1"))
    .write("conf.d/sub/b.toml", &record("b.lan", "A", "192.0.2.2"))
    .write("conf.d/.hidden.toml", "not toml [")
    .write("conf.d/.git/c.toml", "not toml [")
    .write("conf.d/sub/.cache/d.toml", "not toml [");
    // A directory whose name matches the glob is skipped too.
    std::fs::create_dir_all(d.p("conf.d/dir.toml")).unwrap();
    let (c, s) = d.load();
    let names: Vec<_> = s
        .files()
        .iter()
        .map(|f| d.rel(&f.display().to_string()))
        .collect();
    assert_eq!(names, ["main.toml", "conf.d/a.toml", "conf.d/sub/b.toml"]);
    assert_eq!(c.local.records.len(), 2);
}

#[test]
fn review_fix_literal_include_must_be_a_regular_file() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(r#"["conf.d", "fifo.toml", "missing.toml"]"#, ""),
    )
    .write("conf.d/a.toml", "");
    let status = std::process::Command::new("mkfifo")
        .arg(d.p("fifo.toml"))
        .status()
        .unwrap();
    assert!(status.success());
    // Would block forever on the fifo if it were read.
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "main.toml:1: include[0]: `conf.d` is not a regular file",
            "main.toml:1: include[1]: `fifo.toml` is not a regular file",
            "main.toml:1: include[2]: `missing.toml` does not exist",
        ]
    );
}

// ---- B7: paths of every key round-trip and locate ----

#[test]
fn review_fix_paths_quote_every_key_and_round_trip() {
    for k in [
        "*.dev",
        "_sip._tcp",
        "a.b",
        "we\"ird\\",
        "my.grp",
        "::1",
        "@",
        "",
        "plain-1_x",
    ] {
        let segs = vec![
            Seg::Key("local".into()),
            Seg::Key(k.into()),
            Seg::Index(2),
            Seg::Key("A".into()),
        ];
        assert_eq!(tpath::parse(&tpath::fmt(&segs)), Some(segs), "{k}");
        assert_eq!(
            tpath::parse(&tpath::join("x", k)),
            Some(vec![Seg::Key("x".into()), Seg::Key(k.into())])
        );
    }
}

/// The text of every case: an error at each awkward key, one per line.
const AWKWARD: &str = r#"[local.zone."lab.lan"]
"*.dev" = { A = "nope-1" }
"_sip._tcp" = { SRV = "nope-2" }
"a.b" = { A = "nope-3" }
[local.hosts]
"we\"ird.lan" = "nope-4"
[upstreams."my.grp"]
servers = [{ url = "nope-5" }]
[clients.names]
"nope-6" = "x"
"::1" = "a"
"0::1" = "b"
"#;

fn awkward_expect(file: &str, first: usize) -> Vec<String> {
    let l = |n: usize| format!("{file}:{}", first + n);
    vec![
        format!(
            "{}: upstreams.\"my.grp\".servers[0].url: expected udp://, tls:// or https://",
            l(7)
        ),
        format!(
            "{}: local.zone.\"lab.lan\".\"*.dev\".A: `nope-1` is not an IPv4 address",
            l(1)
        ),
        format!(
            "{}: local.zone.\"lab.lan\".\"_sip._tcp\".SRV: SRV value must be \"priority weight port target\", got `nope-2`",
            l(2)
        ),
        format!(
            "{}: local.zone.\"lab.lan\".\"a.b\".A: `nope-3` is not an IPv4 address",
            l(3)
        ),
        format!(
            "{}: local.hosts.\"we\\\"ird.lan\": `nope-4` is not an IP address",
            l(5)
        ),
        format!(
            "{}: local.hosts.\"we\\\"ird.lan\": invalid name `we\"ird.lan`: illegal character in label (only a leading `*.` wildcard is allowed)",
            l(5)
        ),
        format!(
            "{}: clients.names.\"0::1\": a name for client `::1` is defined in both {} and {}",
            l(11),
            l(10),
            l(11)
        ),
        format!(
            "{}: clients.names.nope-6: bad IP: invalid IP address syntax",
            l(9)
        ),
    ]
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

#[test]
fn review_fix_awkward_keys_locate_at_their_lines() {
    let expect = awkward_expect("main.toml", 4);
    // One file.
    let d = Dir::new();
    d.write("main.toml", &format!("{UPSTREAM}\n{AWKWARD}"));
    let (e, _) = d.fail();
    assert_eq!(sorted(e), sorted(expect));
    // In a drop-in.
    let expect = awkward_expect("inc.toml", 2);
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write("inc.toml", &format!("\n{AWKWARD}"));
    let (e, _) = d.fail();
    assert_eq!(sorted(e), sorted(expect));
}

// ---- B8: warnings are diagnostics ----

#[test]
fn review_fix_warnings_are_path_and_message() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write(
            "inc.toml",
            "[local.zone.\"lab.lan\"]\n\"x: y\" = { A = \"192.0.2.1\" }\n\"*.dev\" = { CNAME = \"nas\" }\n",
        );
    // `x: y` is not a valid name, but shows that a `: ` inside a key cannot
    // cut a path any more.
    let (e, _) = d.fail();
    assert!(
        e[0].starts_with("inc.toml:2: local.zone.\"lab.lan\".\"x: y\": "),
        "{e:?}"
    );
    d.write(
        "inc.toml",
        "[local.zone.\"lab.lan\"]\n\"*.dev\" = { CNAME = \"nas\" }\n",
    );
    let (_, s) = d.load();
    let w = s.warnings();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].1.path, "local.zone.\"lab.lan\".\"*.dev\".CNAME");
    assert!(
        w[0].1.message.starts_with("target `nas` has no dot"),
        "{:?}",
        w[0].1
    );
    assert_eq!(d.at(w[0].0), "inc.toml:2");
}

// ---- B9, B10, B12: include errors located once, at their own place ----

#[test]
fn review_fix_unreadable_include_is_pinned_to_its_entry() {
    let d = Dir::new();
    permissions_apply(&d);
    d.write(
        "main.toml",
        "include = [\n  \"a.toml\",\n  \"conf.d/*.toml\",\n]\n",
    )
    .write("a.toml", UPSTREAM)
    .write("conf.d/b.toml", "");
    chmod(&d.p("conf.d/b.toml"), 0o000);
    let (e, _) = d.fail();
    chmod(&d.p("conf.d/b.toml"), 0o644);
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with("main.toml:3: include[1]: cannot read `conf.d/b.toml`: "),
        "{e:?}"
    );
}

#[test]
fn review_fix_location_is_printed_once() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["conf.d/*.toml"]"#, ""))
        .write("conf.d/10.toml", "\n\n[cache\n")
        .write("conf.d/20.toml", "include = [\"x.toml\"]\n")
        .write("conf.d/30.toml", "# c\ninclude = [\"y.toml\"]\n");
    let (e, s) = d.fail();
    assert_eq!(
        e,
        [
            "conf.d/10.toml:3: unclosed table, expected `]` (column 7)",
            "conf.d/20.toml:1: include: only the main file may `include`",
            "conf.d/30.toml:2: include: only the main file may `include`",
        ]
    );
    // Two equal errors keep their own locations.
    let errs = s.errors();
    assert_eq!(errs[1].1, errs[2].1);
    assert_ne!(errs[1].0, errs[2].0);
}

// ---- B11: check_files errors locate through the sources ----

#[test]
fn review_fix_check_files_errors_locate_in_the_declaring_file() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["conf.d/*.toml"]"#,
            "[blocking]\nlists = [\"https://lists.example/a.txt\"]\n",
        ),
    )
    .write(
        "conf.d/10.toml",
        "[blocking]\nlists = [\n  \"missing.txt\",\n]\n\
         [export.influxdb]\nurl = \"https://influx.lan:8086\"\norg = \"o\"\nbucket = \"b\"\n\
         token_file = \"no-token\"\n",
    );
    let (c, s) = d.load();
    let errs = c.check_files().unwrap_err();
    let got: Vec<_> = errs
        .iter()
        .map(|e| d.rel(&format!("{}: {}", s.locate(e), e.path)))
        .collect();
    assert_eq!(
        got,
        [
            "conf.d/10.toml:9: export.influxdb.token_file",
            "conf.d/10.toml:3: blocking.lists[1]",
        ]
    );
}

// ---- B13: structural errors, hints ----

#[test]
fn review_fix_dotted_host_name_hint() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write("inc.toml", "[local.hosts]\nnas.lan = \"192.0.2.1\"\n");
    let (e, _) = d.fail();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].starts_with("inc.toml:2: local.hosts.nas: "), "{e:?}");
    assert!(
        e[0].ends_with("; quote names that contain dots: \"nas.lan\" = …"),
        "{e:?}"
    );
    // Without a file too.
    let err = Config::from_toml_str(&format!(
        "{UPSTREAM}[local.hosts]\nnas.lan = \"192.0.2.1\"\n"
    ))
    .unwrap_err();
    assert_eq!(err.0[0].path, "local.hosts.nas");
    assert!(err.0[0].message.contains("\"nas.lan\" = …"), "{err}");
}

#[test]
fn review_fix_structural_error_falls_back_to_the_enclosing_table() {
    let text = "[a]\nx = 1\n[b.c]\ny = 2\n";
    let offset = text.find("[b.c]").unwrap();
    let doc = toml_edit::Document::parse(text).unwrap();
    let mut segs = Vec::new();
    crate::sources::path_at_for_test(&doc, offset, &mut segs);
    assert_eq!(tpath::fmt(&segs), "b.c");
}

// ---- B14: a misplaced include ----

#[test]
fn review_fix_include_after_a_table_is_reported() {
    let d = Dir::new();
    d.write(
        "main.toml",
        "[upstreams.default]\nservers = [{ url = \"udp://10.0.0.53\" }]\ninclude = [\"conf.d/*.toml\"]\n",
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "main.toml:3: upstreams.default.include: `include` must be at the top of the main \
          file, before the first [table]"
        ]
    );
    // Under [local.hosts] too, unless it is a host named `include`.
    d.write(
        "main.toml",
        &format!("{UPSTREAM}[local.hosts]\ninclude = [\"conf.d/*.toml\"]\n"),
    );
    let (e, _) = d.fail();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with("main.toml:4: local.hosts.include: `include` must be"),
        "{e:?}"
    );
    d.write(
        "main.toml",
        &format!("{UPSTREAM}[local.hosts]\ninclude = \"192.0.2.1\"\n"),
    );
    let (c, _) = d.load();
    assert_eq!(c.local.records[0].name, "include");
}

// ---- B15: CNAME conflicts name both places ----

#[test]
fn review_fix_cname_conflict_names_both_locations() {
    let d = Dir::new();
    d.write("main.toml", &main_with(r#"["inc.toml"]"#, ""))
        .write(
            "inc.toml",
            &format!(
                "{}{}",
                record("web.lan", "A", "192.0.2.1"),
                record("web.lan", "CNAME", "other.lan")
            ),
        );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "inc.toml:6: local.records[1].name: `web.lan` has a CNAME and cannot hold any \
          other record (RFC 1034 section 3.6.2): CNAME at inc.toml:7, other record at inc.toml:3"
        ]
    );
    // Across forms, the one-place rule names both.
    d.write("inc.toml", "[local.hosts]\n\"web.lan\" = \"192.0.2.1\"\n")
        .write(
            "main.toml",
            &main_with(r#"["inc.toml"]"#, &record("web.lan", "CNAME", "other.lan")),
        );
    let (e, _) = d.fail();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with(
            "inc.toml:2: local.hosts.\"web.lan\": `web.lan` is defined in both main.toml:5 and inc.toml:2"
        ),
        "{e:?}"
    );
}

// ---- B16: a zone name given a bare value ----

#[test]
fn review_fix_zone_bare_value_hint() {
    let d = Dir::new();
    d.write(
        "main.toml",
        &format!("{UPSTREAM}[local.zone.\"lab.lan\"]\nweb = \"192.168.1.30\"\n"),
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            "main.toml:4: local.zone.\"lab.lan\".web: invalid type: string \"192.168.1.30\", \
          expected a map; write `web = { A = \"…\" }`"
        ]
    );
}

// ---- C17: one reading of a TOML error ----

#[test]
fn review_fix_toml_error_reads_the_same_with_and_without_a_file() {
    let text = format!("{UPSTREAM}[cache]\ncapacity = \"x\"\n");
    let no_file = Config::from_toml_str(&text).unwrap_err();
    assert_eq!(no_file.0[0].path, "cache.capacity");
    assert_eq!(
        no_file.0[0].message,
        "invalid type: string \"x\", expected usize (line 4, column 12)"
    );
    let d = Dir::new();
    d.write("main.toml", &text);
    let (e, _) = d.fail();
    assert_eq!(
        e,
        ["main.toml:4: cache.capacity: invalid type: string \"x\", expected usize"]
    );
}

// ---- C18: APPEND and NAMED match the schema ----

#[test]
fn review_fix_append_and_named_paths_exist_in_the_schema() {
    // Every APPEND path appends across files, and every NAMED entry
    // conflicts: a stale path in either list fails here.
    let d = Dir::new();
    d.write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            &format!(
                "{}[[forward]]\nname = \"a.example\"\ngroup = \"default\"\n\
                 [blocking]\nlists = [\"https://l.example/a\"]\ndeny = [\"a.example\"]\nallow = [\"b.example\"]\n",
                record("a.lan", "A", "192.0.2.1")
            ),
        ),
    )
    .write(
        "inc.toml",
        &format!(
            "{}[[forward]]\nname = \"c.example\"\ngroup = \"default\"\n\
             [blocking]\nlists = [\"https://l.example/b\"]\ndeny = [\"c.example\"]\nallow = [\"d.example\"]\n",
            record("b.lan", "A", "192.0.2.2")
        ),
    );
    let (c, _) = d.load();
    assert_eq!(c.local.records.len(), 2);
    assert_eq!(c.forward.len(), 2);
    assert_eq!(c.blocking.lists.len(), 2);
    assert_eq!(c.blocking.deny.len(), 2);
    assert_eq!(c.blocking.allow.len(), 2);
    d.write(
        "inc.toml",
        "[local.hosts.nas]\n[local.zone.\"lab.lan\".www]\nA = \"192.0.2.3\"\n",
    )
    .write(
        "main.toml",
        &main_with(
            r#"["inc.toml"]"#,
            "[local.hosts.nas]\n[local.zone.\"lab.lan\".web]\nA = \"192.0.2.4\"\n",
        ),
    );
    let (e, _) = d.fail();
    let paths: Vec<_> = e
        .iter()
        .map(|l| l.split(": ").nth(1).unwrap().to_owned())
        .collect();
    assert_eq!(paths, ["local.hosts.nas", "local.zone.\"lab.lan\""]);
}

// ---- TXT size (PRD § Local Records › TXT size) ----
//
// A TXT value is sent as 255-byte character-strings, each with a one-byte
// length prefix, so a value of n > 0 UTF-8 bytes needs n + ⌈n/255⌉ bytes of
// record data (an empty value needs 1). The record data limit is 65,535
// bytes, so 65,279 bytes is the longest value.

const TXT_LIMIT_ERROR: &str = "TXT value is 65280 bytes; its record data would be \
                               65536 bytes, over the 65535-byte limit for one record \
                               (at most 65279 bytes per value)";

/// The TXT values of `name` after a successful load.
fn txt_values(c: &Config, name: &str) -> Vec<String> {
    c.local
        .records
        .iter()
        .filter(|r| r.name == name)
        .filter_map(|r| match &r.data {
            RecordData::Txt(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn review_fix_txt_of_65279_bytes_is_kept() {
    let d = Dir::new();
    let max = "x".repeat(65_279);
    d.write("main.toml", &main_with("[]", &record("t.lan", "TXT", &max)));
    let (c, _) = d.load();
    assert_eq!(txt_values(&c, "t.lan"), [max]);
}

#[test]
fn review_fix_txt_of_65280_bytes_is_rejected_at_its_line() {
    let d = Dir::new();
    let over = "x".repeat(65_280);
    d.write(
        "main.toml",
        &main_with("[]", &record("t.lan", "TXT", &over)),
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [format!(
            "main.toml:7: local.records[0].value: {TXT_LIMIT_ERROR}"
        )]
    );
}

#[test]
fn review_fix_empty_txt_is_valid() {
    let d = Dir::new();
    d.write("main.toml", &main_with("[]", &record("t.lan", "TXT", "")));
    let (c, _) = d.load();
    assert_eq!(txt_values(&c, "t.lan"), [""]);
}

#[test]
fn review_fix_txt_size_counts_utf8_bytes_not_characters() {
    // `é` is two UTF-8 bytes.
    let d = Dir::new();
    let fits = "é".repeat(32_639); // 65,278 bytes
    d.write(
        "main.toml",
        &main_with("[]", &record("t.lan", "TXT", &fits)),
    );
    let (c, _) = d.load();
    assert_eq!(txt_values(&c, "t.lan"), [fits]);

    let d = Dir::new();
    let over = "é".repeat(32_640); // 32,640 characters, 65,280 bytes
    d.write(
        "main.toml",
        &main_with("[]", &record("t.lan", "TXT", &over)),
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [format!(
            "main.toml:7: local.records[0].value: {TXT_LIMIT_ERROR}"
        )]
    );
}

#[test]
fn review_fix_txt_size_applies_to_each_value_of_a_list() {
    let d = Dir::new();
    let max = "x".repeat(65_279);
    let over = "x".repeat(65_280);
    d.write(
        "main.toml",
        &main_with(
            "[\"conf.d/*.toml\"]",
            &format!(
                "[[local.records]]\nname = \"t.lan\"\ntype = \"TXT\"\n\
                 value = [\n  \"{max}\",\n  \"\",\n]\n"
            ),
        ),
    )
    .write(
        "conf.d/10.toml",
        &format!(
            "[[local.records]]\nname = \"u.lan\"\ntype = \"TXT\"\n\
             value = [\n  \"ok\",\n  \"{over}\",\n]\n"
        ),
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [format!(
            "conf.d/10.toml:6: local.records[1].value[1]: {TXT_LIMIT_ERROR}"
        )]
    );
}

#[test]
fn review_fix_txt_size_applies_to_zone_entries() {
    let d = Dir::new();
    let max = "x".repeat(65_279);
    d.write(
        "main.toml",
        &main_with(
            "[]",
            &format!("[local.zone.\"lab.lan\"]\nok = {{ TXT = [\"{max}\", \"\"] }}\n"),
        ),
    );
    let (c, _) = d.load();
    assert_eq!(txt_values(&c, "ok.lab.lan"), [max, String::new()]);

    let d = Dir::new();
    let over = "x".repeat(65_280);
    d.write(
        "main.toml",
        &main_with(
            "[]",
            &format!(
                "[local.zone.\"lab.lan\"]\nbig = {{ TXT = \"{over}\" }}\n\
                 list = {{ TXT = [\n  \"ok\",\n  \"{over}\",\n] }}\n"
            ),
        ),
    );
    let (e, _) = d.fail();
    assert_eq!(
        e,
        [
            format!("main.toml:5: local.zone.\"lab.lan\".big.TXT: {TXT_LIMIT_ERROR}"),
            format!("main.toml:8: local.zone.\"lab.lan\".list.TXT[1]: {TXT_LIMIT_ERROR}"),
        ]
    );
}
