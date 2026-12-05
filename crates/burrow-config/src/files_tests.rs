//! Tests for `Config::check_files`; selected by `cargo test -- files`.

use std::path::PathBuf;

use tempfile::TempDir;

use super::*;

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let f = Fixture { dir };
        let (cert, key) = pair();
        f.write("cert.pem", &cert);
        f.write("key.pem", &key);
        let (ca, _) = pair();
        f.write("ca.pem", &ca);
        f.write("api_key", "secret\n");
        f.write("token", "tok\n");
        f.write("list.txt", "0.0.0.0 ads.example\n");
        f
    }

    fn p(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.p(name), content).unwrap();
    }

    fn config(&self) -> Config {
        let d = |n: &str| self.p(n).display().to_string();
        let text = format!(
            r#"
[tls]
cert = "{}"
key = "{}"

[upstreams.default]
servers = [{{ url = "udp://10.9.9.9" }}]

[blocking]
lists = ["https://example.org/h.txt", "{}"]

[export.elasticsearch]
url = "https://es.lan:9200"
api_key_file = "{}"
ca = "{}"

[export.influxdb]
url = "https://influx.lan:8086"
org = "o"
bucket = "b"
token_file = "{}"
ca = "{}"
"#,
            d("cert.pem"),
            d("key.pem"),
            d("list.txt"),
            d("api_key"),
            d("ca.pem"),
            d("token"),
            d("ca.pem"),
        );
        Config::from_toml_str(&text).unwrap()
    }
}

fn pair() -> (String, String) {
    let kp = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["dns.lan".to_string()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    (cert.pem(), kp.serialize_pem())
}

fn problems(c: &Config) -> Vec<(String, String)> {
    c.check_files()
        .expect_err("should fail")
        .0
        .into_iter()
        .map(|e| (e.path, e.message))
        .collect()
}

fn paths(c: &Config) -> Vec<String> {
    problems(c).into_iter().map(|(p, _)| p).collect()
}

#[test]
fn files_all_good() {
    Fixture::new().config().check_files().unwrap();
}

#[test]
fn files_each_kind_missing() {
    for (file, path) in [
        ("cert.pem", "tls.cert"),
        ("key.pem", "tls.key"),
        ("api_key", "export.elasticsearch.api_key_file"),
        ("token", "export.influxdb.token_file"),
        ("list.txt", "blocking.lists[1]"),
    ] {
        let f = Fixture::new();
        std::fs::remove_file(f.p(file)).unwrap();
        let p = problems(&f.config());
        assert!(
            p.iter()
                .any(|(pp, m)| pp == path && m.starts_with("cannot read ")),
            "{file}: {p:?}"
        );
    }
}

#[test]
fn files_missing_ca_reported_for_both_exporters() {
    let f = Fixture::new();
    std::fs::remove_file(f.p("ca.pem")).unwrap();
    let p = paths(&f.config());
    assert_eq!(p, ["export.elasticsearch.ca", "export.influxdb.ca"]);
}

#[test]
fn files_password_file_checked() {
    let f = Fixture::new();
    let text = format!(
        r#"
[upstreams.default]
servers = [{{ url = "udp://10.9.9.9" }}]
[export.elasticsearch]
url = "https://es.lan:9200"
username = "u"
password_file = "{}"
"#,
        f.p("nope").display()
    );
    let c = Config::from_toml_str(&text).unwrap();
    assert_eq!(paths(&c), ["export.elasticsearch.password_file"]);
}

#[test]
fn files_empty_secret() {
    let f = Fixture::new();
    f.write("api_key", " \n\t\n");
    let p = problems(&f.config());
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].0, "export.elasticsearch.api_key_file");
    assert!(p[0].1.contains("is empty"));
}

#[test]
fn files_non_pem_cert() {
    let f = Fixture::new();
    f.write("cert.pem", "this is not a certificate");
    let p = problems(&f.config());
    assert_eq!(p.len(), 1, "{p:?}");
    assert_eq!(p[0].0, "tls.cert");
}

#[test]
fn files_non_pem_key() {
    let f = Fixture::new();
    f.write("key.pem", "garbage");
    assert_eq!(paths(&f.config()), ["tls.key"]);
}

#[test]
fn files_mismatched_cert_and_key() {
    let f = Fixture::new();
    let (_, other_key) = pair();
    f.write("key.pem", &other_key);
    let p = problems(&f.config());
    assert_eq!(p.len(), 1, "{p:?}");
    assert_eq!(p[0].0, "tls");
    assert!(p[0].1.contains("pair"));
}

#[test]
fn files_ca_without_certs() {
    let f = Fixture::new();
    f.write("ca.pem", "nothing here\n");
    let p = problems(&f.config());
    assert_eq!(
        p.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        ["export.elasticsearch.ca", "export.influxdb.ca"]
    );
    assert!(p[0].1.contains("no PEM certificate"));
}

#[test]
fn files_missing_local_list() {
    let f = Fixture::new();
    std::fs::remove_file(f.p("list.txt")).unwrap();
    assert_eq!(paths(&f.config()), ["blocking.lists[1]"]);
}

#[test]
fn files_unparseable_local_list_is_fine() {
    let f = Fixture::new();
    f.write("list.txt", "\u{0}\u{1} not a list");
    f.config().check_files().unwrap();
}

#[test]
fn files_several_problems_together() {
    let f = Fixture::new();
    std::fs::remove_file(f.p("cert.pem")).unwrap();
    f.write("token", "");
    f.write("ca.pem", "x");
    std::fs::remove_file(f.p("list.txt")).unwrap();
    let mut p = paths(&f.config());
    p.sort();
    assert_eq!(
        p,
        [
            "blocking.lists[1]",
            "export.elasticsearch.ca",
            "export.influxdb.ca",
            "export.influxdb.token_file",
            "tls.cert",
        ]
    );
}

#[test]
fn files_no_tls_section_is_fine() {
    let c =
        Config::from_toml_str("[upstreams.default]\nservers = [{ url = \"udp://10.9.9.9\" }]\n")
            .unwrap();
    c.check_files().unwrap();
}
