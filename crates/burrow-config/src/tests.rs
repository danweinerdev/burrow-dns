use super::*;

const MINIMAL: &str = r#"
[upstreams.default]
servers = [{ url = "udp://10.9.9.9" }]
"#;

fn errs(toml: &str) -> Vec<(String, String)> {
    Config::from_toml_str(toml)
        .expect_err("should be rejected")
        .0
        .into_iter()
        .map(|e| (e.path, e.message))
        .collect()
}

fn has_path(toml: &str, path: &str) {
    let e = errs(toml);
    assert!(
        e.iter().any(|(p, _)| p == path),
        "no error at `{path}` in {e:?}"
    );
}

#[test]
fn example_file_parses() {
    let text = include_str!("../../../deploy/config.example.toml");
    let c = Config::from_toml_str(text).unwrap();
    assert_eq!(c.server.instance, "dns-a");
    assert_eq!(c.upstreams["default"].servers.len(), 2);
    // 10 [[local.records]], 3 from [local.hosts], 5 from the zone block.
    assert_eq!(c.local.records.len(), 18);
    assert!(c.export.elasticsearch.is_some() && c.export.influxdb.is_some());
    assert!(c.stats.is_some());
    assert_eq!(c.blocking.lists.len(), 2);
}

#[test]
fn defaults_apply_when_sections_omitted() {
    let c = Config::from_toml_str(MINIMAL).unwrap();
    assert_eq!(c.server.allow_clients.len(), 7);
    assert!(
        c.server
            .allow_clients
            .contains(&"fc00::/7".parse().unwrap())
    );
    assert!(
        c.server
            .allow_clients
            .contains(&"fe80::/10".parse().unwrap())
    );
    assert_eq!(c.server.doh_path, "/dns-query");
    assert!(c.server.listen_dot.is_empty() && c.server.listen_doh.is_empty());
    assert_eq!(c.server.listen_udp.len(), 2);
    assert_eq!(c.cache.capacity, 100_000);
    assert_eq!(c.cache.stale_window, Duration::from_secs(86_400));
    assert_eq!(c.local.default_ttl, 300);
    assert_eq!(c.local.private_zones, ["lan"]);
    assert_eq!(c.blocking.response, BlockResponse::Null);
    assert!(c.export.elasticsearch.is_none() && c.export.influxdb.is_none());
    assert!(c.stats.is_none());
}

#[test]
fn blocking_max_redirects() {
    let get = |t: &str| Config::from_toml_str(t).unwrap().blocking.max_redirects;
    assert_eq!(get(MINIMAL), 3);
    assert_eq!(
        get(&format!("{MINIMAL}\n[blocking]\nmax_redirects = 7\n")),
        7
    );
    assert_eq!(
        get(&format!("{MINIMAL}\n[blocking]\nmax_redirects = 0\n")),
        0
    );
    has_path(
        &format!("{MINIMAL}\n[blocking]\nmax_redirects = -1\n"),
        "blocking.max_redirects",
    );
    assert!(
        Config::from_toml_str(&format!("{MINIMAL}\n[blocking]\nmax_redirects = \"x\"\n")).is_err()
    );
}

#[test]
fn exporter_defaults() {
    let t = format!(
        r#"{MINIMAL}
[export.elasticsearch]
url = "https://es.lan:9200"
api_key_file = "/k"
[export.influxdb]
url = "https://i.lan:8086"
org = "o"
bucket = "b"
token_file = "/t"
[stats]
"#
    );
    let c = Config::from_toml_str(&t).unwrap();
    let es = c.export.elasticsearch.unwrap();
    assert_eq!(es.data_stream, "logs-burrowdns-default");
    assert_eq!(c.export.influxdb.unwrap().interval, Duration::from_secs(10));
    assert_eq!(c.stats.unwrap().listen, "127.0.0.1:9153".parse().unwrap());
}

#[test]
fn upstream_url_defaults() {
    let t = r#"
[upstreams.default]
servers = [
  { url = "udp://10.0.0.1" },
  { url = "udp://10.0.0.1:5353" },
  { url = "udp://[::1]" },
  { url = "tls://dns.example", ips = ["1.1.1.1"] },
  { url = "https://dns.example/q", ips = ["1.1.1.1"] },
  { url = "https://dns.example:8443/q", ips = ["1.1.1.1"] },
]
"#;
    let c = Config::from_toml_str(t).unwrap();
    let u: Vec<_> = c.upstreams["default"]
        .servers
        .iter()
        .map(|s| s.url.clone())
        .collect();
    assert_eq!(u[0], UpstreamUrl::Udp("10.0.0.1:53".parse().unwrap()));
    assert_eq!(u[1], UpstreamUrl::Udp("10.0.0.1:5353".parse().unwrap()));
    assert_eq!(u[2], UpstreamUrl::Udp("[::1]:53".parse().unwrap()));
    assert_eq!(
        u[3],
        UpstreamUrl::Tls {
            host: "dns.example".into(),
            port: 853
        }
    );
    assert_eq!(
        u[4],
        UpstreamUrl::Https {
            host: "dns.example".into(),
            port: 443,
            path: "/q".into()
        }
    );
    assert_eq!(
        u[5],
        UpstreamUrl::Https {
            host: "dns.example".into(),
            port: 8443,
            path: "/q".into()
        }
    );
}

#[test]
fn missing_default_group() {
    has_path(
        "[upstreams.other]\nservers = [{ url = \"udp://10.1.1.1\" }]",
        "upstreams.default",
    );
    has_path("", "upstreams.default");
}

#[test]
fn forward_unknown_group() {
    let t = format!("{MINIMAL}\n[[forward]]\nname = \"*.x.lan\"\ngroup = \"nope\"\n");
    has_path(&t, "forward[0].group");
}

#[test]
fn dot_doh_require_tls() {
    let t = format!(
        "{MINIMAL}\n[server]\nlisten_dot = [\"0.0.0.0:853\"]\nlisten_doh = [\"0.0.0.0:443\"]\n"
    );
    let e = errs(&t);
    assert!(e.iter().any(|(p, _)| p == "server.listen_dot"));
    assert!(e.iter().any(|(p, _)| p == "server.listen_doh"));
}

fn listen(extra: &str) -> String {
    format!("{MINIMAL}\n[server]\n{extra}\n")
}

#[test]
fn listen_overlap_duplicate_udp() {
    let e = errs(&listen("listen_udp = [\"10.0.0.2:53\", \"10.0.0.2:53\"]"));
    assert!(
        e.iter()
            .any(|(p, m)| p == "server.listen_udp[1]" && m.contains("duplicates")),
        "{e:?}"
    );
}

#[test]
fn listen_overlap_wildcard_vs_specific() {
    let e = errs(&listen("listen_udp = [\"0.0.0.0:53\", \"192.168.1.2:53\"]"));
    assert!(
        e.iter()
            .any(|(p, m)| p == "server.listen_udp[1]" && m.contains("overlaps")),
        "{e:?}"
    );
    // order must not matter
    has_path(
        &listen("listen_udp = [\"192.168.1.2:53\", \"0.0.0.0:53\"]"),
        "server.listen_udp[1]",
    );
    has_path(
        &listen("listen_udp = [\"[::]:53\", \"[fd00::2]:53\"]"),
        "server.listen_udp[1]",
    );
}

#[test]
fn listen_overlap_allowed_cases() {
    for extra in [
        // different ports
        "listen_udp = [\"0.0.0.0:53\", \"192.168.1.2:5353\"]",
        // IPv6 is V6ONLY
        "listen_udp = [\"0.0.0.0:53\", \"[::]:53\"]",
        "listen_udp = [\"0.0.0.0:53\", \"[fd00::2]:53\"]",
        // two specific addresses
        "listen_udp = [\"192.168.1.2:53\", \"192.168.1.3:53\"]",
        // UDP and TCP are separate protocols
        "listen_udp = [\"0.0.0.0:53\"]\nlisten_tcp = [\"192.168.1.2:53\"]",
    ] {
        Config::from_toml_str(&listen(extra)).unwrap_or_else(|x| panic!("{extra}: {x:?}"));
    }
}

#[test]
fn listen_overlap_tcp_family_shares_protocol() {
    let t = format!(
        "{MINIMAL}\n[tls]\ncert = \"/c\"\nkey = \"/k\"\n[server]\nlisten_dot = [\"0.0.0.0:443\"]\nlisten_doh = [\"0.0.0.0:443\"]\n"
    );
    let e = errs(&t);
    assert!(
        e.iter().any(|(p, m)| p == "server.listen_doh[0]"
            && m.contains("listen_dot[0]")
            && m.contains("TCP")),
        "{e:?}"
    );
    has_path(
        &listen("listen_tcp = [\"0.0.0.0:53\", \"10.0.0.2:53\"]"),
        "server.listen_tcp[1]",
    );
}

#[test]
fn es_auth_rules() {
    let base = format!("{MINIMAL}\n[export.elasticsearch]\nurl = \"https://es:9200\"\n");
    has_path(&base, "export.elasticsearch");
    has_path(
        &format!("{base}api_key_file = \"/k\"\nusername = \"u\"\npassword_file = \"/p\"\n"),
        "export.elasticsearch",
    );
    has_path(
        &format!("{base}username = \"u\"\n"),
        "export.elasticsearch.password_file",
    );
    has_path(
        &format!("{base}password_file = \"/p\"\n"),
        "export.elasticsearch.username",
    );
    let ok = format!("{base}username = \"u\"\npassword_file = \"/p\"\n");
    assert!(matches!(
        Config::from_toml_str(&ok)
            .unwrap()
            .export
            .elasticsearch
            .unwrap()
            .auth,
        EsAuth::Basic { .. }
    ));
}

#[test]
fn es_batch_size_is_capped() {
    let base = format!(
        "{MINIMAL}\n[export.elasticsearch]\nurl = \"https://es:9200\"\napi_key_file = \"/k\"\n"
    );
    has_path(
        &format!("{base}batch_size = 10001\n"),
        "export.elasticsearch.batch_size",
    );
    let ok = Config::from_toml_str(&format!("{base}batch_size = 10000\n")).unwrap();
    assert_eq!(ok.export.elasticsearch.unwrap().batch_size, 10_000);
}

#[test]
fn bad_values_rejected_with_paths() {
    has_path(
        &format!("{MINIMAL}\n[server]\nallow_clients = [\"10.0.0.0/33\"]\n"),
        "server.allow_clients[0]",
    );
    has_path(
        &format!("{MINIMAL}\n[server]\nlisten_udp = [\"nope\"]\n"),
        "server.listen_udp[0]",
    );
    has_path(
        &format!("{MINIMAL}\n[cache]\nstale_window = \"soon\"\n"),
        "cache.stale_window",
    );
    has_path(
        &format!("{MINIMAL}\n[blocking]\nrefresh = \"0s\"\n"),
        "blocking.refresh",
    );
    has_path(
        &format!("{MINIMAL}\n[blocking]\nresponse = \"refused\"\n"),
        "blocking.response",
    );
    has_path(
        &format!("{MINIMAL}\n[blocking]\nlists = [\"ftp://x/y\"]\n"),
        "blocking.lists[0]",
    );
    has_path(
        &format!("{MINIMAL}\n[cache]\nmin_ttl = 100\nmax_ttl = 10\n"),
        "cache.min_ttl",
    );
    has_path(
        &format!("{MINIMAL}\n[clients.names]\n\"nope\" = \"x\"\n"),
        "clients.names.nope",
    );
    has_path(
        &format!(
            "{MINIMAL}\n[export.influxdb]\nurl = \"not a url\"\norg=\"o\"\nbucket=\"b\"\ntoken_file=\"/t\"\n"
        ),
        "export.influxdb.url",
    );
}

#[test]
fn bad_upstreams() {
    let bad = |server: &str, path: &str| {
        has_path(
            &format!("[upstreams.default]\nservers = [{server}]\n"),
            path,
        );
    };
    bad(
        "{ url = \"tls://dns.example\" }",
        "upstreams.default.servers[0].ips",
    );
    bad(
        "{ url = \"https://dns.example/q\" }",
        "upstreams.default.servers[0].ips",
    );
    bad(
        "{ url = \"udp://10.1.1.1\", ips = [\"1.1.1.1\"] }",
        "upstreams.default.servers[0].ips",
    );
    bad(
        "{ url = \"udp://dns.example\" }",
        "upstreams.default.servers[0].url",
    );
    bad("{ url = \"ftp://x\" }", "upstreams.default.servers[0].url");
    bad(
        "{ url = \"tls://h/path\", ips = [\"1.1.1.1\"] }",
        "upstreams.default.servers[0].url",
    );
    bad(
        "{ url = \"tls://h\", ips = [\"nope\"] }",
        "upstreams.default.servers[0].ips[0]",
    );
}

fn record(name: &str, kind: &str, value: &str) -> String {
    format!(
        "{MINIMAL}\n[[local.records]]\nname = \"{name}\"\ntype = \"{kind}\"\nvalue = \"{value}\"\n"
    )
}

#[test]
fn record_values_per_type() {
    for (k, v) in [
        ("A", "192.168.1.1"),
        ("AAAA", "fd00::1"),
        ("CNAME", "a.lan"),
        ("PTR", "a.lan"),
        ("TXT", "any text at all"),
        ("MX", "10 mail.lan"),
        ("SRV", "1 2 3 host.lan"),
    ] {
        Config::from_toml_str(&record("x.lan", k, v)).unwrap_or_else(|e| panic!("{k}: {e}"));
    }
    for (k, v) in [
        ("A", "::1"),
        ("A", "host"),
        ("AAAA", "1.2.3.4"),
        ("CNAME", "*.lan"),
        ("MX", "mail.lan"),
        ("MX", "x mail.lan"),
        ("SRV", "1 2 host.lan"),
        ("SRV", "1 2 70000 host.lan"),
    ] {
        has_path(&record("x.lan", k, v), "local.records[0].value");
    }
    has_path(&record("x.lan", "NS", "a.lan"), "local.records[0].type");
}

#[test]
fn name_wildcard_rules() {
    Config::from_toml_str(&record("*.dev.lan", "A", "1.1.1.1")).unwrap();
    for n in [
        "a.*.lan", "*", "*dev.lan", "**.lan", "foo*.lan", "*.", "a..b",
    ] {
        has_path(&record(n, "A", "1.1.1.1"), "local.records[0].name");
    }
    has_path(
        &format!("{MINIMAL}\n[blocking]\ndeny = [\"a.*.b\"]\n"),
        "blocking.deny[0]",
    );
    has_path(
        &format!("{MINIMAL}\n[[forward]]\nname = \"x.*\"\ngroup = \"default\"\n"),
        "forward[0].name",
    );
}

#[test]
fn names_are_stored_in_ascii_idna_form() {
    let c = Config::from_toml_str(&format!(
        "{MINIMAL}\n\
         [[forward]]\nname = \"BÜCHER.lan.\"\ngroup = \"default\"\n\
         [local]\nprivate_zones = [\"bücher.lan\"]\n\
         [local.hosts]\n\"Ünter.lan\" = \"192.168.1.10\"\n\
         [local.zone.\"Zöne.lan\"]\n\"*.Gerät\" = {{ A = \"192.168.1.11\" }}\n\
         [[local.records]]\nname = \"bücher.lan\"\ntype = \"CNAME\"\nvalue = \"Bücher.example.\"\n\
         [blocking]\ndeny = [\"*.bücher.example\"]\nallow = [\"erlaubt.example\"]\n"
    ))
    .unwrap();
    assert_eq!(c.forward[0].name, "xn--bcher-kva.lan");
    assert_eq!(c.local.private_zones, ["xn--bcher-kva.lan"]);
    assert_eq!(
        hz_recs(&c, "xn--bcher-kva.lan")[0].data,
        RecordData::Cname("xn--bcher-kva.example".into())
    );
    assert_eq!(
        hz_recs(&c, "xn--nter-zra.lan")[0].data,
        RecordData::A("192.168.1.10".parse().unwrap())
    );
    assert_eq!(hz_recs(&c, "*.xn--gert-noa.xn--zne-sna.lan").len(), 1);
    assert_eq!(c.blocking.deny, ["*.xn--bcher-kva.example"]);
    assert_eq!(c.blocking.allow, ["erlaubt.example"]);
}

#[test]
fn invalid_idna_name_reported_at_its_key() {
    let bad = "\u{FFFD}";
    let e = errs(&record(&format!("{bad}.lan"), "A", "1.1.1.1"));
    assert!(
        e.iter()
            .any(|(p, m)| p == "local.records[0].name" && m.contains("IDNA")),
        "{e:?}"
    );
    has_path(
        &format!("{MINIMAL}\n[blocking]\ndeny = [\"*.{bad}.example\"]\n"),
        "blocking.deny[0]",
    );
    has_path(
        &record("a.lan", "CNAME", &format!("{bad}.example")),
        "local.records[0].value",
    );
}

#[test]
fn multiple_errors_reported_together() {
    let t = r#"
[server]
listen_dot = ["0.0.0.0:853"]
allow_clients = ["bad"]
[[forward]]
name = "a.lan"
group = "missing"
[[local.records]]
name = "x.lan"
type = "A"
value = "nope"
"#;
    let e = Config::from_toml_str(t).unwrap_err();
    let paths: Vec<&str> = e.iter().map(|e| e.path.as_str()).collect();
    for want in [
        "server.listen_dot",
        "server.allow_clients[0]",
        "upstreams.default",
        "forward[0].group",
        "local.records[0].value",
    ] {
        assert!(paths.contains(&want), "missing {want} in {paths:?}");
    }
    let shown = e.to_string();
    assert_eq!(shown.lines().count(), e.0.len());
    assert!(shown.contains("forward[0].group: "));
}

#[test]
fn unknown_keys_and_bad_toml_rejected() {
    assert!(Config::from_toml_str(&format!("{MINIMAL}\n[cache]\ncapacty = 5\n")).is_err());
    assert!(Config::from_toml_str("bogus = 1").is_err());
    assert!(Config::from_toml_str("[[[").is_err());
}

#[test]
fn load_reports_missing_file() {
    let e = Config::load(Path::new("/nonexistent/burrow.toml")).unwrap_err();
    assert!(e.to_string().contains("cannot read"));
}

fn local_toml(entries: &str) -> String {
    format!("{MINIMAL}\n{entries}")
}

#[test]
fn local_value_string_and_list() {
    let c = Config::from_toml_str(&local_toml(
        r#"[[local.records]]
name = "a.lan"
type = "A"
value = "10.0.0.1"
[[local.records]]
name = "b.lan"
type = "A"
value = ["10.0.0.2", "10.0.0.3"]
ttl = 60
ptr = false
"#,
    ))
    .unwrap();
    let r = &c.local.records;
    assert_eq!(r.len(), 3);
    assert_eq!(r[0].name, "a.lan");
    assert_eq!(r[1].data, RecordData::A("10.0.0.2".parse().unwrap()));
    assert_eq!(r[2].data, RecordData::A("10.0.0.3".parse().unwrap()));
    assert!(r[1..].iter().all(|x| x.ttl == Some(60) && !x.ptr));
}

#[test]
fn local_private_zones_normalised() {
    let c = Config::from_toml_str(&local_toml(
        "[local]\nprivate_zones = [\"Corp.Internal.\", \"lab\"]\n",
    ))
    .unwrap();
    assert_eq!(c.local.private_zones, ["corp.internal", "lab"]);
    let c = Config::from_toml_str(&local_toml("[local]\nprivate_zones = []\n")).unwrap();
    assert!(c.local.private_zones.is_empty());
}

#[test]
fn local_private_zones_invalid_rejected() {
    has_path(
        &local_toml("[local]\nprivate_zones = [\"lan\", \".\"]\n"),
        "local.private_zones[1]",
    );
    has_path(
        &local_toml("[local]\nprivate_zones = [\"*.lan\"]\n"),
        "local.private_zones[0]",
    );
}

#[test]
fn local_value_empty_list_rejected() {
    has_path(
        &local_toml("[[local.records]]\nname = \"a.lan\"\ntype = \"A\"\nvalue = []\n"),
        "local.records[0].value",
    );
}

#[test]
fn local_value_bad_element_has_index() {
    let t = local_toml(
        r#"[[local.records]]
name = "ok.lan"
type = "A"
value = "10.0.0.1"
[[local.records]]
name = "a.lan"
type = "A"
value = "10.0.0.1"
[[local.records]]
name = "b.lan"
type = "A"
value = ["10.0.0.1", "nope"]
"#,
    );
    has_path(&t, "local.records[2].value[1]");
}

#[test]
fn local_cname_exclusive() {
    let rec = |n: &str, k: &str, v: &str| {
        format!("[[local.records]]\nname = \"{n}\"\ntype = \"{k}\"\nvalue = {v}\n")
    };
    // CNAME + A, either order, case-insensitive name
    has_path(
        &local_toml(&(rec("x.lan", "CNAME", "\"y.lan\"") + &rec("X.lan", "A", "\"1.1.1.1\""))),
        "local.records[1].name",
    );
    has_path(
        &local_toml(&(rec("x.lan", "A", "\"1.1.1.1\"") + &rec("x.lan", "CNAME", "\"y.lan\""))),
        "local.records[1].name",
    );
    // two CNAME entries
    has_path(
        &local_toml(&(rec("x.lan", "CNAME", "\"y.lan\"") + &rec("x.lan", "CNAME", "\"z.lan\""))),
        "local.records[1].name",
    );
    // identical CNAME entries merge; a different target does not
    let dup = Config::from_toml_str(&local_toml(
        &(rec("x.lan", "CNAME", "\"y.lan\"") + &rec("X.lan", "CNAME", "\"Y.lan.\"")),
    ))
    .unwrap();
    assert_eq!(dup.local.records.len(), 1);
    // identical duplicate followed by an A is still rejected
    has_path(
        &local_toml(
            &(rec("x.lan", "CNAME", "\"y.lan\"")
                + &rec("x.lan", "CNAME", "\"y.lan\"")
                + &rec("x.lan", "A", "\"1.1.1.1\"")),
        ),
        "local.records[2].name",
    );
    // CNAME with two values
    has_path(
        &local_toml(&rec("x.lan", "CNAME", "[\"y.lan\", \"z.lan\"]")),
        "local.records[0].value",
    );
    // wildcard pattern
    has_path(
        &local_toml(&(rec("*.x.lan", "CNAME", "\"y.lan\"") + &rec("*.x.lan", "A", "\"1.1.1.1\""))),
        "local.records[1].name",
    );
    // different names are fine
    Config::from_toml_str(&local_toml(
        &(rec("x.lan", "CNAME", "\"y.lan\"") + &rec("*.x.lan", "A", "\"1.1.1.1\"")),
    ))
    .unwrap();
}

fn udp(server: &str) -> String {
    format!("[upstreams.default]\nservers = [{server}]\n")
}

#[test]
fn plaintext_private_addresses_accepted() {
    for ip in [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "[::1]",
        "[fd12::1]",
        "[fc00::1]",
        "[fe80::1]",
    ] {
        Config::from_toml_str(&udp(&format!("{{ url = \"udp://{ip}\" }}")))
            .unwrap_or_else(|e| panic!("{ip}: {e}"));
    }
}

#[test]
fn plaintext_upstream_localhost_is_loopback() {
    for (url, want) in [
        ("udp://localhost", "127.0.0.1:53"),
        ("udp://LOCALHOST.", "127.0.0.1:53"),
        ("udp://localhost:5353", "127.0.0.1:5353"),
        ("udp://localhost.:5353", "127.0.0.1:5353"),
    ] {
        let c = Config::from_toml_str(&udp(&format!("{{ url = \"{url}\" }}")))
            .unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(
            c.upstreams["default"].servers[0].url,
            UpstreamUrl::Udp(want.parse().unwrap()),
            "{url}"
        );
        assert!(c.plaintext_warnings().is_empty(), "{url}");
    }
    has_path(
        &udp("{ url = \"udp://localhost:notaport\" }"),
        "upstreams.default.servers[0].url",
    );
}

#[test]
fn plaintext_public_addresses_rejected_with_path() {
    for ip in [
        "9.9.9.9",
        "172.32.0.1",
        "192.169.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "[2606:4700::1111]",
        "[fe00::1]",
    ] {
        let toml = udp(&format!("{{ url = \"udp://{ip}\" }}"));
        has_path(&toml, "upstreams.default.servers[0].url");
        let e = errs(&toml);
        assert!(
            e.iter().any(|(_, m)| m.contains("allow_plaintext")),
            "{e:?}"
        );
    }
}

#[test]
fn plaintext_public_allowed_with_flag_and_warned() {
    let c = Config::from_toml_str(&udp(
        "{ url = \"udp://9.9.9.9\", allow_plaintext = true }, { url = \"udp://10.0.0.1\", allow_plaintext = true }",
    ))
    .unwrap();
    let w = c.plaintext_warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("9.9.9.9") && w[0].contains("default"));
    assert!(
        Config::from_toml_str(&udp("{ url = \"udp://10.0.0.1\" }"))
            .unwrap()
            .plaintext_warnings()
            .is_empty()
    );
}

#[test]
fn plaintext_flag_on_tls_or_https_is_error() {
    for url in ["tls://dns.example", "https://dns.example/q"] {
        has_path(
            &udp(&format!(
                "{{ url = \"{url}\", ips = [\"1.1.1.1\"], allow_plaintext = true }}"
            )),
            "upstreams.default.servers[0].allow_plaintext",
        );
    }
}

#[test]
fn plaintext_example_config_passes() {
    let c = Config::from_toml_str(include_str!("../../../deploy/config.example.toml")).unwrap();
    assert!(c.plaintext_warnings().is_empty());
}

fn lists(l: &str) -> String {
    format!("{MINIMAL}\n[blocking]\nlists = [{l}]\n")
}

#[test]
fn plaintext_lists_string_and_table_forms() {
    let c = Config::from_toml_str(&lists(
        "\"https://example.org/h.txt\", { url = \"https://example.org/i.txt\" }, \"/etc/l.txt\", \"http://192.168.1.5/h.txt\", \"http://[fd00::1]/h.txt\", { url = \"http://10.0.0.2/h.txt\" }",
    ))
    .unwrap();
    assert_eq!(c.blocking.lists.len(), 6);
    assert!(c.plaintext_warnings().is_empty());
}

#[test]
fn plaintext_lists_public_http_rejected_with_path() {
    for l in [
        "\"http://example.org/h.txt\"",
        "\"http://8.8.8.8/h.txt\"",
        "{ url = \"http://example.org/h.txt\" }",
    ] {
        let toml = lists(l);
        has_path(&toml, "blocking.lists[0]");
        assert!(
            errs(&toml)
                .iter()
                .any(|(_, m)| m.contains("allow_plaintext"))
        );
    }
}

#[test]
fn plaintext_lists_flag_allows_and_is_warned() {
    let c = Config::from_toml_str(&lists(
        "{ url = \"http://example.org/h.txt?token=secret\", allow_plaintext = true }",
    ))
    .unwrap();
    let w = c.plaintext_warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("http://example.org/h.txt?…"), "{w:?}");
    assert!(!w[0].contains("secret"), "{w:?}");
}

#[test]
fn plaintext_lists_flag_on_https_or_path_is_error() {
    has_path(
        &lists("{ url = \"https://example.org/h.txt\", allow_plaintext = true }"),
        "blocking.lists[0]",
    );
    has_path(
        &lists("{ url = \"/etc/l.txt\", allow_plaintext = true }"),
        "blocking.lists[0]",
    );
}

#[test]
fn list_url_userinfo_is_error_but_query_token_allowed() {
    for l in [
        "\"https://user@example.org/h.txt\"",
        "\"https://user:pass@example.org/h.txt\"",
        "{ url = \"https://user:pass@example.org/h.txt\" }",
        "{ url = \"http://user:pass@10.0.0.2/h.txt\" }",
    ] {
        let t = lists(l);
        has_path(&t, "blocking.lists[0]");
        assert!(
            errs(&t).iter().any(|(_, m)| m.contains("query token")),
            "{l}: {:?}",
            errs(&t)
        );
    }
    Config::from_toml_str(&lists("\"https://example.org/h.txt?token=abc\"")).unwrap();
}

fn es(extra: &str) -> String {
    format!("{MINIMAL}\n[export.elasticsearch]\n{extra}\napi_key_file = \"/k\"\n")
}

fn influx(url: &str, extra: &str) -> String {
    format!(
        "{MINIMAL}\n[export.influxdb]\nurl = \"{url}\"\norg = \"o\"\nbucket = \"b\"\ntoken_file = \"/t\"\n{extra}\n"
    )
}

#[test]
fn plaintext_exporters_rejected_for_public_and_named_hosts() {
    for url in ["http://es.example.com:9200", "http://es.lan:9200"] {
        let t = es(&format!("url = \"{url}\""));
        has_path(&t, "export.elasticsearch.url");
        assert!(
            errs(&t).iter().any(|(_, m)| m.contains("allow_plaintext")),
            "{url}: {:?}",
            errs(&t)
        );
    }
    let t = influx("http://influx.example.com:8086", "");
    has_path(&t, "export.influxdb.url");
    assert!(
        errs(&t).iter().any(|(_, m)| m.contains("allow_plaintext")),
        "{:?}",
        errs(&t)
    );
}

#[test]
fn plaintext_exporters_private_ip_allowed_without_flag() {
    for url in [
        "http://192.168.1.5:9200",
        "http://172.16.4.4:9200",
        "http://127.0.0.1:9200",
        "http://[::1]:9200",
        "http://[fd00::5]:9200",
        "http://[fe80::5]:9200",
    ] {
        let c = Config::from_toml_str(&es(&format!("url = \"{url}\"")))
            .unwrap_or_else(|e| panic!("{url}: {e}"));
        assert!(c.plaintext_warnings().is_empty(), "{url}");
    }
}

#[test]
fn plaintext_exporters_localhost_and_cgnat_allowed() {
    for url in [
        "http://localhost:9200",
        "http://LOCALHOST:9200",
        "http://localhost.:9200",
        "http://100.64.1.2:9200",
        "http://100.127.255.255:9200",
    ] {
        let c = Config::from_toml_str(&es(&format!("url = \"{url}\"")))
            .unwrap_or_else(|e| panic!("{url}: {e}"));
        assert!(c.plaintext_warnings().is_empty(), "{url}");
    }
    for url in ["http://100.63.255.255:9200", "http://100.128.0.1:9200"] {
        has_path(&es(&format!("url = \"{url}\"")), "export.elasticsearch.url");
    }
}

#[test]
fn plaintext_lists_localhost_and_cgnat_allowed() {
    for l in [
        "\"http://localhost/h.txt\"",
        "\"http://LOCALHOST./h.txt\"",
        "\"http://100.64.1.2/h.txt\"",
    ] {
        Config::from_toml_str(&lists(l)).unwrap_or_else(|e| panic!("{l}: {e}"));
    }
    for l in [
        "\"http://100.63.255.255/h.txt\"",
        "\"http://100.128.0.1/h.txt\"",
    ] {
        has_path(&lists(l), "blocking.lists[0]");
    }
}

#[test]
fn plaintext_named_host_error_wording_and_no_credentials() {
    let t = influx("http://influx.lan:8086", "");
    let e = errs(&t);
    let (_, m) = e
        .iter()
        .find(|(p, _)| p == "export.influxdb.url")
        .unwrap_or_else(|| panic!("no url error in {e:?}"));
    assert_eq!(
        m,
        "`http://influx.lan:8086/` is plaintext and its host is not a private IP literal; \
         use https://, a private IP, or set `allow_plaintext = true`"
    );

    for t in [
        es("url = \"http://es.example.com:9200/x?token=hunter2\""),
        lists("\"http://example.org/h.txt?token=hunter2\""),
    ] {
        let all = format!("{:?}", errs(&t));
        assert!(!all.contains("hunter2"), "{all}");
        assert!(all.contains("?…"), "{all}");
    }

    let all = format!(
        "{:?}",
        errs(&lists("\"https://alice:s3cret@example.org/h.txt\""))
    );
    assert!(!all.contains("s3cret") && !all.contains("alice"), "{all}");
    assert!(all.contains("https://example.org/h.txt"), "{all}");
}

#[test]
fn plaintext_exporters_flag_allows_and_warns_redacted() {
    // Userinfo is a `check` error (exporter_url_userinfo_is_rejected_…), so
    // only the query can carry a secret here.
    let t = es("url = \"http://es.example.com:9200/x?token=hunter2\"\nallow_plaintext = true");
    let c = Config::from_toml_str(&t).unwrap();
    let w = c.plaintext_warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].contains("http://es.example.com:9200/x?…"), "{w:?}");
    assert!(!w[0].contains("hunter2"), "{w:?}");

    let c = Config::from_toml_str(&influx(
        "http://influx.example.com:8086/write?db=dns",
        "allow_plaintext = true",
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let w = c.plaintext_warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(
        w[0].contains("http://influx.example.com:8086/write?…"),
        "{w:?}"
    );
}

#[test]
fn plaintext_exporters_flag_on_https_is_error() {
    for (t, path) in [
        (
            es("url = \"https://es.lan:9200\"\nallow_plaintext = true"),
            "export.elasticsearch.allow_plaintext",
        ),
        (
            influx("https://influx.example.com:8086", "allow_plaintext = true"),
            "export.influxdb.allow_plaintext",
        ),
    ] {
        has_path(&t, path);
    }
}

fn stale_window(s: &str) -> Result<Duration, String> {
    Config::from_toml_str(&format!("{MINIMAL}\n[cache]\nstale_window = \"{s}\"\n"))
        .map(|c| c.cache.stale_window)
        .map_err(|e| e.to_string())
}

#[test]
fn duration_grammar_accepts_terms_and_rejects_the_rest() {
    assert_eq!(stale_window("1h30m").unwrap(), Duration::from_secs(5_400));
    assert_eq!(stale_window("250ms").unwrap(), Duration::from_millis(250));
    assert_eq!(stale_window("1d").unwrap(), Duration::from_secs(86_400));
    assert_eq!(stale_window("2m30s").unwrap(), Duration::from_secs(150));
    for bad in [
        "",
        "10",
        "1.5s",
        "2 weeks",
        "1y",
        "5 s",
        "1h30",
        "s",
        "-1s",
        "99999999999999999999d",
    ] {
        let e = stale_window(bad).unwrap_err();
        assert!(
            e.contains("ms, s, m, h") && e.contains("1h30m"),
            "{bad}: {e}"
        );
    }
}

// ---- hosts shorthand and zone blocks ----

fn hz(extra: &str) -> Config {
    Config::from_toml_str(&format!("{MINIMAL}\n{extra}")).unwrap()
}

fn hz_recs(c: &Config, name: &str) -> Vec<LocalRecord> {
    c.local
        .records
        .iter()
        .filter(|r| r.name == name)
        .cloned()
        .collect()
}

#[test]
fn hosts_zone_hosts_v4_v6_and_list() {
    let c = hz(r#"[local.hosts]
"nas.lan" = "192.168.1.10"
"v6.lan" = "fd00::10"
"multi.lan" = ["192.168.1.11", "fd00::11", "192.168.1.12"]
"*.apps.lan" = "192.168.1.20"
"#);
    assert_eq!(
        hz_recs(&c, "nas.lan")[0].data,
        RecordData::A("192.168.1.10".parse().unwrap())
    );
    assert_eq!(
        hz_recs(&c, "v6.lan")[0].data,
        RecordData::Aaaa("fd00::10".parse().unwrap())
    );
    let m: Vec<_> = hz_recs(&c, "multi.lan")
        .into_iter()
        .map(|r| r.data)
        .collect();
    assert_eq!(
        m,
        [
            RecordData::A("192.168.1.11".parse().unwrap()),
            RecordData::Aaaa("fd00::11".parse().unwrap()),
            RecordData::A("192.168.1.12".parse().unwrap()),
        ]
    );
    assert_eq!(hz_recs(&c, "*.apps.lan").len(), 1);
}

#[test]
fn hosts_zone_hosts_ptr_and_default_ttl() {
    let c = hz("[local.hosts]\n\"nas.lan\" = \"192.168.1.10\"\n");
    let r = &hz_recs(&c, "nas.lan")[0];
    // PTR on, no per-record TTL: the TTL is `local.default_ttl`.
    assert!(r.ptr);
    assert_eq!(r.ttl, None);
    assert_eq!(c.local.default_ttl, 300);
}

#[test]
fn hosts_zone_hosts_bad_ip_path() {
    has_path(
        &format!("{MINIMAL}\n[local.hosts]\n\"nas.lan\" = \"not-an-ip\"\n"),
        "local.hosts.\"nas.lan\"",
    );
    has_path(
        &format!("{MINIMAL}\n[local.hosts]\n\"nas.lan\" = [\"192.168.1.1\", \"x\"]\n"),
        "local.hosts.\"nas.lan\"[1]",
    );
    has_path(
        &format!("{MINIMAL}\n[local.hosts]\n\"bad name.lan\" = \"192.168.1.1\"\n"),
        "local.hosts.\"bad name.lan\"",
    );
}

#[test]
fn hosts_zone_zone_relative_apex_and_wildcard() {
    let c = hz(r#"[local.zone."Lab.lan"]
web = { A = "192.168.1.30" }
"*.dev" = { A = "192.168.1.31" }
"@" = { A = "192.168.1.32" }
"#);
    assert_eq!(hz_recs(&c, "web.lab.lan").len(), 1);
    assert_eq!(hz_recs(&c, "*.dev.lab.lan").len(), 1);
    assert_eq!(hz_recs(&c, "lab.lan").len(), 1);
}

#[test]
fn hosts_zone_zone_each_value_type() {
    let c = hz(r#"[local.zone."lab.lan"]
a = { A = "192.168.1.1" }
v6 = { AAAA = ["fd00::1", "fd00::2"] }
alias = { CNAME = "a.lab.lan" }
t = { TXT = "v=1" }
m = { MX = "10 mail.example.com" }
s = { SRV = "1 2 8080 a.lab.lan" }
p = { PTR = "host.lab.lan" }
"#);
    let d = |n: &str| {
        hz_recs(&c, n)
            .into_iter()
            .map(|r| r.data)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        d("a.lab.lan"),
        [RecordData::A("192.168.1.1".parse().unwrap())]
    );
    assert_eq!(d("v6.lab.lan").len(), 2);
    assert_eq!(d("alias.lab.lan"), [RecordData::Cname("a.lab.lan".into())]);
    assert_eq!(d("t.lab.lan"), [RecordData::Txt("v=1".into())]);
    assert_eq!(
        d("m.lab.lan"),
        [RecordData::Mx {
            preference: 10,
            exchange: "mail.example.com".into()
        }]
    );
    assert_eq!(
        d("s.lab.lan"),
        [RecordData::Srv {
            priority: 1,
            weight: 2,
            port: 8080,
            target: "a.lab.lan".into()
        }]
    );
    assert_eq!(d("p.lab.lan"), [RecordData::Ptr("host.lab.lan".into())]);
}

#[test]
fn hosts_zone_zone_ttl_and_ptr_false() {
    let c = hz(r#"[local.zone."lab.lan"]
web = { A = "192.168.1.30", TXT = "v=1", ttl = 60, ptr = false }
plain = { A = "192.168.1.31" }
"#);
    for r in hz_recs(&c, "web.lab.lan") {
        assert_eq!(r.ttl, Some(60));
        assert!(!r.ptr);
    }
    assert_eq!(hz_recs(&c, "web.lab.lan").len(), 2);
    let p = &hz_recs(&c, "plain.lab.lan")[0];
    assert_eq!((p.ttl, p.ptr), (None, true));
}

#[test]
fn hosts_zone_mixed_forms_are_an_error() {
    // PRD § Local Records, one record set, three forms: a name takes its
    // records from one form only.
    let e = errs(&format!(
        r#"{MINIMAL}
[[local.records]]
name = "web.lab.lan"
type = "A"
value = "192.168.1.1"
[local.hosts]
"web.lab.lan" = ["192.168.1.2", "fd00::2"]
[local.zone."lab.lan"]
web = {{ A = "192.168.1.3", TXT = "x" }}
"#
    ));
    let paths: Vec<_> = e.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        paths,
        ["local.hosts.\"web.lab.lan\"", "local.zone.\"lab.lan\".web"],
        "{e:?}"
    );
}

#[test]
fn hosts_zone_cname_conflict_across_forms() {
    let t = format!(
        "{MINIMAL}\n[local.hosts]\n\"web.lab.lan\" = \"192.168.1.2\"\n\
         [local.zone.\"lab.lan\"]\nweb = {{ CNAME = \"other.lab.lan\" }}\n"
    );
    has_path(&t, "local.zone.\"lab.lan\".web");
    let t = format!(
        "{MINIMAL}\n[[local.records]]\nname = \"web.lab.lan\"\ntype = \"CNAME\"\nvalue = \"o.lab.lan\"\n\
         [local.zone.\"lab.lan\"]\nweb = {{ TXT = \"x\" }}\n"
    );
    has_path(&t, "local.zone.\"lab.lan\".web");
    // Several values for a zone CNAME are rejected at the type key.
    let t = format!(
        "{MINIMAL}\n[local.zone.\"lab.lan\"]\nweb = {{ CNAME = [\"a.lab.lan\", \"b.lab.lan\"] }}\n"
    );
    has_path(&t, "local.zone.\"lab.lan\".web.CNAME");
}

#[test]
fn hosts_zone_dotless_target_warns() {
    let text = format!(
        "{MINIMAL}\n[local.zone.\"lab.lan\"]\nweb = {{ CNAME = \"nas\" }}\n\
         mail = {{ MX = \"10 mx\" }}\nok = {{ CNAME = \"nas.lab.lan\" }}\n"
    );
    let (c, w) = crate::validate::build_with_warnings(&text).unwrap();
    assert_eq!(hz_recs(&c, "web.lab.lan").len(), 1);
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(
        w.iter()
            .any(|m| m.path == "local.zone.\"lab.lan\".web.CNAME")
    );
    assert!(w.iter().any(|m| m.path == "local.zone.\"lab.lan\".mail.MX"));
    // `[[local.records]]` targets never warn.
    let (_, w) = crate::validate::build_with_warnings(&record("x.lan", "CNAME", "y")).unwrap();
    assert!(w.is_empty());
}

#[test]
fn hosts_zone_zone_errors_have_paths() {
    has_path(
        &format!("{MINIMAL}\n[local.zone.\"lab.lan\"]\nweb = {{ NS = \"a.lab.lan\" }}\n"),
        "local.zone.\"lab.lan\".web.NS",
    );
    has_path(
        &format!("{MINIMAL}\n[local.zone.\"lab.lan\"]\nweb = {{ A = \"nope\" }}\n"),
        "local.zone.\"lab.lan\".web.A",
    );
    has_path(
        &format!(
            "{MINIMAL}\n[local.zone.\"lab.lan\"]\nweb = {{ A = [\"192.168.1.1\", \"nope\"] }}\n"
        ),
        "local.zone.\"lab.lan\".web.A[1]",
    );
    has_path(
        &format!(
            "{MINIMAL}\n[local.zone.\"lab.lan\"]\nweb = {{ A = \"192.168.1.1\", ttl = -1 }}\n"
        ),
        "local.zone.\"lab.lan\".web.ttl",
    );
    has_path(
        &format!("{MINIMAL}\n[local.zone.\"bad zone\"]\nweb = {{ A = \"192.168.1.1\" }}\n"),
        "local.zone.\"bad zone\"",
    );
}

#[test]
fn blocking_list_names_must_be_unique_by_display() {
    // Two lists that differ only in their query display the same, so `check` must reject them and
    // point at both entries, suggesting a `name`.
    let t = lists(
        "\"https://example.org/list.php?type=ads\", \"https://example.org/list.php?type=malware\"",
    );
    let e = errs(&t);
    let (path, message) = e
        .iter()
        .find(|(p, _)| p == "blocking.lists[1]")
        .unwrap_or_else(|| panic!("no error at blocking.lists[1] in {e:?}"));
    assert_eq!(path, "blocking.lists[1]");
    assert!(message.contains("blocking.lists[0]"), "{message}");
    assert!(
        message.contains("https://example.org/list.php?…"),
        "{message}"
    );
    assert!(message.contains("name"), "{message}");

    // The same list twice is a duplicate too.
    let e = errs(&lists(
        "\"https://example.org/a.txt\", \"https://example.org/a.txt\"",
    ));
    assert!(
        e.iter()
            .any(|(p, m)| p == "blocking.lists[1]" && m.contains("blocking.lists[0]")),
        "{e:?}"
    );

    // Distinct paths are fine, and so are two tables with distinct names.
    Config::from_toml_str(&lists(
        "\"https://example.org/a.txt\", \"https://example.org/b.txt\"",
    ))
    .unwrap();
    Config::from_toml_str(&lists(
        "{ url = \"https://example.org/list.php?type=ads\", name = \"ads\" }, \
         { url = \"https://example.org/list.php?type=malware\", name = \"malware\" }",
    ))
    .unwrap();
}

#[test]
fn blocking_list_name_rule() {
    // Trimmed, non-empty, at most 64 characters and no control characters.
    for (name, want) in [
        ("\"ads\"", "ads"),
        ("\"  ads  \"", "ads"),
        ("\"a\"", "a"),
        ("\"Ünïcode list\"", "Ünïcode list"),
    ] {
        let c = Config::from_toml_str(&lists(&format!(
            "{{ url = \"https://example.org/a.txt\", name = {name} }}"
        )))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(c.blocking.lists[0].name(), Some(want), "{name}");
        assert_eq!(c.blocking.lists[0].display_name(), want, "{name}");
    }
    let long = "x".repeat(65);
    for (name, why) in [
        ("\"\"".to_string(), "empty"),
        ("\"   \"".to_string(), "blank"),
        ("\"a\\tb\"".to_string(), "control"),
        (format!("\"{long}\""), "too long"),
    ] {
        let t = lists(&format!(
            "{{ url = \"https://example.org/a.txt\", name = {name} }}"
        ));
        let e = errs(&t);
        assert!(
            e.iter().any(|(p, _)| p == "blocking.lists[0].name"),
            "{why}: {e:?}"
        );
    }
}

#[test]
fn localhost_accepts_exactly_one_trailing_dot() {
    for url in [
        "udp://localhost",
        "udp://LOCALHOST",
        "udp://localhost.",
        "udp://LocalHost.",
    ] {
        Config::from_toml_str(&udp(&format!("{{ url = \"{url}\" }}")))
            .unwrap_or_else(|e| panic!("{url}: {e}"));
    }
    for url in [
        "udp://localhost..",
        "udp://localhost..:53",
        "udp://LOCALHOST...",
    ] {
        has_path(
            &udp(&format!("{{ url = \"{url}\" }}")),
            "upstreams.default.servers[0].url",
        );
    }
    // The plaintext rule reads a list URL's host the same way.
    Config::from_toml_str(&lists("\"http://localhost./h.txt\"")).unwrap();
    has_path(&lists("\"http://localhost../h.txt\""), "blocking.lists[0]");
}

#[test]
fn localhost_hint_in_the_udp_error() {
    let e = errs(&udp("{ url = \"udp://router.lan\" }"));
    let (_, m) = e
        .iter()
        .find(|(p, _)| p == "upstreams.default.servers[0].url")
        .unwrap_or_else(|| panic!("{e:?}"));
    assert!(m.contains("127.0.0.1"), "{m}");
}

#[test]
fn exporter_url_userinfo_is_rejected_without_echoing_it() {
    for t in [
        es("url = \"https://elastic:s3cret@es.lan:9200\""),
        es("url = \"https://elastic@es.lan:9200\""),
        influx("https://u:s3cret@10.0.0.9:8086", ""),
    ] {
        let e = errs(&t);
        let (_, m) = e
            .iter()
            .find(|(p, _)| p.ends_with(".url"))
            .unwrap_or_else(|| panic!("{e:?}"));
        assert!(m.contains("user name or password"), "{m}");
        assert!(!m.contains("s3cret") && !m.contains("elastic@"), "{m}");
    }
}

#[test]
fn list_source_carries_allow_plaintext() {
    let c = Config::from_toml_str(&lists(
        "{ url = \"http://lists.example.org/h.txt\", allow_plaintext = true }, \
         \"http://10.0.0.2/h.txt\", \"https://example.org/h.txt\"",
    ))
    .unwrap();
    let flags: Vec<bool> = c
        .blocking
        .lists
        .iter()
        .map(|l| l.allow_plaintext())
        .collect();
    assert_eq!(flags, [true, false, false]);
    assert!(!ListSource::url("https://x.example/a".parse().unwrap()).allow_plaintext());
    assert!(
        ListSource::url("http://x.example/a".parse().unwrap())
            .with_allow_plaintext(true)
            .allow_plaintext()
    );
}

#[test]
fn private_ip_is_the_narrow_prd_set() {
    // The plaintext allowance (lists, exporters, udp upstreams) and a
    // redirect chain's starting point use only the PRD's private set.
    for a in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
    ] {
        assert!(is_private_ip(a.parse().unwrap()), "{a}");
    }
    for a in [
        "8.8.8.8",
        "0.0.0.0",
        "0.1.2.3",
        "::",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b::808:808",
        "2001:db8::1",
    ] {
        assert!(!is_private_ip(a.parse().unwrap()), "{a}");
    }
}

#[test]
fn non_public_ip_covers_every_inward_redirect_form() {
    for a in [
        "10.0.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "192.168.1.1",
        "172.31.0.1",
        "0.0.0.0",
        "0.1.2.3",
        "::",
        "::1",
        "fd00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:0.0.0.0",
        "::ffff:100.64.0.1",
        "64:ff9b::7f00:1",
        "64:ff9b::a00:1",
        "64:ff9b::808:808",
    ] {
        assert!(is_non_public_ip(a.parse().unwrap()), "{a}");
    }
    for a in [
        "8.8.8.8",
        "1.1.1.1",
        "::ffff:8.8.8.8",
        "2606:4700::1111",
        "64:ff9c::1",
    ] {
        assert!(!is_non_public_ip(a.parse().unwrap()), "{a}");
    }
}

#[test]
fn mapped_private_literal_list_still_needs_the_flag() {
    // A mapped form is not the PRD's private set: no plaintext exemption.
    has_path(
        &lists("\"http://[::ffff:10.0.0.2]/h.txt\""),
        "blocking.lists[0]",
    );
    has_path(&lists("\"http://0.0.0.0/h.txt\""), "blocking.lists[0]");
    has_path(
        &lists("\"http://[64:ff9b::a00:2]/h.txt\""),
        "blocking.lists[0]",
    );
}

#[test]
fn non_public_ip_v6_zero_prefix_boundary() {
    // Of `::/96`, only the unspecified address and loopback `::1` (already
    // private) are refused; the deprecated IPv4-compatible forms are not in
    // the approved set.
    for a in ["::", "::1"] {
        assert!(is_non_public_ip(a.parse().unwrap()), "{a}");
    }
    for a in ["::2", "::7f00:1", "::a00:1", "::ffff:0:7f00:1", "::1:0:0:0"] {
        assert!(!is_non_public_ip(a.parse().unwrap()), "{a}");
    }
    // NAT64 stays refused as a whole prefix, up to its edges.
    for a in ["64:ff9b::", "64:ff9b::ffff:ffff"] {
        assert!(is_non_public_ip(a.parse().unwrap()), "{a}");
    }
    for a in ["64:ff9b::1:0:0", "64:ff9b:0:0:1::"] {
        assert!(!is_non_public_ip(a.parse().unwrap()), "{a}");
    }
}
