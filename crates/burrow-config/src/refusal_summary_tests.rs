//! `server.refusal_summary_capacity` (PRD § Listeners, Refusal logging).

use super::*;

const UPSTREAMS: &str = r#"
[upstreams.default]
servers = [{ url = "udp://10.9.9.9" }]
"#;

fn with_capacity(value: &str) -> String {
    format!("[server]\nrefusal_summary_capacity = {value}\n{UPSTREAMS}")
}

fn capacity_errors(value: &str) -> Vec<String> {
    Config::from_toml_str(&with_capacity(value))
        .expect_err("should be rejected")
        .0
        .into_iter()
        .filter(|e| e.path == "server.refusal_summary_capacity")
        .map(|e| e.message)
        .collect()
}

#[test]
fn defaults_to_4096() {
    let c = Config::from_toml_str(UPSTREAMS).unwrap();
    assert_eq!(c.server.refusal_summary_capacity, 4096);
}

#[test]
fn accepts_the_bounds_of_its_range() {
    for (value, expected) in [("1", 1), ("4096", 4096), ("65536", 65_536)] {
        let c = Config::from_toml_str(&with_capacity(value)).unwrap();
        assert_eq!(c.server.refusal_summary_capacity, expected, "{value}");
    }
}

#[test]
fn rejects_values_outside_its_range() {
    for value in ["0", "65537", "-1", "9223372036854775807"] {
        let e = capacity_errors(value);
        assert_eq!(e.len(), 1, "{value}: {e:?}");
        assert!(
            e[0].contains("out of range, expected 1 to 65536"),
            "{value}: {e:?}"
        );
    }
}

#[test]
fn rejects_a_value_that_is_not_an_integer() {
    assert!(Config::from_toml_str(&with_capacity("\"4096\"")).is_err());
    assert!(Config::from_toml_str(&with_capacity("4096.0")).is_err());
}
