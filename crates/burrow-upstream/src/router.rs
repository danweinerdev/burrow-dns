//! Forwarding-rule router: picks the upstream group for a query name.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use burrow_config::{Config, ForwardRule};
use burrow_rules::matcher::{NameMatcher, Pattern};
use hickory_proto::rr::Name;

use crate::{BuildError, Group};

/// Every upstream group plus the forwarding rules that select among them.
///
/// Immutable after construction, `Send + Sync`; share it via `Arc` and swap
/// the `Arc` on reload.
#[derive(Debug)]
pub struct Upstreams {
    default: Arc<Group>,
    groups: BTreeMap<String, Arc<Group>>,
    rules: NameMatcher<Arc<Group>>,
}

impl Upstreams {
    /// Builds all groups and the rule matcher. `timeout` is the per-attempt timeout.
    pub fn from_config(config: &Config, timeout: Duration) -> Result<Upstreams, BuildError> {
        Upstreams::build(config, timeout, None)
    }

    /// Like [`Upstreams::from_config`], but a group whose config section and
    /// `timeout` equal the one `previous` was built from keeps its
    /// `Arc<Group>` (health, latency and live connections survive a reload).
    /// Changed and new groups are built fresh, removed groups are dropped,
    /// and forwarding rules are always rebuilt.
    pub fn from_config_reusing(
        config: &Config,
        timeout: Duration,
        previous: &Upstreams,
    ) -> Result<Upstreams, BuildError> {
        Upstreams::build(config, timeout, Some(previous))
    }

    fn build(
        config: &Config,
        timeout: Duration,
        previous: Option<&Upstreams>,
    ) -> Result<Upstreams, BuildError> {
        let mut groups = BTreeMap::new();
        for (name, group) in &config.upstreams {
            let kept = previous
                .and_then(|p| p.groups.get(name))
                .filter(|g| g.built_from(group, timeout));
            let arc = match kept {
                Some(g) => Arc::clone(g),
                None => Arc::new(Group::from_config(name, group, timeout)?),
            };
            groups.insert(name.clone(), arc);
        }
        Upstreams::assemble(groups, &config.forward)
    }

    /// Assembles prebuilt groups (keyed by [`Group::name`]) and forwarding
    /// rules. A group named `default` is required. Used by
    /// [`Upstreams::from_config`] and by tests that build groups over fake
    /// [`crate::Upstream`]s.
    pub fn from_groups(
        groups: impl IntoIterator<Item = Group>,
        forward: &[ForwardRule],
    ) -> Result<Upstreams, BuildError> {
        let groups: BTreeMap<String, Arc<Group>> = groups
            .into_iter()
            .map(|g| (g.name().to_owned(), Arc::new(g)))
            .collect();
        Upstreams::assemble(groups, forward)
    }

    fn assemble(
        groups: BTreeMap<String, Arc<Group>>,
        forward: &[ForwardRule],
    ) -> Result<Upstreams, BuildError> {
        let default = groups
            .get("default")
            .cloned()
            .ok_or_else(|| BuildError("upstreams.default: missing".into()))?;
        let mut rules = NameMatcher::new();
        for (i, rule) in forward.iter().enumerate() {
            let pattern = Pattern::parse(&rule.name)
                .map_err(|e| BuildError(format!("forward[{i}].name: {e}")))?;
            let group = groups.get(&rule.group).cloned().ok_or_else(|| {
                BuildError(format!(
                    "forward[{i}].group: unknown group `{}`",
                    rule.group
                ))
            })?;
            rules.insert(pattern, group);
        }
        Ok(Upstreams {
            default,
            groups,
            rules,
        })
    }

    /// The group for `qname`: the most specific matching rule, else the default.
    ///
    /// Rules match by the name's wire labels, so a label holding `.`, `\` or
    /// binary bytes is one label, whatever its escaped text looks like.
    /// Allocation-free.
    pub fn route(&self, qname: &Name) -> &Arc<Group> {
        match self.rules.lookup_name(qname) {
            Some(m) => m.value(),
            None => &self.default,
        }
    }

    pub fn default_group(&self) -> &Arc<Group> {
        &self.default
    }

    /// A group by config name.
    pub fn group(&self, name: &str) -> Option<&Arc<Group>> {
        self.groups.get(name)
    }

    /// All groups, ordered by name (for health telemetry).
    pub fn groups(&self) -> impl Iterator<Item = &Arc<Group>> {
        self.groups.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn upstreams(forward: &str) -> Upstreams {
        let toml = format!(
            r#"
[upstreams.default]
servers = [{{ url = "udp://10.0.2.1" }}]
[upstreams.lan]
servers = [{{ url = "udp://10.0.2.2" }}]
[upstreams.corp]
servers = [{{ url = "udp://10.0.2.3" }}]
{forward}
"#
        );
        let config = Config::from_toml_str(&toml).expect("config");
        Upstreams::from_config(&config, Duration::from_secs(2)).expect("build")
    }

    fn route<'a>(u: &'a Upstreams, name: &str) -> &'a str {
        u.route(&Name::from_str(name).unwrap()).name()
    }

    const RULES: &str = r#"
[[forward]]
name = "*.home.lan"
group = "lan"
[[forward]]
name = "*.lan"
group = "corp"
[[forward]]
name = "nas.home.lan"
group = "corp"
"#;

    #[test]
    fn group_route_unmatched_goes_to_default() {
        let u = upstreams(RULES);
        assert_eq!(route(&u, "example.com."), "default");
        assert_eq!(route(&u, "."), "default");
        assert_eq!(route(&u, "lan."), "default");
    }

    #[test]
    fn group_route_exact_beats_wildcard() {
        let u = upstreams(RULES);
        assert_eq!(route(&u, "nas.home.lan."), "corp");
        assert_eq!(route(&u, "tv.home.lan."), "lan");
    }

    #[test]
    fn group_route_longest_suffix_wins() {
        let u = upstreams(RULES);
        assert_eq!(route(&u, "a.b.home.lan."), "lan");
        assert_eq!(route(&u, "x.other.lan."), "corp");
    }

    #[test]
    fn group_route_case_insensitive() {
        let u = upstreams(RULES);
        assert_eq!(route(&u, "TV.Home.LAN."), "lan");
        assert_eq!(route(&u, "NAS.HOME.LAN."), "corp");
    }

    /// A fully-qualified name made of raw wire labels.
    fn wire(labels: &[&[u8]]) -> Name {
        let mut n = Name::from_labels(labels.iter().map(|l| l.to_vec())).expect("wire-valid");
        n.set_fqdn(true);
        n
    }

    fn wroute<'a>(u: &'a Upstreams, labels: &[&[u8]]) -> &'a str {
        u.route(&wire(labels)).name()
    }

    #[test]
    fn group_route_binary_labels_follow_wire_boundaries() {
        let u = upstreams(RULES);
        let zero20: &[u8] = &[0; 20];
        assert_eq!(wroute(&u, &[zero20, b"home", b"lan"]), "lan");
        assert_eq!(wroute(&u, &[&[0xff; 63], b"HOME", b"Lan"]), "lan");
        let big: &[u8] = &[0x80; 63];
        assert_eq!(
            wroute(&u, &[big, big, big, &[1; 49], b"home", b"lan"]),
            "lan"
        );
        assert_eq!(wroute(&u, &[zero20, b"lan"]), "corp");
        // One label `tv.home` under `lan` is below `lan` only; one label
        // `nas.home` is not the exact rule `nas.home.lan`.
        assert_eq!(wroute(&u, &[b"tv.home", b"lan"]), "corp");
        assert_eq!(wroute(&u, &[b"nas.home", b"lan"]), "corp");
        assert_eq!(wroute(&u, &[b"x", b"home.lan"]), "default");
        // A leading hyphen (rendered `\-`) and a backslash are ordinary bytes.
        assert_eq!(wroute(&u, &[b"-tv", b"home", b"lan"]), "lan");
        assert_eq!(wroute(&u, &[b"a\\", b"home", b"lan"]), "lan");
    }

    /// The pipeline asks a text matcher of the rule names whether a rule
    /// claims a private name; it must agree with `route` for every byte.
    #[test]
    fn group_route_agrees_with_text_rule_lookup() {
        let u = upstreams(RULES);
        let mut claimed = NameMatcher::new();
        for n in ["*.home.lan", "*.lan", "nas.home.lan"] {
            claimed.insert(Pattern::parse(n).unwrap(), ());
        }
        for b in 0..=255u8 {
            for labels in [
                &[&[b][..], b"home", b"lan"][..],
                &[&[b; 63][..], b"lan"],
                &[&[b'x', b][..], b"home"],
                &[b"nas", &[b, b'h'][..], b"lan"],
            ] {
                let name = wire(labels);
                let routed = u.route(&name).name() != "default";
                assert_eq!(claimed.lookup(&name.to_ascii()).is_some(), routed, "{name}");
                assert_eq!(claimed.lookup_name(&name).is_some(), routed, "{name}");
            }
            assert_eq!(wroute(&u, &[&[b], b"home", b"lan"]), "lan");
        }
    }

    #[test]
    fn group_route_private_reverse_rule_claims_binary_labels() {
        let u = upstreams("[[forward]]\nname = \"*.168.192.in-addr.arpa\"\ngroup = \"lan\"\n");
        let labels: [&[u8]; 6] = [&[0; 20], b"1", b"168", b"192", b"in-addr", b"arpa"];
        assert_eq!(wroute(&u, &labels), "lan");
        assert_eq!(
            wroute(&u, &[b"1.168", b"192", b"in-addr", b"arpa"]),
            "default"
        );
    }

    #[test]
    fn group_route_no_rules_is_default() {
        let u = upstreams("");
        assert_eq!(route(&u, "a.lan."), "default");
        assert!(Arc::ptr_eq(u.default_group(), u.group("default").unwrap()));
    }

    #[test]
    fn group_route_upstreams_is_send_sync() {
        fn assert_ss<T: Send + Sync>() {}
        assert_ss::<Upstreams>();
    }

    fn cfg(body: &str) -> Config {
        Config::from_toml_str(body).expect("config")
    }

    const BASE: &str = r#"
[upstreams.default]
servers = [{ url = "udp://10.0.2.1" }]
[upstreams.lan]
servers = [{ url = "udp://10.0.2.2" }]
"#;
    const T: Duration = Duration::from_secs(2);

    #[test]
    fn group_route_reuse_unchanged_keeps_arc() {
        let old = Upstreams::from_config(&cfg(BASE), T).unwrap();
        let new = Upstreams::from_config_reusing(&cfg(BASE), T, &old).unwrap();
        for name in ["default", "lan"] {
            assert!(Arc::ptr_eq(
                old.group(name).unwrap(),
                new.group(name).unwrap()
            ));
        }
        assert!(Arc::ptr_eq(old.default_group(), new.default_group()));
    }

    #[test]
    fn group_route_reuse_changed_member_rebuilds_only_that_group() {
        let old = Upstreams::from_config(&cfg(BASE), T).unwrap();
        let changed = BASE.replace("10.0.2.2", "10.0.2.9");
        let new = Upstreams::from_config_reusing(&cfg(&changed), T, &old).unwrap();
        assert!(Arc::ptr_eq(
            old.group("default").unwrap(),
            new.group("default").unwrap()
        ));
        assert!(!Arc::ptr_eq(
            old.group("lan").unwrap(),
            new.group("lan").unwrap()
        ));
        assert_eq!(
            new.group("lan").unwrap().members()[0].label().as_ref(),
            "udp://10.0.2.9:53"
        );
    }

    #[test]
    fn group_route_reuse_timeout_is_part_of_equality() {
        let old = Upstreams::from_config(&cfg(BASE), T).unwrap();
        let new = Upstreams::from_config_reusing(&cfg(BASE), Duration::from_secs(3), &old).unwrap();
        assert!(!Arc::ptr_eq(
            old.group("default").unwrap(),
            new.group("default").unwrap()
        ));
    }

    #[test]
    fn group_route_reuse_new_and_removed_groups() {
        let old = Upstreams::from_config(&cfg(BASE), T).unwrap();
        let added = format!("{BASE}[upstreams.corp]\nservers = [{{ url = \"udp://10.0.2.3\" }}]\n");
        let grown = Upstreams::from_config_reusing(&cfg(&added), T, &old).unwrap();
        assert!(grown.group("corp").is_some());
        assert!(Arc::ptr_eq(
            old.group("lan").unwrap(),
            grown.group("lan").unwrap()
        ));

        let shrunk_cfg = "[upstreams.default]\nservers = [{ url = \"udp://10.0.2.1\" }]\n";
        let shrunk = Upstreams::from_config_reusing(&cfg(shrunk_cfg), T, &grown).unwrap();
        assert!(shrunk.group("lan").is_none() && shrunk.group("corp").is_none());
        assert!(Arc::ptr_eq(
            old.group("default").unwrap(),
            shrunk.group("default").unwrap()
        ));
    }

    #[test]
    fn group_route_reuse_rebuilds_rules() {
        let old = Upstreams::from_config(&cfg(BASE), T).unwrap();
        let with_rule = format!("{BASE}[[forward]]\nname = \"*.lan\"\ngroup = \"lan\"\n");
        let new = Upstreams::from_config_reusing(&cfg(&with_rule), T, &old).unwrap();
        assert_eq!(route(&new, "x.lan."), "lan");
        assert_eq!(route(&old, "x.lan."), "default");
    }
}
