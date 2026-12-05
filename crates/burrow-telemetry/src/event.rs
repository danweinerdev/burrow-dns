//! The per-query event, serialised to the Elasticsearch document shape.

use std::fmt;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Serialize, Serializer};

/// Transport a query arrived on (PRD § Listeners, client attribution).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
    Dot,
    Doh,
    /// The server's own lookups, made in-process through the pipeline with no
    /// socket (PRD § Telemetry, internal lookups). Never produced by a
    /// listener; it bypasses the client ACL.
    Internal,
}

impl Transport {
    /// Lowercase name as used in query events: `udp`, `tcp`, `dot`, `doh`,
    /// `internal`.
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::Dot => "dot",
            Transport::Doh => "doh",
            Transport::Internal => "internal",
        }
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the pipeline disposed of a query (PRD § Telemetry, action).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Answered from local records, including a local CNAME chain that never
    /// left the server.
    Local,
    /// Answered with the configured blocked response.
    Blocked,
    /// Answered from a fresh cache entry.
    Cached,
    /// Every upstream failed and an expired cache entry within the stale
    /// window was served (RFC 8767).
    Stale,
    /// Answered by an upstream, whatever the upstream's rcode.
    Forwarded,
    /// Client not in `server.allow_clients`.
    Refused,
    /// Answered with an error the server produced itself: FORMERR, NOTIMP,
    /// or SERVFAIL after upstream failure.
    Error,
}

impl Action {
    /// Lowercase name as used in query events and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Local => "local",
            Action::Blocked => "blocked",
            Action::Cached => "cached",
            Action::Stale => "stale",
            Action::Forwarded => "forwarded",
            Action::Refused => "refused",
            Action::Error => "error",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One event per query. Serialises to the PRD's Elasticsearch document.
#[derive(Clone, Debug, PartialEq)]
pub struct QueryEvent {
    /// Wall-clock time of the query; serialised as UTC RFC 3339 with milliseconds.
    pub timestamp: SystemTime,
    pub instance: String,
    pub client_ip: IpAddr,
    pub client_name: Option<String>,
    pub transport: Transport,
    pub qname: String,
    /// Record type mnemonic, e.g. `AAAA`.
    pub qtype: String,
    /// Response code mnemonic, e.g. `NOERROR`.
    pub rcode: String,
    pub action: Action,
    pub upstream: Option<String>,
    pub latency_ms: f64,
    pub block_source: Option<String>,
    pub answers: Vec<String>,
}

#[derive(Serialize)]
struct Client<'a> {
    ip: IpAddr,
    name: &'a Option<String>,
}

#[derive(Serialize)]
struct Query<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    qtype: &'a str,
}

#[derive(Serialize)]
struct Wire<'a> {
    #[serde(rename = "@timestamp")]
    timestamp: String,
    instance: &'a str,
    client: Client<'a>,
    transport: Transport,
    query: Query<'a>,
    rcode: &'a str,
    action: Action,
    upstream: &'a Option<String>,
    latency_ms: f64,
    block_source: &'a Option<String>,
    answers: &'a [String],
}

impl Serialize for QueryEvent {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Wire {
            timestamp: rfc3339_millis(self.timestamp),
            instance: &self.instance,
            client: Client {
                ip: self.client_ip,
                name: &self.client_name,
            },
            transport: self.transport,
            query: Query {
                name: &self.qname,
                qtype: &self.qtype,
            },
            rcode: &self.rcode,
            action: self.action,
            upstream: &self.upstream,
            latency_ms: self.latency_ms,
            block_source: &self.block_source,
            answers: &self.answers,
        }
        .serialize(s)
    }
}

/// Format a time as `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC). Times before the epoch clamp to the epoch.
pub fn rfc3339_millis(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let ms = d.subsec_millis();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_internal_serialises_lowercase() {
        assert_eq!(Transport::Internal.as_str(), "internal");
        assert_eq!(
            serde_json::to_string(&Transport::Internal).unwrap(),
            "\"internal\""
        );
    }
}
