//! Query rebuilding, response matching and the wire constants shared by every
//! transport. `burrow-server` uses the same constants for its listeners.

use hickory_proto::op::{Edns, Message, MessageType};

/// EDNS UDP payload size: the DNS Flag Day 2020 value, which avoids IP
/// fragmentation. Advertised upstream, and by the server to its own clients
/// (where it is also the largest UDP response sent).
pub const EDNS_PAYLOAD: u16 = 1232;

/// Receive buffer for one DNS datagram, on a listener or an upstream socket.
/// It is well above [`EDNS_PAYLOAD`], so a peer that overshoots slightly is
/// still decoded. A larger datagram cannot be a legitimate query: a listener
/// sees `MSG_TRUNC` and drops it, and an upstream socket gets a cut-short
/// datagram that fails to decode and is ignored.
pub const UDP_RECV_BUF: usize = 4096;

/// Largest DNS message: the limit set by the 2-byte length prefix on TCP,
/// applied to DoH bodies as well.
pub const MAX_MESSAGE: usize = u16::MAX as usize;

/// Media type of DoH request and response bodies (RFC 8484).
pub const DNS_MESSAGE: &str = "application/dns-message";

/// The message actually sent upstream: the client's question and query flags
/// under a fresh ID. Answer, authority and additional records and any TSIG are
/// not forwarded, and neither is any EDNS option the client sent (ECS,
/// cookies and any other). A forwarded query carries only the server's own
/// EDNS: its payload size and the client's DO bit; CD stays in the header.
/// Padding is added afterwards for encrypted upstreams.
pub(crate) fn outgoing_query(request: &Message, id: u16) -> Message {
    let mut out = Message::new(id, MessageType::Query, request.metadata.op_code);
    out.metadata.recursion_desired = request.metadata.recursion_desired;
    out.metadata.checking_disabled = request.metadata.checking_disabled;
    out.metadata.authentic_data = request.metadata.authentic_data;
    out.queries.clone_from(&request.queries);
    if let Some(client) = &request.edns {
        // A fresh OPT, not the client's: only the server's payload size and
        // the client's DO bit cross the LAN boundary.
        let mut edns = Edns::new();
        edns.set_max_payload(EDNS_PAYLOAD);
        edns.set_dnssec_ok(client.flags().dnssec_ok);
        out.edns = Some(edns);
    }
    out
}

/// [`outgoing_query`] padded to a multiple of 128 bytes with an EDNS Padding
/// option (RFC 7830, RFC 8467), for encrypted upstreams. The padding is
/// computed last, after the ID is set.
pub(crate) fn outgoing_query_padded(request: &Message, id: u16) -> Message {
    let mut out = outgoing_query(request, id);
    crate::padding::pad_to_block(&mut out, crate::padding::QUERY_BLOCK);
    out
}

/// Whether `response` answers the query we sent with ID `id` for `request`.
pub(crate) fn is_response_to(response: &Message, id: u16, request: &Message) -> bool {
    response.metadata.id == id && matches_query(response, request)
}

/// Whether `response` is a response with `request`'s opcode and question,
/// whatever its ID. DoH sends ID 0 and matches on this alone.
pub(crate) fn matches_query(response: &Message, request: &Message) -> bool {
    response.metadata.message_type == MessageType::Response
        && response.metadata.op_code == request.metadata.op_code
        && response.queries == request.queries
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, OpCode, Query};
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
    use hickory_proto::rr::{Name, RecordType};
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;

    fn request(dnssec_ok: Option<bool>, cd: bool, ad: bool) -> Message {
        let mut m = Message::new(9, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.metadata.checking_disabled = cd;
        m.metadata.authentic_data = ad;
        m.add_query(Query::query(
            Name::from_str("example.com.").unwrap(),
            RecordType::A,
        ));
        if let Some(d) = dnssec_ok {
            let mut edns = Edns::new();
            edns.set_max_payload(4096);
            edns.set_dnssec_ok(d);
            let subnet = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24, 0);
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
            m.edns = Some(edns);
        }
        m
    }

    fn dnssec_ok(m: &Message) -> Option<bool> {
        m.edns.as_ref().map(|e| e.flags().dnssec_ok)
    }

    /// DO, CD and AD survive the rebuild, the ECS strip and the padding, on
    /// the wire as well as in the message (PRD § Non-Goals, DNSSEC).
    #[test]
    fn dnssec_bits_survive_rebuild_ecs_strip_and_padding() {
        type Build = fn(&Message, u16) -> Message;
        let builds: [(&str, Build); 2] =
            [("plain", outgoing_query), ("padded", outgoing_query_padded)];
        for (label, build) in builds {
            for d in [true, false] {
                for (cd, ad) in [(true, true), (true, false), (false, true), (false, false)] {
                    let out = build(&request(Some(d), cd, ad), 1);
                    let out = Message::from_vec(&out.to_vec().unwrap()).unwrap();
                    assert_eq!(dnssec_ok(&out), Some(d), "{label}: DO");
                    assert_eq!(out.metadata.checking_disabled, cd, "{label}: CD");
                    assert_eq!(out.metadata.authentic_data, ad, "{label}: AD");
                    let opt = out.edns.as_ref().unwrap();
                    assert!(opt.option(EdnsCode::Subnet).is_none(), "{label}: ECS");
                    assert_eq!(opt.max_payload(), EDNS_PAYLOAD);
                }
            }
        }
        // No OPT from the client: DO=0 upstream, with or without padding.
        assert_eq!(
            dnssec_ok(&outgoing_query(&request(None, true, false), 1)),
            None
        );
        let padded = outgoing_query_padded(&request(None, true, false), 1);
        assert_eq!(dnssec_ok(&padded), Some(false));
        assert!(padded.metadata.checking_disabled);
    }

    /// Cookies, ECS and unknown options alike stay with the client: the
    /// forwarded query carries only the server's own EDNS (PRD § Forwarding
    /// and Upstreams, EDNS options).
    #[test]
    fn client_edns_options_are_not_forwarded() {
        let mut req = request(Some(true), true, false);
        let edns = req.edns.as_mut().unwrap();
        // Cookie (code 10) and an unknown option, on top of request()'s ECS.
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, vec![0xde; 8]));
        edns.options_mut()
            .insert(EdnsOption::Unknown(65001, vec![1, 2, 3]));

        let plain = outgoing_query(&req, 1);
        let opt = plain.edns.as_ref().unwrap();
        assert!(
            opt.options().options.is_empty(),
            "client options forwarded: {:?}",
            opt.options().options
        );
        assert_eq!(opt.max_payload(), EDNS_PAYLOAD);
        assert!(opt.flags().dnssec_ok);
        assert!(plain.metadata.checking_disabled);

        let padded = outgoing_query_padded(&req, 1);
        let opt = padded.edns.as_ref().unwrap();
        let codes: Vec<u16> = opt
            .options()
            .options
            .iter()
            .map(|(c, _)| u16::from(*c))
            .collect();
        assert_eq!(codes, [12], "only the server's padding option: {codes:?}");
        assert!(opt.flags().dnssec_ok);
        assert!(padded.metadata.checking_disabled);
    }
}
