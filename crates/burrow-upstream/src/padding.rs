//! EDNS Padding (RFC 7830) for queries to encrypted upstreams.
//!
//! The PRD pads every query sent over `tls://` or `https://` to a multiple of
//! 128 bytes (the RFC 8467 block-length policy for queries). Plaintext
//! upstreams are not padded.

use hickory_proto::op::{Edns, Message};
use hickory_proto::rr::rdata::opt::EdnsOption;

use crate::wire::EDNS_PAYLOAD;

/// EDNS option code of Padding.
const PADDING_CODE: u16 = 12;

/// Size of an EDNS option header: 2 bytes of code and 2 bytes of length.
const OPTION_HEADER: usize = 4;

/// RFC 8467 block length for queries.
pub(crate) const QUERY_BLOCK: usize = 128;

/// Pad the encoded form of `msg` to a multiple of `block` bytes.
///
/// Padding needs EDNS, so an OPT record is added (advertising
/// [`EDNS_PAYLOAD`]) when `msg` has none. Any existing padding option is
/// replaced. The padding is zero bytes, sized so that the total encoded length,
/// option header included, is a multiple of `block`.
///
/// Call this last: the length is measured on the message as it stands, so
/// anything added or removed afterwards (other than the ID) breaks the
/// alignment.
pub(crate) fn pad_to_block(msg: &mut Message, block: usize) {
    let edns = msg.edns.get_or_insert_with(|| {
        let mut e = Edns::new();
        e.set_max_payload(EDNS_PAYLOAD);
        e
    });
    edns.options_mut()
        .options
        .retain(|(code, _)| u16::from(*code) != PADDING_CODE);

    // An encode failure is left for the caller's own encode to report.
    let Ok(bare) = msg.to_vec() else { return };
    let with_header = bare.len() + OPTION_HEADER;
    let pad = (block - with_header % block) % block;
    if let Some(edns) = msg.edns.as_mut() {
        edns.options_mut()
            .insert(EdnsOption::Unknown(PADDING_CODE, vec![0; pad]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::opt::ClientSubnet;
    use hickory_proto::rr::{Name, RecordType};
    use std::net::{IpAddr, Ipv4Addr};

    use crate::wire::outgoing_query_padded;

    fn request(name: &str) -> Message {
        let mut m = Message::new(7, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m
    }

    fn padding_options(m: &Message) -> Vec<Vec<u8>> {
        m.edns
            .as_ref()
            .map(|e| {
                e.options()
                    .options
                    .iter()
                    .filter(|(c, _)| u16::from(*c) == PADDING_CODE)
                    .map(|(_, o)| match o {
                        EdnsOption::Unknown(_, d) => d.clone(),
                        other => panic!("unexpected padding form {other:?}"),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn padding_lengths_are_multiples_of_block() {
        let long = format!("{}.example.com.", "a".repeat(60));
        let mut names = vec!["a.".to_owned(), "example.com.".to_owned(), long];
        // Names around every boundary offset, so some land exactly on or just
        // under a block edge.
        for n in 1..=63 {
            names.push(format!("{}.net.", "b".repeat(n)));
        }
        for name in &names {
            for client_opt in [false, true] {
                let mut req = request(name);
                if client_opt {
                    let mut e = Edns::new();
                    e.set_max_payload(4096);
                    e.set_dnssec_ok(true);
                    req.edns = Some(e);
                }
                let out = outgoing_query_padded(&req, 0xabcd);
                let wire = out.to_vec().unwrap();
                assert_eq!(wire.len() % 128, 0, "{name} client_opt={client_opt}");
                assert_eq!(Message::from_vec(&wire).unwrap().metadata.id, 0xabcd);
                assert_eq!(padding_options(&out).len(), 1);
                // Changing the ID after padding keeps the alignment.
                let mut out = out;
                out.metadata.id = 1;
                assert_eq!(out.to_vec().unwrap().len() % 128, 0);
            }
        }
    }

    #[test]
    fn padding_adds_opt_when_client_sent_none() {
        let out = outgoing_query_padded(&request("example.com."), 1);
        let e = out.edns.as_ref().expect("OPT added");
        assert_eq!(e.max_payload(), EDNS_PAYLOAD);
        assert!(!padding_options(&out).is_empty());
    }

    #[test]
    fn padding_keeps_client_opt_settings() {
        let mut req = request("example.com.");
        let mut e = Edns::new();
        e.set_max_payload(4096);
        e.set_dnssec_ok(true);
        req.edns = Some(e);
        let out = outgoing_query_padded(&req, 1);
        let e = out.edns.unwrap();
        assert_eq!(e.max_payload(), EDNS_PAYLOAD);
        assert!(e.flags().dnssec_ok);
    }

    #[test]
    fn padding_replaces_existing_padding() {
        let mut req = request("example.com.");
        let mut e = Edns::new();
        e.options_mut()
            .insert(EdnsOption::Unknown(PADDING_CODE, vec![0; 300]));
        e.options_mut()
            .insert(EdnsOption::Unknown(PADDING_CODE, vec![0; 5]));
        req.edns = Some(e);
        let out = outgoing_query_padded(&req, 1);
        let pads = padding_options(&out);
        assert_eq!(pads.len(), 1);
        assert!(pads[0].len() < QUERY_BLOCK, "{}", pads[0].len());
        assert_eq!(out.to_vec().unwrap().len() % 128, 0);
    }

    #[test]
    fn padding_is_idempotent() {
        let mut m = outgoing_query_padded(&request("example.com."), 1);
        let before = m.to_vec().unwrap();
        pad_to_block(&mut m, 128);
        assert_eq!(m.to_vec().unwrap(), before);
    }

    #[test]
    fn padding_forwards_no_client_options() {
        let mut req = request("example.com.");
        let mut e = Edns::new();
        e.options_mut().insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            24,
            0,
        )));
        // Cookie and an unknown option alongside the ECS.
        e.options_mut().insert(EdnsOption::Unknown(10, vec![9; 8]));
        e.options_mut()
            .insert(EdnsOption::Unknown(65001, vec![1, 2, 3]));
        req.edns = Some(e);
        let out = outgoing_query_padded(&req, 1);
        let opts = &out.edns.as_ref().unwrap().options().options;
        assert_eq!(opts.len(), 1, "only the server's padding: {opts:?}");
        assert_eq!(u16::from(opts[0].0), PADDING_CODE, "{opts:?}");
        assert_eq!(out.to_vec().unwrap().len() % 128, 0);
    }
}
