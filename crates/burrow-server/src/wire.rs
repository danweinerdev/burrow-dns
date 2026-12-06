//! Wire-level helpers shared by the listeners.

use hickory_proto::op::{Edns, Header, Message, MessageType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

/// Largest UDP response the server sends, and the EDNS payload size it
/// advertises: the same DNS Flag Day 2020 value (1232) that is advertised
/// upstream.
pub const SERVER_UDP_PAYLOAD: u16 = burrow_upstream::EDNS_PAYLOAD;

/// Result of decoding a query from the wire.
#[derive(Debug)]
pub enum Decoded {
    /// A full message.
    Message(Message),
    /// The header was readable but the rest was not. Answer FORMERR.
    Malformed(Header),
    /// Not even a header, or a response (QR set). Drop it silently: answering
    /// a response risks a packet loop between two servers.
    Drop,
}

/// Decode a query received on any transport.
pub fn decode_query(wire: &[u8]) -> Decoded {
    let header = match Header::read(&mut BinDecoder::new(wire)) {
        Ok(h) => h,
        Err(_) => return Decoded::Drop,
    };
    if header.metadata.message_type == MessageType::Response {
        return Decoded::Drop;
    }
    match Message::from_vec(wire) {
        Ok(m) => Decoded::Message(m),
        Err(_) => Decoded::Malformed(header),
    }
}

/// Encode a response for a UDP client that accepts `client_payload` bytes
/// (512 without EDNS; see [`Message::max_payload`]).
///
/// The limit is `min(client_payload, SERVER_UDP_PAYLOAD)`, and never below
/// 512. A response over the limit is replaced by its header, question and OPT
/// record with TC set, so the client retries over TCP. Records are dropped
/// whole rather than partially (RFC 2181 § 9). Returns `None` only if even
/// that cannot be encoded.
pub fn encode_udp(response: &Message, client_payload: u16) -> Option<Vec<u8>> {
    let limit = usize::from(client_payload.clamp(512, SERVER_UDP_PAYLOAD));
    match response.to_vec() {
        Ok(bytes) if bytes.len() <= limit => return Some(bytes),
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(error = %e, id = response.metadata.id, "cannot encode response");
            return None;
        }
    }
    let truncated = response.truncate();
    match truncated.to_vec() {
        Ok(bytes) if bytes.len() <= limit => Some(bytes),
        _ => None,
    }
}

/// Encode a response for TCP (or DoT). The 2-byte length prefix is added by the
/// listener. There is no 1232 cap: only the 65535-byte frame limit applies,
/// and a response over it is replaced by its truncated form (TC set).
pub fn encode_tcp(response: &Message) -> Option<Vec<u8>> {
    let bytes = match response.to_vec() {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, id = response.metadata.id, "cannot encode response");
            return None;
        }
    };
    if bytes.len() <= usize::from(u16::MAX) {
        return Some(bytes);
    }
    response
        .truncate()
        .to_vec()
        .ok()
        .filter(|b| b.len() <= usize::from(u16::MAX))
}

/// The OPT record the server attaches to a response when the query had one:
/// our payload size, DO echoed from the query (RFC 3225), and no options.
pub fn response_edns(request: &Edns) -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(SERVER_UDP_PAYLOAD);
    edns.set_dnssec_ok(request.flags().dnssec_ok);
    edns
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::TXT};
    use std::str::FromStr;

    fn big_response(records: usize, edns: bool) -> Message {
        let name = Name::from_str("big.example.").unwrap();
        let mut m = Message::response(77, OpCode::Query);
        m.add_query(Query::query(name.clone(), RecordType::TXT));
        for i in 0..records {
            let txt = TXT::try_from(format!("{i:0>200}")).unwrap();
            m.add_answer(Record::from_rdata(name.clone(), 60, RData::TXT(txt)));
        }
        if edns {
            m.edns = Some(response_edns(&Edns::new()));
        }
        m
    }

    #[test]
    fn fits_unchanged() {
        let m = big_response(1, false);
        let bytes = encode_udp(&m, 512).unwrap();
        let back = Message::from_vec(&bytes).unwrap();
        assert!(!back.metadata.truncation);
        assert_eq!(back.answers.len(), 1);
    }

    #[test]
    fn tcp_is_not_capped_at_udp_size() {
        let m = big_response(8, true); // about 1.7 KB
        let back = Message::from_vec(&encode_tcp(&m).unwrap()).unwrap();
        assert!(!back.metadata.truncation);
        assert_eq!(back.answers.len(), 8);
    }

    #[test]
    fn over_512_without_edns_is_truncated() {
        let m = big_response(3, false);
        let bytes = encode_udp(&m, 512).unwrap();
        assert!(bytes.len() <= 512);
        let back = Message::from_vec(&bytes).unwrap();
        assert!(back.metadata.truncation);
        assert_eq!(back.metadata.id, 77);
        assert!(back.answers.is_empty());
        assert_eq!(back.queries.len(), 1);
    }

    #[test]
    fn edns_payload_respected_and_capped() {
        let m = big_response(4, true); // about 900 bytes
        let fits = Message::from_vec(&encode_udp(&m, 1232).unwrap()).unwrap();
        assert!(!fits.metadata.truncation);
        assert_eq!(fits.answers.len(), 4);

        let m = big_response(8, true); // about 1.7 KB, over our cap
        let bytes = encode_udp(&m, 4096).unwrap();
        let back = Message::from_vec(&bytes).unwrap();
        assert!(back.metadata.truncation, "capped at SERVER_UDP_PAYLOAD");
        assert!(back.edns.is_some(), "OPT record kept when truncating");
    }

    #[test]
    fn decode_classifies() {
        assert!(matches!(decode_query(&[1, 2, 3]), Decoded::Drop));
        // Header claiming one question, but no question bytes.
        let hdr = [0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        match decode_query(&hdr) {
            Decoded::Malformed(h) => assert_eq!(h.metadata.id, 0xabcd),
            other => panic!("{other:?}"),
        }
        // Same header with QR set is dropped.
        let mut resp = hdr;
        resp[2] |= 0x80;
        assert!(matches!(decode_query(&resp), Decoded::Drop));
    }
}
