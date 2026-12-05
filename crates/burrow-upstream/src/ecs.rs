//! EDNS Client Subnet (RFC 7871) detection and stripping.
//!
//! `burrow-server`'s pipeline strips any ECS option from the request before any
//! later stage sees it, and also uses [`has_ecs`] to decide whether a copy is
//! needed. This module stays for that public API: the upstream clients no
//! longer need it, because [`crate::wire::outgoing_query`] rebuilds the OPT
//! record from scratch and forwards no client option at all.

use hickory_proto::op::Message;

/// EDNS option code of Client Subnet.
const ECS_CODE: u16 = 8;

/// Whether `msg`'s OPT record carries an EDNS Client Subnet option, under
/// `EdnsCode::Subnet` or `EdnsCode::Unknown(8)` alike.
pub fn has_ecs(msg: &Message) -> bool {
    msg.edns.as_ref().is_some_and(|edns| {
        edns.options()
            .options
            .iter()
            .any(|(code, _)| u16::from(*code) == ECS_CODE)
    })
}

/// Remove every EDNS Client Subnet option (code 8) from `msg`'s OPT record.
///
/// Other options and the OPT record itself are left alone. Returns whether
/// anything was removed.
pub fn strip_ecs(msg: &mut Message) -> bool {
    let Some(edns) = msg.edns.as_mut() else {
        return false;
    };
    let options = &mut edns.options_mut().options;
    let before = options.len();
    // Match on the numeric code so that a Subnet option held under
    // `EdnsCode::Unknown(8)` is removed as well.
    options.retain(|(code, _)| u16::from(*code) != ECS_CODE);
    options.len() != before
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, MessageType, OpCode};
    use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
    use std::net::{IpAddr, Ipv4Addr};

    fn msg_with(options: Vec<EdnsOption>) -> Message {
        let mut m = Message::new(1, MessageType::Query, OpCode::Query);
        let mut edns = Edns::new();
        for o in options {
            edns.options_mut().insert(o);
        }
        m.edns = Some(edns);
        m
    }

    fn subnet() -> EdnsOption {
        EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            24,
            0,
        ))
    }

    #[test]
    fn ecs_strip_removes_present_option() {
        let mut m = msg_with(vec![subnet()]);
        assert!(strip_ecs(&mut m));
        let edns = m.edns.as_ref().expect("OPT record stays");
        assert!(edns.option(EdnsCode::Subnet).is_none());
        assert!(edns.options().options.is_empty());
    }

    #[test]
    fn ecs_strip_reports_absent() {
        let mut m = msg_with(vec![]);
        assert!(!strip_ecs(&mut m));
        let mut none = Message::new(1, MessageType::Query, OpCode::Query);
        assert!(!strip_ecs(&mut none));
        assert!(none.edns.is_none());
    }

    #[test]
    fn ecs_strip_keeps_other_options() {
        let other = EdnsOption::Unknown(65001, vec![1, 2, 3]);
        let mut m = msg_with(vec![other.clone(), subnet(), subnet()]);
        assert!(strip_ecs(&mut m));
        let opts = &m.edns.as_ref().unwrap().options().options;
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0].1, other);
    }

    #[test]
    fn ecs_strip_removes_unknown_coded_subnet() {
        let mut m = msg_with(vec![EdnsOption::Unknown(8, vec![0, 1, 24, 0, 192, 0, 2])]);
        assert!(strip_ecs(&mut m));
        assert!(m.edns.as_ref().unwrap().options().options.is_empty());
    }
}
