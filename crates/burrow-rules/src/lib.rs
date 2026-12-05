//! Owns name matching (exact and `*.` wildcard, most-specific wins), private-name detection, the local record set, allow/deny sets, and blocklist parsing and compact storage.

pub mod block;
pub mod local;
pub mod matcher;
pub mod private;
