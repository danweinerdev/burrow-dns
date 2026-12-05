//! The blocklist refresh loop on the control plane, around
//! [`BlocklistManager::refresh_all`] (rather than `BlocklistManager::run`) so
//! that the [`RefreshReport`] feeds the `dns_blocklist` gauge and a reload
//! can change the sources and trigger a refresh.
//!
//! Downloads run here; reading local files, parsing and building the set run
//! on the data plane's blocking pool inside the manager.

use std::collections::BTreeSet;
use std::rc::Rc;
use std::time::Duration;

use burrow_config::ListSource;
use burrow_server::{BlocklistManager, RefreshReport};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::telemetry::Telemetry;

/// Reload's view of `[blocking]` as far as refresh is concerned.
pub struct BlockCmd {
    pub lists: Vec<ListSource>,
    pub refresh: Duration,
    pub max_redirects: u32,
    /// Refresh now (the lists changed) rather than at the next interval.
    pub refresh_now: bool,
}

/// What the loop wakes up for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    /// The regular refresh of every list.
    Refresh,
    /// The retry of the failed lists that are due.
    Retry,
}

/// When the loop next wakes, and for what. The regular refresh wins a tie,
/// since it fetches the failed lists too.
fn next_wake(next_refresh: Instant, next_retry: Option<Instant>) -> (Instant, Wake) {
    match next_retry {
        Some(retry) if retry < next_refresh => (retry, Wake::Retry),
        _ => (next_refresh, Wake::Refresh),
    }
}

/// One refresh at once, then one `refresh` after each finishes, plus one
/// right after a reload that changed the lists. In between, each failed list
/// is retried alone on its own backoff (see `BlocklistManager::retry_due`),
/// capped at `refresh`. A command that arrives during a refresh is applied
/// when it finishes.
pub async fn blocklist_task(
    tele: Rc<Telemetry>,
    mut manager: BlocklistManager,
    mut interval: Duration,
    mut cmds: mpsc::UnboundedReceiver<BlockCmd>,
    mut stop: watch::Receiver<bool>,
) {
    let mut reported: BTreeSet<String> = BTreeSet::new();
    let mut next = Instant::now();
    manager.set_refresh(interval);
    loop {
        let (wake, what) = next_wake(next, manager.next_retry());
        tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => return,
            cmd = cmds.recv() => {
                let Some(cmd) = cmd else { return };
                manager.set_sources(cmd.lists);
                manager.set_refresh(cmd.refresh);
                manager = manager.with_max_redirects(cmd.max_redirects);
                // The reload swapped a whole snapshot; put back the set this manager last built,
                // which a refresh may have published in between.
                manager.republish();
                if cmd.refresh_now {
                    next = Instant::now();
                } else if cmd.refresh != interval {
                    // Re-arm from now with the new interval.
                    next = Instant::now() + cmd.refresh;
                }
                interval = cmd.refresh;
                continue;
            }
            () = tokio::time::sleep_until(wake) => {}
        }
        // `refresh_all` and `retry_due` are cancel safe: nothing is published
        // until their final synchronous step, so stopping mid-refresh leaves
        // the live set alone.
        let report = tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => return,
            r = async {
                match what {
                    Wake::Refresh => Some(manager.refresh_all().await),
                    Wake::Retry => manager.retry_due(Instant::now()).await,
                }
            } => r,
        };
        if let Some(report) = report {
            publish(&tele, &report, &mut reported);
        }
        if what == Wake::Refresh {
            next = Instant::now() + interval;
        }
    }
}

/// Set each source's entry count, and zero sources no longer configured
/// (the counters have no removal).
fn publish(tele: &Telemetry, report: &RefreshReport, reported: &mut BTreeSet<String>) {
    let now: BTreeSet<String> = report.entry_counts().map(|(n, _)| n.to_owned()).collect();
    let mut c = tele.counters.borrow_mut();
    for (name, entries) in report.entry_counts() {
        c.set_blocklist_entries(name, entries as u64);
    }
    for gone in reported.difference(&now) {
        c.set_blocklist_entries(gone, 0);
    }
    *reported = now;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wakes_for_the_earlier_of_refresh_and_retry() {
        let t = Instant::now();
        let min = Duration::from_secs(60);
        let refresh = t + 60 * min;
        assert_eq!(next_wake(refresh, None), (refresh, Wake::Refresh));
        assert_eq!(next_wake(refresh, Some(t + min)), (t + min, Wake::Retry));
        // A retry no earlier than the refresh waits for it: the refresh fetches every list.
        assert_eq!(next_wake(refresh, Some(refresh)), (refresh, Wake::Refresh));
        assert_eq!(
            next_wake(refresh, Some(refresh + min)),
            (refresh, Wake::Refresh)
        );
        // An overdue retry wakes at once.
        assert_eq!(next_wake(refresh, Some(t)), (t, Wake::Retry));
    }
}
