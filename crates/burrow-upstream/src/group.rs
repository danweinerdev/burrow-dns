use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::Instant;

use crate::health::{Health, MemberHealth};
use crate::{
    Answer, Attempt, BuildError, Failure, HttpsUpstream, TlsUpstream, UdpUpstream, Upstream,
    UpstreamError, default_client_config,
};

/// Queries a group with no healthy member keeps in flight at once. Any beyond
/// it are answered at once, so a dead group holds at most this much of the
/// forwarding budget (PRD § Selection — fastest healthy).
const DEAD_GROUP_IN_FLIGHT: usize = 32;

/// A named set of upstreams that the pipeline forwards to.
///
/// [`Group::query`] sends to the fastest healthy member and retries once on the
/// next-best member after a timeout, I/O error, REFUSED or SERVFAIL answer.
///
/// # Selection
///
/// - Healthy members with no latency sample yet go first, so every member
///   gets measured; then the lowest smoothed latency wins.
/// - A member is unhealthy after [`crate::UNHEALTHY_AFTER_FAILURES`] consecutive
///   failures. It then receives at most one real query per [`crate::PROBE_INTERVAL`]
///   as a probe (no background task). A successful probe restores it.
/// - If every member is unhealthy, queries still go to the member whose probe
///   is most overdue, so a working upstream answers at once and becomes healthy
///   again on its first success. An attempt that finds no healthy member takes
///   one of the group's [`DEAD_GROUP_IN_FLIGHT`] slots and holds it through the
///   retry; any beyond the cap fail at once with
///   [`UpstreamError::NoHealthyUpstream`], so a dead group cannot use up the
///   forwarding budget. The pipeline answers those from serve-stale, else
///   SERVFAIL.
///
/// # Worst case
///
/// Each attempt is bounded by `timeout`, and there are at most two attempts,
/// so a query takes about `2 × timeout`. A query beyond the dead-group in-flight
/// cap returns immediately.
#[derive(Debug)]
pub struct Group {
    name: Arc<str>,
    members: Vec<Arc<dyn Upstream>>,
    health: Vec<Health>,
    /// Held by queries that find no healthy member, for the whole query.
    dead_slots: Semaphore,
    timeout: Duration,
    /// The config section this group was built from, if any (for reuse on reload).
    source: Option<burrow_config::UpstreamGroup>,
}

impl Group {
    /// A group over explicit members. Panics if `members` is empty, because
    /// config validation guarantees at least one server per group.
    pub fn new(name: &str, members: Vec<Arc<dyn Upstream>>, timeout: Duration) -> Group {
        assert!(
            !members.is_empty(),
            "upstream group `{name}` has no members"
        );
        let base = Instant::now();
        Group {
            name: Arc::from(name),
            health: members.iter().map(|_| Health::new(base)).collect(),
            dead_slots: Semaphore::new(DEAD_GROUP_IN_FLIGHT),
            members,
            timeout,
            source: None,
        }
    }

    /// Build a group from its config section.
    ///
    /// `udp://`, `tls://` and `https://` members are supported. TLS-based
    /// members share one [`default_client_config`] (DoH forces ALPN `h2` on its
    /// own clone). A group with no member is an error.
    pub fn from_config(
        name: &str,
        config: &burrow_config::UpstreamGroup,
        timeout: Duration,
    ) -> Result<Group, BuildError> {
        let mut members: Vec<Arc<dyn Upstream>> = Vec::new();
        let mut tls_config = None;
        for server in &config.servers {
            match &server.url {
                burrow_config::UpstreamUrl::Udp(addr) => {
                    members.push(Arc::new(UdpUpstream::new(*addr)));
                }
                burrow_config::UpstreamUrl::Tls { host, port } => {
                    let tls_config = tls_config.get_or_insert_with(default_client_config);
                    let upstream =
                        TlsUpstream::new(host, *port, server.ips.clone(), tls_config.clone())
                            .map_err(|e| BuildError(format!("upstreams.{name}: {e}")))?;
                    members.push(Arc::new(upstream));
                }
                burrow_config::UpstreamUrl::Https { host, port, path } => {
                    let tls = tls_config.get_or_insert_with(default_client_config).clone();
                    let upstream = HttpsUpstream::new(host, *port, path, server.ips.clone(), tls)
                        .map_err(|e| BuildError(format!("upstreams.{name}: {e}")))?;
                    members.push(Arc::new(upstream));
                }
            }
        }
        if members.is_empty() {
            return Err(BuildError(format!("upstreams.{name}: no usable server")));
        }
        let mut group = Group::new(name, members, timeout);
        group.source = Some(config.clone());
        Ok(group)
    }

    /// Whether this group was built by [`Group::from_config`] from exactly
    /// `config` with the same per-attempt `timeout`. A reload keeps such a
    /// group (health, latency, live connections) instead of rebuilding it.
    pub fn built_from(&self, config: &burrow_config::UpstreamGroup, timeout: Duration) -> bool {
        self.timeout == timeout && self.source.as_ref() == Some(config)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn members(&self) -> &[Arc<dyn Upstream>] {
        &self.members
    }

    /// Health snapshot of every member, in config order.
    pub fn health(&self) -> Vec<MemberHealth> {
        self.members
            .iter()
            .zip(&self.health)
            .map(|(m, h)| h.snapshot(m.label()))
            .collect()
    }

    /// Picks the member for the next attempt; `exclude` is the member already
    /// tried. `dead` is this attempt's view of the group: no healthy member.
    fn select(&self, exclude: Option<usize>, dead: bool) -> Option<usize> {
        let now = self.health[0].now_ms();
        if dead {
            // No healthy member: every attempt goes to the most overdue member,
            // so a working upstream answers at once and recovers. The attempt
            // holds a dead-group in-flight slot.
            let i = (0..self.health.len())
                .filter(|&i| Some(i) != exclude)
                .max_by_key(|&i| self.health[i].probe_age_ms(now))?;
            self.health[i].force_probe(now);
            return Some(i);
        }
        let first = exclude.is_none();
        let allowed = |i: &usize| Some(*i) != exclude;
        // A due probe rides on a first attempt; the retry goes to a healthy member.
        if first
            && let Some(i) = (0..self.health.len()).find(|&i| self.health[i].try_claim_probe(now))
        {
            return Some(i);
        }
        // Untried healthy members first (so all get measured), then lowest EWMA.
        let best = (0..self.health.len())
            .filter(allowed)
            .filter(|&i| self.health[i].is_healthy())
            .min_by_key(|&i| self.health[i].ewma_us().unwrap_or(0));
        if best.is_some() {
            return best;
        }
        (0..self.health.len())
            .filter(allowed)
            .find(|&i| self.health[i].try_claim_probe(now))
    }

    /// Forward `request` to this group.
    ///
    /// Tries the best member; on [`UpstreamError::Timeout`],
    /// [`UpstreamError::Io`] or an answer with RCODE REFUSED or SERVFAIL
    /// ([`UpstreamError::Rcode`]) retries once on the next-best distinct member.
    /// Returns the first success, else the last error, each with the label of
    /// the member concerned, and every attempt made ([`Answer::attempts`],
    /// [`Failure::attempts`]). Each attempt that finds no healthy member holds
    /// one of the group's [`DEAD_GROUP_IN_FLIGHT`] slots for the rest of the
    /// query, including the retry; with no slot free the query fails at once
    /// with [`UpstreamError::NoHealthyUpstream`], keeping any attempt already
    /// made. Worst case is about `2 × timeout`.
    pub async fn query(&self, request: &Message) -> Result<Answer, Failure> {
        // A dead group holds at most DEAD_GROUP_IN_FLIGHT queries; any beyond
        // are answered at once (serve-stale, else SERVFAIL at the pipeline), so
        // it cannot use up the forwarding budget. A retry that finds the group
        // dead needs a slot too. Healthy groups are not capped.
        let mut dead_slot: Option<SemaphorePermit<'_>> = None;
        let mut tried = None;
        let mut last: Option<Failure> = None;
        let mut attempts: Vec<Attempt> = Vec::with_capacity(2);
        for _ in 0..2 {
            let dead = !self.health.iter().any(Health::is_healthy);
            if dead && dead_slot.is_none() {
                match self.dead_slots.try_acquire() {
                    Ok(slot) => dead_slot = Some(slot),
                    Err(_) => {
                        return Err(Failure {
                            error: UpstreamError::NoHealthyUpstream,
                            upstream: None,
                            attempts,
                        });
                    }
                }
            }
            let Some(idx) = self.select(tried, dead) else {
                break;
            };
            tried = Some(idx);
            let member = &self.members[idx];
            let health = &self.health[idx];
            let started = Instant::now();
            let sent = health.now_ms();
            let result = match member.query(request, self.timeout).await {
                Ok(response) => match response.metadata.response_code {
                    rcode @ (ResponseCode::Refused | ResponseCode::ServFail) => {
                        Err((UpstreamError::Rcode(rcode), started.elapsed()))
                    }
                    _ => Ok((response, started.elapsed())),
                },
                Err(error) => Err((error, started.elapsed())),
            };
            match result {
                Ok((response, latency)) => {
                    health.record_success(latency);
                    attempts.push(Attempt {
                        upstream: member.label().clone(),
                        latency,
                        ok: true,
                    });
                    return Ok(Answer {
                        response,
                        upstream: member.label().clone(),
                        attempts,
                    });
                }
                Err((error, latency)) => {
                    attempts.push(Attempt {
                        upstream: member.label().clone(),
                        latency,
                        ok: false,
                    });
                    let retryable = matches!(
                        error,
                        UpstreamError::Timeout | UpstreamError::Io(_) | UpstreamError::Rcode(_)
                    );
                    // SERVFAIL says nothing about the upstream's health (a
                    // validating upstream returns it for broken DNSSEC), so
                    // it neither adds to nor resets the failure count, and
                    // its latency stays out of the EWMA. Any other failure
                    // counts only if the member has been silent since this
                    // attempt was sent.
                    if !matches!(error, UpstreamError::Rcode(ResponseCode::ServFail)) && retryable {
                        health.record_failure(sent);
                    }
                    last = Some(Failure {
                        error,
                        upstream: Some(member.label().clone()),
                        attempts: Vec::new(),
                    });
                    if !retryable {
                        break;
                    }
                }
            }
        }
        let mut failure = last.unwrap_or_else(|| Failure {
            error: UpstreamError::NoHealthyUpstream,
            upstream: None,
            attempts: Vec::new(),
        });
        failure.attempts = attempts;
        Err(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::str::FromStr;
    use std::sync::Mutex;

    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};

    use crate::QueryFuture;
    use crate::health::PROBE_INTERVAL;

    #[derive(Clone, Copy)]
    enum Step {
        Ok(u64),
        Timeout,
        Io,
        Rcode(ResponseCode),
    }

    /// Socketless upstream: each call pops a scripted step (the last repeats).
    #[derive(Debug)]
    struct Fake {
        label: Arc<str>,
        script: Mutex<VecDeque<Step>>,
        calls: std::sync::atomic::AtomicU32,
    }

    impl std::fmt::Debug for Step {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Step")
        }
    }

    impl Fake {
        fn new(label: &str, script: &[Step]) -> Arc<Fake> {
            Arc::new(Fake {
                label: Arc::from(label),
                script: Mutex::new(script.iter().copied().collect()),
                calls: Default::default(),
            })
        }
        fn set(&self, script: &[Step]) {
            *self.script.lock().unwrap() = script.iter().copied().collect();
        }
        fn calls(&self) -> u32 {
            self.calls.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl Upstream for Fake {
        fn label(&self) -> &Arc<str> {
            &self.label
        }
        fn query<'a>(&'a self, request: &'a Message, timeout: Duration) -> QueryFuture<'a> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let step = {
                let mut s = self.script.lock().unwrap();
                if s.len() > 1 {
                    s.pop_front().unwrap()
                } else {
                    *s.front().unwrap()
                }
            };
            Box::pin(async move {
                match step {
                    Step::Ok(ms) => {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        Ok(request.clone())
                    }
                    Step::Timeout => {
                        tokio::time::sleep(timeout).await;
                        Err(UpstreamError::Timeout)
                    }
                    Step::Rcode(rcode) => {
                        tokio::time::sleep(Duration::from_millis(3)).await;
                        let mut m = request.clone();
                        m.metadata.response_code = rcode;
                        Ok(m)
                    }
                    Step::Io => Err(UpstreamError::Io(
                        std::io::ErrorKind::ConnectionRefused.into(),
                    )),
                }
            })
        }
    }

    const T: Duration = Duration::from_secs(2);

    fn group(fakes: &[&Arc<Fake>]) -> Group {
        let members = fakes
            .iter()
            .map(|f| (*f).clone() as Arc<dyn Upstream>)
            .collect();
        Group::new("g", members, T)
    }

    async fn q(g: &Group) -> Result<Answer, Failure> {
        g.query(&Message::query()).await
    }

    async fn who(g: &Group) -> String {
        q(g).await
            .map(|a| a.upstream.to_string())
            .unwrap_or_else(|f| format!("fail:{}", f.upstream.unwrap()))
    }

    #[tokio::test(start_paused = true)]
    async fn group_fastest_member_after_warmup() {
        let slow = Fake::new("slow", &[Step::Ok(80)]);
        let fast = Fake::new("fast", &[Step::Ok(10)]);
        let g = group(&[&slow, &fast]);
        // Warm-up: untried members are tried in order.
        assert_eq!(who(&g).await, "slow");
        assert_eq!(who(&g).await, "fast");
        for _ in 0..5 {
            assert_eq!(who(&g).await, "fast");
        }
        assert_eq!(slow.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn group_untried_member_gets_tried() {
        let a = Fake::new("a", &[Step::Ok(5)]);
        let b = Fake::new("b", &[Step::Ok(500)]);
        let g = group(&[&a, &b]);
        assert_eq!(who(&g).await, "a");
        assert_eq!(who(&g).await, "b");
        assert_eq!(b.calls(), 1);
        assert_eq!(who(&g).await, "a");
    }

    #[tokio::test(start_paused = true)]
    async fn group_three_failures_marks_unhealthy_and_skips() {
        let bad = Fake::new("bad", &[Step::Io]);
        let good = Fake::new("good", &[Step::Ok(50)]);
        let g = group(&[&bad, &good]);
        // bad is untried so goes first; each query fails over to good.
        for _ in 0..3 {
            assert_eq!(who(&g).await, "good");
        }
        assert!(!g.health()[0].healthy);
        assert_eq!(g.health()[0].consecutive_failures, 3);
        let before = bad.calls();
        for _ in 0..5 {
            assert_eq!(who(&g).await, "good");
        }
        assert_eq!(bad.calls(), before);
    }

    #[tokio::test(start_paused = true)]
    async fn group_probe_after_interval_and_recovery() {
        let flaky = Fake::new("flaky", &[Step::Io]);
        let other = Fake::new("other", &[Step::Ok(50)]);
        let g = group(&[&flaky, &other]);
        for _ in 0..3 {
            who(&g).await;
        }
        let before = flaky.calls();
        tokio::time::advance(PROBE_INTERVAL / 2).await;
        who(&g).await;
        assert_eq!(flaky.calls(), before, "no probe before the interval");

        // Probe due but still failing: one probe, answer comes from the retry.
        tokio::time::advance(PROBE_INTERVAL / 2).await;
        assert_eq!(who(&g).await, "other");
        assert_eq!(flaky.calls(), before + 1);
        assert_eq!(who(&g).await, "other");
        assert_eq!(flaky.calls(), before + 1, "at most one probe per interval");

        // Next probe succeeds and the member is healthy and fastest again.
        flaky.set(&[Step::Ok(1)]);
        tokio::time::advance(PROBE_INTERVAL).await;
        assert_eq!(who(&g).await, "flaky");
        assert!(g.health()[0].healthy);
        assert_eq!(who(&g).await, "flaky");
    }

    /// Socketless upstream for the slow-name test: any `dead.` name sleeps for
    /// the whole attempt timeout (and fails); everything else answers in 5 ms.
    #[derive(Debug)]
    struct NameFake {
        label: Arc<str>,
        calls: std::sync::atomic::AtomicU32,
    }

    impl NameFake {
        fn new(label: &str) -> Arc<NameFake> {
            Arc::new(NameFake {
                label: Arc::from(label),
                calls: Default::default(),
            })
        }
        fn calls(&self) -> u32 {
            self.calls.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl Upstream for NameFake {
        fn label(&self) -> &Arc<str> {
            &self.label
        }
        fn query<'a>(&'a self, request: &'a Message, timeout: Duration) -> QueryFuture<'a> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dead = request
                .queries
                .first()
                .is_some_and(|q| q.name().to_ascii().starts_with("dead."));
            Box::pin(async move {
                if dead {
                    tokio::time::sleep(timeout).await;
                    Err(UpstreamError::Timeout)
                } else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Ok(request.clone())
                }
            })
        }
    }

    fn named(name: &str) -> Message {
        let mut m = Message::new(1, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        m
    }

    fn named_group(fakes: &[&Arc<NameFake>]) -> Arc<Group> {
        let members = fakes
            .iter()
            .map(|f| (*f).clone() as Arc<dyn Upstream>)
            .collect();
        Arc::new(Group::new("g", members, T))
    }

    /// The reviewer's regression at rate: 100 slow-name lookups/s for 60 s must
    /// not make healthy names fail. Slow-name timeouts are about that one name,
    /// because the members keep answering the healthy traffic.
    #[tokio::test(start_paused = true)]
    async fn group_slow_name_does_not_take_down_the_group() {
        let a = NameFake::new("a");
        let b = NameFake::new("b");
        let g = named_group(&[&a, &b]);

        // 100 slow-name lookups a second for 60 s.
        let flood_g = g.clone();
        let flood = tokio::spawn(async move {
            let mut inflight = Vec::new();
            for _ in 0..6000 {
                let g = flood_g.clone();
                inflight.push(tokio::spawn(async move {
                    let _ = g.query(&named("dead.example.")).await;
                }));
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            for task in inflight {
                task.await.unwrap();
            }
        });

        // 20 healthy lookups a second for the same 60 s.
        let healthy_g = g.clone();
        let healthy = tokio::spawn(async move {
            let mut ok = 0;
            for _ in 0..1200 {
                if healthy_g.query(&named("www.example.")).await.is_ok() {
                    ok += 1;
                }
                tokio::time::sleep(Duration::from_millis(45)).await;
            }
            ok
        });

        // Take health as the healthy traffic ends, before the slow-name tail
        // (queries still in flight) can outlive the answers that keep the
        // serving member alive.
        let ok = healthy.await.unwrap();
        let health = g.health();
        flood.abort();
        let _ = flood.await;

        assert_eq!(ok, 1200, "a slow name took the healthy names down");
        assert!(health[0].healthy, "the serving member stays healthy");
        assert_eq!(
            health[0].consecutive_failures, 0,
            "one name's timeouts no longer count against a member that answers"
        );
        assert!(
            health.iter().any(|h| h.healthy),
            "the group never goes all-unhealthy"
        );
        assert!(
            a.calls() + b.calls() >= 6000,
            "the slow-name flood really reached the upstreams"
        );
    }

    /// A truly silent member (it never answers anything) still goes unhealthy
    /// after N failures, and the dead-group in-flight cap then engages.
    #[tokio::test(start_paused = true)]
    async fn group_dead_group_caps_in_flight_queries() {
        let a = Fake::new("a", &[Step::Timeout]);
        let b = Fake::new("b", &[Step::Timeout]);
        let g = Arc::new(group(&[&a, &b]));
        for i in 1..=crate::UNHEALTHY_AFTER_FAILURES {
            assert!(q(&g).await.is_err());
            assert_eq!(
                g.health()[0].consecutive_failures,
                i,
                "a member that never answers goes unhealthy after {i} failures"
            );
        }
        assert!(!g.health()[0].healthy && !g.health()[1].healthy);
        let before = a.calls() + b.calls();

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..100 {
            let g = g.clone();
            set.spawn(async move { g.query(&Message::query()).await });
        }
        let (mut forwarded, mut fast) = (0, 0);
        while let Some(res) = set.join_next().await {
            match res.unwrap() {
                Ok(_) => panic!("a dead group answered"),
                Err(f) if matches!(f.error, UpstreamError::NoHealthyUpstream) => {
                    assert!(f.upstream.is_none(), "nothing was tried: {f:?}");
                    assert!(f.attempts.is_empty(), "no attempt: {f:?}");
                    fast += 1;
                }
                Err(_) => forwarded += 1,
            }
        }
        assert_eq!(forwarded, 32, "the dead-group in-flight cap");
        assert_eq!(fast, 68, "answered without forwarding");
        assert_eq!(
            a.calls() + b.calls(),
            before + 64,
            "32 queries × 2 attempts"
        );
    }

    /// The dead-group slot is held across the retry, not just the first attempt.
    #[tokio::test(start_paused = true)]
    async fn group_dead_slot_is_held_through_the_retry() {
        let a = Fake::new("a", &[Step::Io]);
        let b = Fake::new("b", &[Step::Io]);
        let g = Arc::new(group(&[&a, &b]));
        for _ in 0..3 {
            assert!(q(&g).await.is_err());
        }
        assert!(!g.health()[0].healthy && !g.health()[1].healthy);
        let before = a.calls() + b.calls();

        a.set(&[Step::Timeout]);
        b.set(&[Step::Timeout]);
        let mut held = tokio::task::JoinSet::new();
        for _ in 0..DEAD_GROUP_IN_FLIGHT {
            let g = g.clone();
            held.spawn(async move { g.query(&Message::query()).await });
        }

        // The first attempts have timed out; every query is now in its retry
        // but still holds its slot.
        tokio::time::sleep(T + Duration::from_millis(10)).await;
        let f = q(&g).await.unwrap_err();
        assert!(matches!(f.error, UpstreamError::NoHealthyUpstream), "{f:?}");
        assert!(f.upstream.is_none(), "nothing was tried: {f:?}");
        assert!(f.attempts.is_empty(), "no attempt: {f:?}");

        while held.join_next().await.is_some() {}
        assert_eq!(
            a.calls() + b.calls(),
            before + 64,
            "32 queries × 2 attempts, retries included"
        );
    }

    /// A query admitted while the group was healthy needs a dead-group slot for
    /// its retry once the group has died.
    #[tokio::test(start_paused = true)]
    async fn group_retry_that_finds_a_dead_group_needs_a_slot() {
        let a = Fake::new("a", &[Step::Timeout]);
        let b = Fake::new("b", &[Step::Timeout]);
        let g = Arc::new(group(&[&a, &b]));

        // Admitted while both members are healthy: no slot; the first attempt
        // sleeps for the whole timeout.
        let victim = tokio::spawn({
            let g = g.clone();
            async move { g.query(&Message::query()).await }
        });
        tokio::task::yield_now().await;

        // Mark both members unhealthy while the victim is in flight.
        a.set(&[Step::Io]);
        b.set(&[Step::Io]);
        for _ in 0..3 {
            assert!(q(&g).await.is_err());
        }
        assert!(!g.health().iter().any(|h| h.healthy));

        // Take and hold every dead-group slot.
        a.set(&[Step::Timeout]);
        b.set(&[Step::Timeout]);
        let mut held = tokio::task::JoinSet::new();
        for _ in 0..DEAD_GROUP_IN_FLIGHT {
            let g = g.clone();
            held.spawn(async move { g.query(&Message::query()).await });
        }

        // The victim's first attempt times out and its retry finds no slot.
        tokio::time::sleep(T + Duration::from_millis(10)).await;
        let f = victim.await.unwrap().unwrap_err();
        assert!(matches!(f.error, UpstreamError::NoHealthyUpstream), "{f:?}");
        assert!(f.upstream.is_none(), "nothing was tried: {f:?}");
        assert_eq!(f.attempts.len(), 1, "the first attempt is kept");
        assert_eq!(&*f.attempts[0].upstream, "a");
        assert!(!f.attempts[0].ok);

        while held.join_next().await.is_some() {}
    }

    /// Recovery is immediate: while every member is unhealthy the next query
    /// still goes to the most overdue member, and its first success restores
    /// health.
    #[tokio::test(start_paused = true)]
    async fn group_recovers_on_the_first_success_after_an_outage() {
        let a = Fake::new("a", &[Step::Timeout]);
        let b = Fake::new("b", &[Step::Timeout]);
        let g = group(&[&a, &b]);
        for _ in 0..3 {
            assert!(q(&g).await.is_err());
        }
        assert!(!g.health()[0].healthy && !g.health()[1].healthy);

        a.set(&[Step::Ok(5)]);
        b.set(&[Step::Ok(5)]);
        let ans = q(&g)
            .await
            .expect("the next query answers once a member works");
        assert_eq!(&*ans.upstream, "a", "the most overdue member, no wait");
        assert!(g.health()[0].healthy, "first success restores health");
    }

    #[tokio::test(start_paused = true)]
    async fn group_timeout_retries_on_next_best() {
        let a = Fake::new("a", &[Step::Timeout]);
        let b = Fake::new("b", &[Step::Ok(20)]);
        let g = group(&[&a, &b]);
        let start = Instant::now();
        let ans = q(&g).await.expect("retry succeeds");
        assert_eq!(&*ans.upstream, "b");
        assert_eq!(start.elapsed(), T + Duration::from_millis(20));
        assert_eq!(g.health()[0].consecutive_failures, 1);
        assert!(g.health()[1].ewma_ms.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn group_io_error_retries_on_next_best() {
        let a = Fake::new("a", &[Step::Io]);
        let b = Fake::new("b", &[Step::Ok(1)]);
        let g = group(&[&a, &b]);
        assert_eq!(who(&g).await, "b");
    }

    #[tokio::test(start_paused = true)]
    async fn group_both_fail_returns_last_failure() {
        let a = Fake::new("a", &[Step::Timeout]);
        let b = Fake::new("b", &[Step::Io]);
        let g = group(&[&a, &b]);
        let start = Instant::now();
        let f = q(&g).await.unwrap_err();
        assert_eq!(f.upstream.as_deref(), Some("b"));
        assert!(matches!(f.error, UpstreamError::Io(_)));
        assert_eq!(start.elapsed(), T, "worst case is bounded by two attempts");
        assert_eq!(a.calls() + b.calls(), 2);
    }

    fn summary(attempts: &[Attempt]) -> Vec<(String, u128, bool)> {
        attempts
            .iter()
            .map(|a| (a.upstream.to_string(), a.latency.as_millis(), a.ok))
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn group_attempts_first_try_success() {
        let a = Fake::new("a", &[Step::Ok(7)]);
        let g = group(&[&a]);
        let ans = q(&g).await.unwrap();
        assert_eq!(summary(&ans.attempts), [("a".to_string(), 7, true)]);
    }

    #[tokio::test(start_paused = true)]
    async fn group_attempts_failover() {
        let a = Fake::new("a", &[Step::Timeout]);
        let b = Fake::new("b", &[Step::Ok(10)]);
        let g = group(&[&a, &b]);
        let ans = q(&g).await.unwrap();
        assert_eq!(
            summary(&ans.attempts),
            [("a".to_string(), 2000, false), ("b".to_string(), 10, true)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn group_attempts_both_fail() {
        let a = Fake::new("a", &[Step::Timeout]);
        let b = Fake::new("b", &[Step::Io]);
        let g = group(&[&a, &b]);
        let f = q(&g).await.unwrap_err();
        assert_eq!(
            summary(&f.attempts),
            [("a".to_string(), 2000, false), ("b".to_string(), 0, false)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rcode_refused_counts_as_failure_and_marks_unhealthy() {
        let bad = Fake::new("bad", &[Step::Rcode(ResponseCode::Refused)]);
        let good = Fake::new("good", &[Step::Ok(50)]);
        let g = group(&[&bad, &good]);
        for i in 1..=crate::UNHEALTHY_AFTER_FAILURES {
            let ans = q(&g).await.expect("retry reaches the next member");
            assert_eq!(&*ans.upstream, "good");
            assert_eq!(g.health()[0].consecutive_failures, i);
        }
        assert!(!g.health()[0].healthy);
        let before = bad.calls();
        assert_eq!(who(&g).await, "good");
        assert_eq!(bad.calls(), before, "unhealthy member is skipped");
    }

    #[tokio::test(start_paused = true)]
    async fn rcode_servfail_retries_but_never_marks_unhealthy() {
        let a = Fake::new("a", &[Step::Rcode(ResponseCode::ServFail)]);
        let b = Fake::new("b", &[Step::Ok(50)]);
        let g = group(&[&a, &b]);
        for _ in 0..(crate::UNHEALTHY_AFTER_FAILURES * 2) {
            assert_eq!(who(&g).await, "b");
        }
        let h = &g.health()[0];
        assert!(h.healthy);
        assert_eq!(h.consecutive_failures, 0);
        assert_eq!(h.ewma_ms, None, "SERVFAIL latency stays out of the EWMA");
    }

    #[tokio::test(start_paused = true)]
    async fn rcode_servfail_does_not_reset_failures() {
        let a = Fake::new("a", &[Step::Io, Step::Rcode(ResponseCode::ServFail)]);
        let b = Fake::new("b", &[Step::Ok(50)]);
        let g = group(&[&a, &b]);
        assert_eq!(who(&g).await, "b");
        assert_eq!(g.health()[0].consecutive_failures, 1);
        assert_eq!(who(&g).await, "b");
        assert_eq!(g.health()[0].consecutive_failures, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn rcode_all_servfail_returns_failure() {
        let a = Fake::new("a", &[Step::Rcode(ResponseCode::ServFail)]);
        let b = Fake::new("b", &[Step::Rcode(ResponseCode::ServFail)]);
        let g = group(&[&a, &b]);
        let f = q(&g).await.unwrap_err();
        assert!(matches!(
            f.error,
            UpstreamError::Rcode(ResponseCode::ServFail)
        ));
        assert_eq!(a.calls() + b.calls(), 2, "at most two attempts");
        assert_eq!(
            summary(&f.attempts),
            [("a".to_string(), 3, false), ("b".to_string(), 3, false)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rcode_attempts_recorded_on_retry_success() {
        let a = Fake::new("a", &[Step::Rcode(ResponseCode::Refused)]);
        let b = Fake::new("b", &[Step::Ok(10)]);
        let g = group(&[&a, &b]);
        let ans = q(&g).await.unwrap();
        assert_eq!(
            summary(&ans.attempts),
            [("a".to_string(), 3, false), ("b".to_string(), 10, true)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rcode_single_member_servfail_one_attempt() {
        let a = Fake::new("a", &[Step::Rcode(ResponseCode::ServFail)]);
        let g = group(&[&a]);
        let f = q(&g).await.unwrap_err();
        assert_eq!(a.calls(), 1);
        assert_eq!(f.attempts.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn rcode_nxdomain_stays_success() {
        let a = Fake::new("a", &[Step::Rcode(ResponseCode::NXDomain)]);
        let g = group(&[&a]);
        let ans = q(&g).await.unwrap();
        assert_eq!(ans.response.metadata.response_code, ResponseCode::NXDomain);
        assert!(ans.attempts[0].ok);
        assert_eq!(g.health()[0].consecutive_failures, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn group_single_member_no_retry() {
        let a = Fake::new("a", &[Step::Timeout]);
        let g = group(&[&a]);
        let f = q(&g).await.unwrap_err();
        assert!(matches!(f.error, UpstreamError::Timeout));
        assert_eq!(f.upstream.as_deref(), Some("a"));
        assert_eq!(a.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn group_health_snapshot_reports_members() {
        let a = Fake::new("a", &[Step::Ok(40)]);
        let b = Fake::new("b", &[Step::Ok(40)]);
        let g = group(&[&a, &b]);
        q(&g).await.unwrap();
        let h = g.health();
        assert_eq!(&*h[0].label, "a");
        assert_eq!(h[0].ewma_ms, Some(40.0));
        assert_eq!(h[1].ewma_ms, None);
        assert!(h[1].healthy);
    }

    #[test]
    fn group_concurrent_queries_do_not_panic() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let a = Fake::new("a", &[Step::Ok(0), Step::Io, Step::Ok(0)]);
        let b = Fake::new("b", &[Step::Ok(0), Step::Ok(0), Step::Io]);
        let c = Fake::new("c", &[Step::Io]);
        let g = Arc::new(group(&[&a, &b, &c]));
        rt.block_on(async {
            let mut tasks = Vec::new();
            for _ in 0..8 {
                let g = g.clone();
                tasks.push(tokio::spawn(async move {
                    for _ in 0..500 {
                        let _ = g.query(&Message::query()).await;
                        let _ = g.health();
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
        });
        assert!(a.calls() + b.calls() + c.calls() >= 4000);
    }
}
