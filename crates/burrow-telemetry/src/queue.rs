//! Bounded FIFO shared by the exporters. Single-threaded (control plane), so no locking.

use std::collections::VecDeque;

/// FIFO with a fixed capacity. A push onto a full queue evicts the oldest item and counts it.
#[derive(Debug)]
pub struct BoundedQueue<T> {
    items: VecDeque<T>,
    capacity: usize,
    dropped: u64,
    /// Sequence number of `items[0]`: how many items have left the front (evicted or removed).
    /// A batch peeked at sequence `s` has its members at sequences `s..s + len` until they
    /// leave; only one batch may be outstanding at a time (see [`Self::settle_batch`]).
    head_seq: u64,
}

impl<T> BoundedQueue<T> {
    /// A capacity of 0 is treated as 1.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            items: VecDeque::with_capacity(capacity.min(1024)),
            capacity,
            dropped: 0,
            head_seq: 0,
        }
    }

    /// Append `item`; when full, drop the oldest item and increment the dropped counter.
    pub fn push(&mut self, item: T) {
        if self.items.len() == self.capacity {
            self.items.pop_front();
            self.head_seq += 1;
            self.dropped += 1;
        }
        self.items.push_back(item);
    }

    /// Remove and return up to `max` items, oldest first.
    pub fn pop_batch(&mut self, max: usize) -> Vec<T> {
        let n = max.min(self.items.len());
        self.head_seq += n as u64;
        self.items.drain(..n).collect()
    }

    /// Up to `max` oldest items, oldest first, left in place.
    pub fn peek_batch(&self, max: usize) -> impl Iterator<Item = &T> {
        self.items.iter().take(max)
    }

    /// Sequence number of the oldest queued item. Record it when peeking a batch and pass it,
    /// with the batch length, to [`Self::settle_batch`].
    pub fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// Settle a batch of `len` items peeked when [`Self::head_seq`] was `start_seq`. Batch
    /// members for which `keep(batch_index)` is false are removed (not counted as dropped); the
    /// rest stay in place, in order. Members that left the front since the peek (evicted by
    /// overflow, already counted in [`Self::dropped`], or removed by [`Self::pop_front`]) are
    /// already gone: they are skipped (and `keep` is not asked about them), so nothing is removed
    /// or counted twice. Returns the batch indices actually removed, ascending. Costs O(batch).
    /// Only one batch may be outstanding: removing a member from behind a kept one renumbers the
    /// items after it.
    pub fn settle_batch(
        &mut self,
        start_seq: u64,
        len: usize,
        mut keep: impl FnMut(usize) -> bool,
    ) -> Vec<usize> {
        // Items only leave the front by eviction or by [`Self::pop_front`] after the peek, so
        // the first `evicted` members are gone.
        let evicted = (self.head_seq.saturating_sub(start_seq) as usize).min(len);
        let present = (len - evicted).min(self.items.len());
        let head: Vec<T> = self.items.drain(..present).collect();
        let (mut removed, mut kept) = (Vec::new(), Vec::new());
        for (i, item) in head.into_iter().enumerate() {
            if keep(evicted + i) {
                kept.push(item);
            } else {
                removed.push(evicted + i);
            }
        }
        // Removed members at the very front advance the head; later ones just vanish.
        let leading = removed
            .iter()
            .enumerate()
            .take_while(|&(k, &i)| i == evicted + k)
            .count();
        self.head_seq += leading as u64;
        for item in kept.into_iter().rev() {
            self.items.push_front(item);
        }
        removed
    }

    /// The oldest item, if any.
    pub fn front(&self) -> Option<&T> {
        self.items.front()
    }

    /// Remove the oldest item (without counting it as dropped). Advances the head sequence like
    /// an eviction, so a batch peeked earlier is settled with that member already gone.
    pub fn pop_front(&mut self) -> Option<T> {
        let item = self.items.pop_front()?;
        self.head_seq += 1;
        Some(item)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Items evicted by overflow since creation.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_drops_oldest_when_full() {
        let mut q = BoundedQueue::new(3);
        for i in 1..=5 {
            q.push(i);
        }
        assert_eq!((q.len(), q.dropped()), (3, 2));
        assert_eq!(q.pop_batch(10), vec![3, 4, 5]);
        assert!(q.is_empty());
    }

    #[test]
    fn queue_pop_batch_respects_max_and_order() {
        let mut q = BoundedQueue::new(10);
        for i in 0..5 {
            q.push(i);
        }
        assert_eq!(q.pop_batch(2), vec![0, 1]);
        assert_eq!(q.front(), Some(&2));
        assert_eq!(q.pop_front(), Some(2));
        assert_eq!(q.len(), 2);
        assert_eq!(q.dropped(), 0);
    }

    #[test]
    fn queue_settle_removes_only_unkept_in_order() {
        let mut q = BoundedQueue::new(10);
        for i in 0..6 {
            q.push(i);
        }
        let seq = q.head_seq();
        assert_eq!(
            q.peek_batch(4).copied().collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert_eq!(q.len(), 6, "peeking removes nothing");
        let removed = q.settle_batch(seq, 4, |i| i == 1 || i == 3);
        assert_eq!(removed, vec![0, 2]);
        assert_eq!(q.pop_batch(10), vec![1, 3, 4, 5]);
        assert_eq!(q.dropped(), 0);
    }

    #[test]
    fn queue_settle_skips_members_evicted_in_flight() {
        let mut q = BoundedQueue::new(4);
        for i in 0..4 {
            q.push(i);
        }
        let seq = q.head_seq();
        let batch_len = q.peek_batch(3).count();
        // Overflow while the batch is "in flight": 0 and 1 are evicted and counted.
        q.push(4);
        q.push(5);
        assert_eq!(q.dropped(), 2);
        // Acknowledge everything: only the surviving member (2) is removed.
        let removed = q.settle_batch(seq, batch_len, |_| false);
        assert_eq!(removed, vec![2]);
        assert_eq!(q.dropped(), 2, "evicted members are not counted again");
        assert_eq!(q.pop_batch(10), vec![3, 4, 5]);
    }

    #[test]
    fn queue_settle_after_whole_batch_evicted_removes_nothing() {
        let mut q = BoundedQueue::new(2);
        q.push(0);
        q.push(1);
        let seq = q.head_seq();
        for i in 2..6 {
            q.push(i);
        }
        assert!(q.settle_batch(seq, 2, |_| false).is_empty());
        assert_eq!((q.len(), q.dropped()), (2, 4));
        assert_eq!(q.pop_batch(10), vec![4, 5]);
    }

    #[test]
    fn queue_settle_keeps_indices_relative_to_batch_after_eviction() {
        let mut q = BoundedQueue::new(4);
        for i in 0..4 {
            q.push(i);
        }
        let seq = q.head_seq();
        q.push(4); // evicts batch member 0
        // Batch index 1 (value 1) is retryable, 2 and 3 delivered.
        let removed = q.settle_batch(seq, 4, |i| i == 1);
        assert_eq!(removed, vec![2, 3]);
        assert_eq!(q.pop_batch(10), vec![1, 4]);
    }

    #[test]
    fn queue_pop_front_settles_past_it_without_dropping_undelivered_items() {
        let mut q = BoundedQueue::new(10);
        for i in 0..3 {
            q.push(i);
        }
        let seq = q.head_seq();
        assert_eq!(
            q.peek_batch(2).copied().collect::<Vec<_>>(),
            vec![0, 1],
            "the peeked batch is 0 and 1"
        );
        // Member 0 leaves the front by a path that does not settle through `settle_batch`.
        assert_eq!(q.pop_front(), Some(0));
        // The batch is acknowledged as a whole: only member 1 may be removed, and 2 was never
        // part of it.
        let removed = q.settle_batch(seq, 2, |_| false);
        assert_eq!(removed, vec![1]);
        assert_eq!(q.pop_batch(10), vec![2], "an undelivered item survives");
        assert_eq!(q.dropped(), 0);
    }

    #[test]
    fn queue_zero_capacity_holds_one() {
        let mut q = BoundedQueue::new(0);
        q.push("a");
        q.push("b");
        assert_eq!(q.pop_batch(5), vec!["b"]);
        assert_eq!(q.dropped(), 1);
    }
}
