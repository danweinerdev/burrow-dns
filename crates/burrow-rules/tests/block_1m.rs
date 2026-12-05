//! Memory and correctness check for 1M blocklist entries.
//! Lives in an integration test because it installs a counting global allocator.
//! Run: `cargo test -p burrow-rules --release --test block_1m -- --ignored block_1m`

use std::alloc::System;
use std::sync::{Mutex, MutexGuard};

use burrow_rules::block::{BlockSet, SourceId, parse_list};
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

#[global_allocator]
static ALLOC: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The tests measure the global allocator, so only one may run at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn name(n: u32) -> String {
    format!("ads-{n}.tracker{}.example.com", n % 97)
}

#[test]
#[ignore]
fn block_1m() {
    let _serial = serial();
    const N: u32 = 1_000_000;
    let mut text = String::new();
    for n in 0..N {
        text.push_str("0.0.0.0 ");
        text.push_str(&name(n));
        text.push('\n');
    }
    let parsed = parse_list(&text);
    assert_eq!(parsed.entries(), N as usize);
    let avg = parsed.names().map(str::len).sum::<usize>() / N as usize;
    drop(text);

    // Live heap before the set exists, excluding the parsed input (consumed by build).
    let before = ALLOC.stats();
    let in_use_before = before.bytes_allocated - before.bytes_deallocated;
    let input_bytes: usize = parsed.names().map(|s| s.len()).sum::<usize>()
        + parsed.entries() * std::mem::size_of::<Box<str>>();

    let set = BlockSet::build([(SourceId(0), parsed)]);

    let after = ALLOC.stats();
    let in_use_after = after.bytes_allocated - after.bytes_deallocated;
    let set_heap = in_use_after.saturating_sub(in_use_before.saturating_sub(input_bytes));
    println!(
        "avg name {avg} B; measured heap for 1M entries: {:.1} MB (self-reported {:.1} MB)",
        set_heap as f64 / 1e6,
        set.heap_bytes() as f64 / 1e6
    );
    assert!(set_heap < 100_000_000, "heap {set_heap}");
    assert_eq!(set.len(), N as usize);

    for n in 0..N {
        assert_eq!(set.contains(&name(n)), Some(SourceId(0)), "present {n}");
        assert_eq!(set.contains(&format!("absent-{n}.example.org")), None);
    }
}

/// Live heap (allocated minus freed) in bytes.
fn live() -> usize {
    let s = ALLOC.stats();
    s.bytes_allocated - s.bytes_deallocated
}

/// Heap cost of the keep-previous form at 1M names, in the two shapes that matter: a list nothing
/// shadows (the common case) retains nothing, and a list another list shadows in full retains a
/// name plus one separator byte per name. Run with the same command as `block_1m`.
#[test]
#[ignore]
fn block_1m_retained() {
    let _serial = serial();
    const N: u32 = 1_000_000;

    let mut first = String::new();
    let mut second = String::new();
    for n in 0..N {
        first.push_str("0.0.0.0 ");
        first.push_str(&name(n));
        first.push('\n');
        second.push_str("0.0.0.0 ");
        second.push_str(&name(n));
        second.push('\n');
    }
    let a = parse_list(&first);
    let b = parse_list(&second);
    assert_eq!((a.entries(), b.entries()), (N as usize, N as usize));
    drop((first, second));

    // The second list lists exactly the first list's names, so the set attributes every name to
    // the first source: the worst case for retention.
    let set = BlockSet::build([(SourceId(0), &a), (SourceId(1), &b)]);
    assert_eq!(set.len(), N as usize);
    let nothing = a.shadowed(&set, SourceId(0));
    assert!(
        nothing.is_empty() && nothing.heap_bytes() == 0,
        "a list no earlier list shadows retains nothing"
    );

    // What the previous state kept: the whole parse, one `Box<str>` per name (pointer plus length
    // plus allocator rounding on top of the name).
    let before = live();
    let full = b.clone();
    let full_spent = live() - before;
    assert_eq!(full.names().count(), N as usize);
    drop(full);

    // What it keeps now: only the shadowed names, `name + '\n'` each, in one allocation.
    let before = live();
    let kept = b.shadowed(&set, SourceId(1));
    let spent = live() - before;
    assert_eq!(kept.len(), N as usize);
    let name_bytes: usize = b.names().map(str::len).sum();
    // Exactly the name bytes plus one separator per name: no pointer, length or malloc overhead.
    assert!(
        kept.heap_bytes() <= name_bytes + N as usize,
        "arena {} vs {} + {N}",
        kept.heap_bytes(),
        name_bytes
    );
    assert!(
        spent <= name_bytes + N as usize + 8192,
        "allocated {spent} for {} shadowed names",
        kept.len()
    );
    assert!(
        kept.heap_bytes() < full_spent,
        "smaller than a retained parse"
    );

    // Set (1M names) plus the worst-case retained form must leave most of the PRD's 512 MB for the
    // process and a full 100k-entry cache: a quarter of the budget is the bound.
    let total = set.heap_bytes() + kept.heap_bytes();
    println!(
        "retained: whole parse {:.1} MB, compact shadowed form {:.1} MB, unshadowed list 0.0 MB; \
         set {:.1} MB; set + worst-case retained {:.1} MB",
        full_spent as f64 / 1e6,
        kept.heap_bytes() as f64 / 1e6,
        set.heap_bytes() as f64 / 1e6,
        total as f64 / 1e6
    );
    assert!(total < 120_000_000, "set + retained {total}");
}
