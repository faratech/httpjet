//! One copy in RAM of each long header line that many pages repeat.
//!
//! Most of a page's metadata block is headers, and most long ones (policies, preload lists)
//! are the same on every page of a site. The index keeps one copy of those and a pointer to
//! it in each page. Files are not affected: [`MetaBlock::whole`] gives back the exact block.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::Mutex;
use rustc_hash::FxBuildHasher;

/// Encoded lines (name, value and their two lengths) shorter than this stay in their page.
const MIN_LINE: usize = 48;
/// Charged for a shared line beside its bytes: two allocations and a slot of the table.
const LINE_OVERHEAD: u64 = 96;
/// Sets of four slots for the lines that one page has.
const SEEN: usize = 1024;

/// The pointer stays 8 bytes wide, for there is one in every page.
type Line = Arc<Box<[u8]>>;

struct Table {
    lines: HashMap<u64, Line, FxBuildHasher>,
    /// The hashes of a line and of the page that had it last. A line is shared once another
    /// page has it, so what only one page has (its own URL, for example) does not fill the
    /// table, however often that page is stored. Newest first in each set: with one slot for
    /// a hash, two lines of every page could push each other out for good.
    seen: Box<[[(u64, u64); 4]]>,
}

/// The shared lines of one page store.
pub(crate) struct SharedLines {
    /// Taken to store a page and to drop one, never to read one. So a hit takes it only when
    /// it evicts: the first hit decodes a page's headers, which can make it outgrow its shard.
    /// A shard may be locked then. Nothing else is locked while this is held.
    table: Mutex<Table>,
    /// Seeded per process: a client cannot choose two lines with one hash.
    hasher: RandomState,
    /// The bytes the lines take now.
    pub used: Arc<AtomicU64>,
    max_bytes: u64,
}

impl SharedLines {
    /// Lines may take `max_bytes` in all; further ones stay in their pages.
    pub fn new(max_bytes: u64) -> Arc<Self> {
        Arc::new(SharedLines {
            table: Mutex::new(Table {
                lines: HashMap::default(),
                seen: vec![[(0, 0); 4]; SEEN].into(),
            }),
            hasher: RandomState::new(),
            used: Arc::default(),
            max_bytes,
        })
    }

    /// What the index keeps for the page with this key hash and metadata block.
    pub fn pack(self: &Arc<Self>, page: u64, block: Bytes) -> MetaBlock {
        let (front, all) = crate::diskstore::header_lines(&block).unwrap_or_default();
        let all: Vec<(&[u8], Option<u64>)> = all
            .into_iter()
            .map(|text| {
                let long = text.len() >= MIN_LINE;
                (text, long.then(|| self.hasher.hash_one(text)))
            })
            .collect();
        let (mut own, mut gaps, mut lines) = (Vec::from(front), Vec::new(), Vec::new());
        let mut last = 0;
        let mut table = self.table.lock();
        for (text, hash) in all {
            if let Some(line) = hash.and_then(|hash| self.share(&mut table, page, hash, text)) {
                gaps.extend_from_slice(&((own.len() - last) as u32).to_le_bytes());
                last = own.len();
                lines.push(line);
            } else {
                own.extend_from_slice(text);
            }
        }
        drop(table);
        let own = if lines.is_empty() {
            block
        } else {
            [own, gaps].concat().into()
        };
        MetaBlock {
            own,
            lines: lines.into(),
            table: self.clone(),
        }
    }

    fn share(&self, table: &mut Table, page: u64, hash: u64, text: &[u8]) -> Option<Line> {
        if let Some(line) = table.lines.get(&hash) {
            return (***line == *text).then(|| line.clone());
        }
        let set = table.seen.get_mut(hash as usize % SEEN)?;
        let seen = set.iter().any(|&(line, by)| line == hash && by != page);
        let mut next = [(hash, page); 4];
        let others = set.iter().filter(|(line, _)| *line != hash);
        for (slot, other) in next.iter_mut().skip(1).zip(others) {
            *slot = *other;
        }
        *set = next;
        let cost = text.len() as u64 + LINE_OVERHEAD;
        if !seen || self.used.load(Ordering::Relaxed) + cost > self.max_bytes {
            return None;
        }
        let line = Arc::new(Box::from(text));
        table.lines.insert(hash, Arc::clone(&line));
        self.used.fetch_add(cost, Ordering::Relaxed);
        Some(line)
    }
}

/// A page's metadata block in the index: the block without its shared lines, then for each
/// of those the number of own bytes (a `u32`) between it and the one before.
pub(crate) struct MetaBlock {
    own: Bytes,
    lines: Box<[Line]>,
    table: Arc<SharedLines>,
}

impl MetaBlock {
    /// The block up to its first header at least, which is all
    /// [`meta_identity`](crate::diskstore::meta_identity) reads.
    pub fn front(&self) -> &Bytes {
        &self.own
    }

    /// Heap of this page alone; the lines are charged once, in `used`.
    pub fn ram_bytes(&self) -> u64 {
        (self.own.len() + size_of_val(&*self.lines)) as u64
    }

    /// The exact block this was packed from.
    pub fn whole(&self) -> Bytes {
        if self.lines.is_empty() {
            return self.own.clone();
        }
        let (mut own, gaps) = self.own.split_at(self.own.len() - 4 * self.lines.len());
        let shared: usize = self.lines.iter().map(|line| line.len()).sum();
        let mut block = Vec::with_capacity(own.len() + shared);
        for (gap, line) in gaps.as_chunks().0.iter().zip(&self.lines) {
            let (before, after) = own.split_at(u32::from_le_bytes(*gap) as usize);
            block.extend_from_slice(before);
            block.extend_from_slice(line);
            own = after;
        }
        block.extend_from_slice(own);
        block.into()
    }
}

impl Drop for MetaBlock {
    fn drop(&mut self) {
        if self.lines.is_empty() {
            return;
        }
        // References to a line are only made and given back under this lock.
        let mut table = self.table.table.lock();
        for line in std::mem::take(&mut self.lines) {
            // The table's own and this one: no other page has the line.
            if Arc::strong_count(&line) == 2 {
                table.lines.remove(&self.table.hasher.hash_one(&**line));
                let cost = line.len() as u64 + LINE_OVERHEAD;
                self.table.used.fetch_sub(cost, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
impl SharedLines {
    /// Run `f` while nobody else can share or give back a line.
    pub fn while_locked(&self, f: impl FnOnce()) {
        let _table = self.table.lock();
        f();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block with these header values, as the store encodes it.
    fn block(path: &str, values: &[&str]) -> Bytes {
        let key = crate::PageCacheKey::public(1, true, "h", path, "a=b");
        let lp = |out: &mut Vec<u8>, text: &str| {
            out.extend_from_slice(&(text.len() as u32).to_le_bytes());
            out.extend_from_slice(text.as_bytes());
        };
        let mut out = key.vhost_id.to_le_bytes().to_vec();
        out.push(1);
        for text in ["h", path, "a=b", "", path, "lang", "de"] {
            lp(&mut out, text);
        }
        out.extend_from_slice(&1u16.to_le_bytes());
        lp(&mut out, &"a long tag is no header line ".repeat(4));
        out.extend_from_slice(&(values.len() as u16).to_le_bytes());
        for value in values {
            lp(&mut out, "x-name");
            lp(&mut out, value);
        }
        crate::diskstore::decode_meta(&out, 0).unwrap();
        out.into()
    }

    fn used(lines: &SharedLines) -> u64 {
        assert_eq!(
            lines
                .table
                .lock()
                .lines
                .values()
                .fold(0, |sum, line| { sum + line.len() as u64 + LINE_OVERHEAD }),
            lines.used.load(Ordering::Relaxed)
        );
        lines.used.load(Ordering::Relaxed)
    }

    #[test]
    fn a_repeated_line_is_kept_once_until_its_last_page_goes() {
        let lines = SharedLines::new(1 << 20);
        let (a, b) = ("policy ".repeat(40), "preload ".repeat(30));
        let own = "only on this page ".repeat(9);
        let values = [&*a, "short", &*b, "", &*a];
        let first = lines.pack(1, block("/1", &[&*a, &*b, &*own]));
        assert_eq!((used(&lines), first.lines.len()), (0, 0), "seen once");
        let second = lines.pack(2, block("/2", &values));
        let kept = used(&lines);
        assert_eq!(second.lines.len(), 3);
        assert_eq!(
            kept,
            (a.len() + b.len() + 2 * 14) as u64 + 2 * LINE_OVERHEAD
        );
        let third = lines.pack(3, block("/3", &[&*b, &*a]));
        assert_eq!(used(&lines), kept, "a third page adds nothing");
        assert_eq!(first.whole(), block("/1", &[&*a, &*b, &*own]));
        assert_eq!(second.whole(), block("/2", &values));
        assert_eq!(third.whole(), block("/3", &[&*b, &*a]));
        assert!(third.ram_bytes() < 300 && second.ram_bytes() < 300);
        drop(second);
        assert_eq!(used(&lines), kept);
        drop((first, third));
        assert_eq!(used(&lines), 0);
    }

    #[test]
    fn a_page_does_not_share_a_line_with_itself() {
        let lines = SharedLines::new(1 << 20);
        let own = "only on this page ".repeat(9);
        let twice = block("/1", &[&own, &own]);
        let first: Vec<_> = (0..3).map(|_| lines.pack(1, twice.clone())).collect();
        assert_eq!(used(&lines), 0, "stored three times, and twice in each");
        let other = lines.pack(2, block("/2", &[&own]));
        assert_eq!((other.lines.len(), first[0].lines.len()), (1, 0));
        assert_eq!(first[2].whole(), twice);
    }

    /// Lines that come together on every page do not keep each other out.
    #[test]
    fn lines_of_one_page_with_one_place_are_both_shared() {
        let lines = SharedLines::new(1 << 20);
        let line = |n: usize| format!("a policy of its own, number {n:09}, for every page");
        let place = |n| {
            let block = block("/", &[&line(n)]);
            let text = crate::diskstore::header_lines(&block).unwrap().1[0];
            lines.hasher.hash_one(text) % 4096
        };
        let other = (1..).find(|&n| place(n) == place(0)).unwrap();
        let (a, b) = (line(0), line(other));
        lines.pack(1, block("/1", &[&a, &b]));
        assert_eq!(lines.pack(2, block("/2", &[&a, &b])).lines.len(), 2);
    }

    /// The hash is seeded and 64 bits wide, so the test puts the other line in place itself.
    #[test]
    fn a_line_with_the_hash_of_another_stays_in_its_page() {
        let lines = SharedLines::new(1 << 20);
        let (one, two) = ("policy one ".repeat(9), "policy two ".repeat(9));
        let one = block("/1", &[&one]);
        let two = block("/2", &[&two]);
        let text = |block| Box::from(crate::diskstore::header_lines(block).unwrap().1[0]);
        let hash = lines.hasher.hash_one(&*text(&two));
        lines.table.lock().lines.insert(hash, Arc::new(text(&one)));
        for page in 0..3 {
            let packed = lines.pack(page, two.clone());
            assert_eq!((packed.whole(), packed.lines.len()), (two.clone(), 0));
        }
    }

    #[test]
    fn no_set_of_pages_takes_more_than_the_limit() {
        const LIMIT: u64 = 64 << 10;
        let lines = SharedLines::new(LIMIT);
        let huge = "h".repeat(2 * LIMIT as usize);
        let mut pages = Vec::new();
        for n in 0..2000 {
            // Two pages for every line, so that each would be worth sharing.
            let value = format!("{n:08}").repeat(6 + n as usize % 40);
            for twin in 0..2 {
                let block = block(&format!("/{n}/{twin}"), &[&value, &huge]);
                let page = lines.pack(2 * n + twin, block.clone());
                assert_eq!(page.whole(), block);
                pages.push(page);
            }
            assert!(used(&lines) <= LIMIT);
        }
        assert!(used(&lines) > LIMIT / 2);
        drop(pages);
        assert_eq!(used(&lines), 0);
    }

    #[test]
    fn threads_that_share_and_drop_lines_leave_nothing_behind() {
        let lines = SharedLines::new(1 << 20);
        std::thread::scope(|s| {
            for t in 0..8usize {
                let lines = &lines;
                s.spawn(move || {
                    let mut pages = std::collections::VecDeque::new();
                    for n in 0..4000 {
                        let value = |k: usize| format!("{:02}", (n * k + t) % 7).repeat(30);
                        let block = block(&format!("/{t}/{n}"), &[&value(1), &value(3)]);
                        let page = lines.pack((t * 4000 + n) as u64, block.clone());
                        assert_eq!(page.whole(), block);
                        pages.push_back(page);
                        if pages.len() > n % 5 {
                            pages.pop_front();
                        }
                    }
                });
            }
        });
        assert_eq!(used(&lines), 0);
    }
}
