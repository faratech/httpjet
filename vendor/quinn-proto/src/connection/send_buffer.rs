use std::{collections::VecDeque, ops::Range};

use bytes::{Buf, Bytes};

use crate::{range_set::RangeSet, VarInt};

// Keep a small descriptor array for the next stream. The connection
// recycles at most 64 send streams. No payload bytes remain in these slots.
const REUSABLE_SEGMENTS: usize = 4;

/// Buffer of outgoing retransmittable stream data
#[derive(Default, Debug)]
pub(super) struct SendBuffer {
    /// Data queued by the application but not yet acknowledged. May or may not have been sent.
    unacked_segments: VecDeque<Bytes>,
    /// Total size of `unacked_segments`
    unacked_len: usize,
    /// Acknowledged bytes removed from the first segment's view but still held by its allocation
    front_trimmed: usize,
    /// The first offset that hasn't been written by the application, i.e. the offset past the end of `unacked`
    offset: u64,
    /// The first offset that hasn't been sent
    ///
    /// Always lies in (offset - unacked.len())..offset
    unsent: u64,
    /// Acknowledged ranges which couldn't be discarded yet as they don't include the earliest
    /// offset in `unacked`
    // TODO: Recover storage from these by compacting (#700)
    acks: RangeSet,
    /// Previously transmitted ranges deemed lost
    retransmits: RangeSet,
    /// Segment `get` found last
    ///
    /// Data is mostly sent in order, so lookups start there rather than walk the whole buffer.
    /// `ack` keeps its offset at or above the first unacknowledged offset.
    cursor: Cursor,
}

impl SendBuffer {
    /// Construct an empty buffer at the initial offset
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Keep only small descriptor arrays across pooled stream reuse.
    pub(super) fn clear(&mut self) {
        if self.unacked_segments.capacity() > REUSABLE_SEGMENTS {
            self.unacked_segments = VecDeque::new();
        } else {
            self.unacked_segments.clear();
        }
        self.unacked_len = 0;
        self.front_trimmed = 0;
        self.offset = 0;
        self.unsent = 0;
        self.acks = RangeSet::new();
        self.retransmits = RangeSet::new();
        self.cursor = Cursor::default();
    }

    /// Append application data to the end of the stream
    pub(super) fn write(&mut self, data: Bytes) {
        self.unacked_len += data.len();
        self.offset += data.len() as u64;
        self.unacked_segments.push_back(data);
    }

    /// Discard a range of acknowledged stream data
    pub(super) fn ack(&mut self, mut range: Range<u64>) {
        // Clamp the range to data which is still tracked
        let base_offset = self.offset - self.unacked_len as u64;
        range.start = base_offset.max(range.start);
        range.end = base_offset.max(range.end);

        if range.start == base_offset && self.acks.is_empty() {
            // Acknowledgements mostly arrive in order: skip the range set
            self.advance((range.end - range.start) as usize);
            return;
        }

        self.acks.insert(range);

        while self.acks.min() == Some(self.offset - self.unacked_len as u64) {
            let prefix = self.acks.pop_min().unwrap();
            self.advance((prefix.end - prefix.start) as usize);
        }
    }

    /// Compute the next range to transmit on this stream and update state to account for that
    /// transmission.
    ///
    /// `max_len` here includes the space which is available to transmit the
    /// offset and length of the data to send. The caller has to guarantee that
    /// there is at least enough space available to write maximum-sized metadata
    /// (8 byte offset + 8 byte length).
    ///
    /// The method returns a tuple:
    /// - The first return value indicates the range of data to send
    /// - The second return value indicates whether the length needs to be encoded
    ///   in the STREAM frames metadata (`true`), or whether it can be omitted
    ///   since the selected range will fill the whole packet.
    pub(super) fn poll_transmit(&mut self, mut max_len: usize) -> (Range<u64>, bool) {
        debug_assert!(max_len >= 8 + 8);
        let mut encode_length = false;

        if let Some(range) = self.retransmits.pop_min() {
            // Retransmit sent data

            // When the offset is known, we know how many bytes are required to encode it.
            // Offset 0 requires no space
            if range.start != 0 {
                max_len -= VarInt::size(unsafe { VarInt::from_u64_unchecked(range.start) });
            }
            if range.end - range.start < max_len as u64 {
                encode_length = true;
                max_len -= 8;
            }

            let end = range.end.min((max_len as u64).saturating_add(range.start));
            if end != range.end {
                self.retransmits.insert(end..range.end);
            }
            return (range.start..end, encode_length);
        }

        // Transmit new data

        // When the offset is known, we know how many bytes are required to encode it.
        // Offset 0 requires no space
        if self.unsent != 0 {
            max_len -= VarInt::size(unsafe { VarInt::from_u64_unchecked(self.unsent) });
        }
        if self.offset - self.unsent < max_len as u64 {
            encode_length = true;
            max_len -= 8;
        }

        let end = self
            .offset
            .min((max_len as u64).saturating_add(self.unsent));
        let result = self.unsent..end;
        self.unsent = end;
        (result, encode_length)
    }

    /// Returns data which is associated with a range
    ///
    /// This function can return a subset of the range, if the data is stored
    /// in noncontiguous fashion in the send buffer. In this case callers
    /// should call the function again with an incremented start offset to
    /// retrieve more data.
    pub(super) fn get(&mut self, offsets: Range<u64>) -> &[u8] {
        let base_offset = self.offset - self.unacked_len as u64;
        debug_assert!(
            offsets.start >= base_offset,
            "acknowledged data requested: {offsets:?}, base {base_offset}"
        );
        if offsets.start < base_offset {
            return &[];
        }

        // New data follows the segment found last; retransmits of earlier data walk from the front
        let mut cursor = match self.cursor {
            cursor if cursor.offset <= offsets.start => cursor,
            _ => Cursor {
                index: 0,
                offset: base_offset,
            },
        };
        while let Some(segment) = self.unacked_segments.get(cursor.index) {
            if offsets.start < cursor.offset + segment.len() as u64 {
                self.cursor = cursor;
                let segment = &self.unacked_segments[cursor.index];
                let start = (offsets.start - cursor.offset) as usize;
                let end = (offsets.end - cursor.offset) as usize;

                return &segment[start..end.min(segment.len())];
            }
            cursor.offset += segment.len() as u64;
            cursor.index += 1;
        }

        &[]
    }

    /// Drop `to_advance` bytes from the front of the unacknowledged data
    fn advance(&mut self, mut to_advance: usize) {
        self.unacked_len -= to_advance;
        while to_advance > 0 {
            let front = self
                .unacked_segments
                .front_mut()
                .expect("Expected buffered data");

            if front.len() <= to_advance {
                to_advance -= front.len();
                self.unacked_segments.pop_front();
                self.front_trimmed = 0;
                self.cursor.index = self.cursor.index.saturating_sub(1);

                if self.unacked_segments.capacity() > REUSABLE_SEGMENTS
                    && self.unacked_segments.len() * 4 < self.unacked_segments.capacity()
                {
                    self.unacked_segments.shrink_to(REUSABLE_SEGMENTS);
                }
            } else {
                front.advance(to_advance);
                self.front_trimmed += to_advance;
                to_advance = 0;
            }
        }
        if self.cursor.index == 0 {
            self.cursor.offset = self.offset - self.unacked_len as u64;
        }
    }

    /// Release abandoned data while preserving the final offset for RESET_STREAM
    pub(super) fn discard(&mut self) {
        *self = Self {
            offset: self.offset,
            unsent: self.offset,
            ..Self::default()
        };
    }

    /// Queue a range of sent but unacknowledged data to be retransmitted
    pub(super) fn retransmit(&mut self, range: Range<u64>) {
        debug_assert!(range.end <= self.unsent, "unsent data can't be lost");
        self.retransmits.insert(range);
    }

    pub(super) fn retransmit_all_for_0rtt(&mut self) {
        debug_assert_eq!(self.offset, self.unacked_len as u64);
        self.unsent = 0;
    }

    /// First stream offset unwritten by the application, i.e. the offset that the next write will
    /// begin at
    pub(super) fn offset(&self) -> u64 {
        self.offset
    }

    /// First byte after the contiguous acknowledged prefix. Unlike buffered(),
    /// a partially consumed allocation counts only its remaining bytes.
    pub(super) fn acknowledged_offset(&self) -> u64 {
        self.offset - self.unacked_len as u64
    }

    /// Whether all sent data has been acknowledged
    pub(super) fn is_fully_acked(&self) -> bool {
        self.unacked_len == 0
    }

    /// Whether there's data to send
    ///
    /// There may be sent unacknowledged data even when this is false.
    pub(super) fn has_unsent_data(&self) -> bool {
        self.unsent != self.offset || !self.retransmits.is_empty()
    }

    /// Bytes written but never sent, or `None` if sent data waits for retransmission
    pub(super) fn never_sent(&self) -> Option<u64> {
        self.retransmits
            .is_empty()
            .then_some(self.offset - self.unsent)
    }

    /// Bytes still retained from application writes, including acknowledged data
    pub(super) fn buffered(&self) -> u64 {
        (self.unacked_len + self.front_trimmed) as u64
    }
}

/// Position of a segment in `SendBuffer::unacked_segments`
#[derive(Default, Debug, Clone, Copy)]
struct Cursor {
    /// Index in `unacked_segments`
    index: usize,
    /// Stream offset of the segment's first byte
    offset: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_with_length() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => 13 byte data isn't enough
        // with 8 bytes reserved for length 11 payload bytes will fit
        assert_eq!(buf.poll_transmit(19), (0..11, true));
        assert_eq!(
            buf.poll_transmit(MSG.len() + 16 - 11),
            (11..MSG.len() as u64, true)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true)
        );
    }

    #[test]
    fn fragment_without_length() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with some extra data!";
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => can be filled by 34 bytes payload
        assert_eq!(buf.poll_transmit(19), (0..19, false));
        assert_eq!(
            buf.poll_transmit(MSG.len() - 19 + 1),
            (19..MSG.len() as u64, false)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true)
        );
    }

    #[test]
    fn reserves_encoded_offset() {
        let mut buf = SendBuffer::new();

        // Pretend we have more than 1 GB of data in the buffer
        let chunk: Bytes = Bytes::from_static(&[0; 1024 * 1024]);
        for _ in 0..1025 {
            buf.write(chunk.clone());
        }

        const SIZE1: u64 = 64;
        const SIZE2: u64 = 16 * 1024;
        const SIZE3: u64 = 1024 * 1024 * 1024;

        // Offset 0 requires no space
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        buf.retransmit(0..16);
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        let mut transmitted = 16u64;

        // Offset 16 requires 1 byte
        assert_eq!(
            buf.poll_transmit((SIZE1 - transmitted + 1) as usize),
            (transmitted..SIZE1, false)
        );
        buf.retransmit(transmitted..SIZE1);
        assert_eq!(
            buf.poll_transmit((SIZE1 - transmitted + 1) as usize),
            (transmitted..SIZE1, false)
        );
        transmitted = SIZE1;

        // Offset 64 requires 2 bytes
        assert_eq!(
            buf.poll_transmit((SIZE2 - transmitted + 2) as usize),
            (transmitted..SIZE2, false)
        );
        buf.retransmit(transmitted..SIZE2);
        assert_eq!(
            buf.poll_transmit((SIZE2 - transmitted + 2) as usize),
            (transmitted..SIZE2, false)
        );
        transmitted = SIZE2;

        // Offset 16384 requires requires 4 bytes
        assert_eq!(
            buf.poll_transmit((SIZE3 - transmitted + 4) as usize),
            (transmitted..SIZE3, false)
        );
        buf.retransmit(transmitted..SIZE3);
        assert_eq!(
            buf.poll_transmit((SIZE3 - transmitted + 4) as usize),
            (transmitted..SIZE3, false)
        );
        transmitted = SIZE3;

        // Offset 1GB requires 8 bytes
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false)
        );
        buf.retransmit(transmitted..transmitted + chunk.len() as u64);
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false)
        );
    }

    #[test]
    fn multiple_segments() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        const MSG_LEN: u64 = MSG.len() as u64;

        const SEG1: &[u8] = b"He";
        buf.write(SEG1.into());
        const SEG2: &[u8] = b"llo,";
        buf.write(SEG2.into());
        const SEG3: &[u8] = b" w";
        buf.write(SEG3.into());
        const SEG4: &[u8] = b"o";
        buf.write(SEG4.into());
        const SEG5: &[u8] = b"rld!";
        buf.write(SEG5.into());

        assert_eq!(aggregate_unacked(&buf), MSG);

        assert_eq!(buf.poll_transmit(16), (0..8, true));
        assert_eq!(buf.get(0..5), SEG1);
        assert_eq!(buf.get(2..8), SEG2);
        assert_eq!(buf.get(6..8), SEG3);

        assert_eq!(buf.poll_transmit(16), (8..MSG_LEN, true));
        assert_eq!(buf.get(8..MSG_LEN), SEG4);
        assert_eq!(buf.get(9..MSG_LEN), SEG5);

        assert_eq!(buf.poll_transmit(42), (MSG_LEN..MSG_LEN, true));

        // Now drain the segments
        buf.ack(0..1);
        assert_eq!(aggregate_unacked(&buf), &MSG[1..]);
        buf.ack(0..3);
        assert_eq!(aggregate_unacked(&buf), &MSG[3..]);
        buf.ack(3..5);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(7..9);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(4..7);
        assert_eq!(aggregate_unacked(&buf), &MSG[9..]);
        buf.ack(0..MSG_LEN);
        assert_eq!(aggregate_unacked(&buf), &[] as &[u8]);
    }

    #[test]
    fn reused_stream_forgets_the_previous_segment_cursor() {
        let mut buf = SendBuffer::new();
        buf.write(Bytes::from_static(b"ab"));
        buf.write(Bytes::from_static(b"cd"));
        assert_eq!(buf.get(2..4), b"cd");
        // A pooled send stream can be released before any ACKs arrive.
        buf.clear();
        buf.write(Bytes::from_static(b"012345"));
        assert_eq!(buf.get(2..6), b"2345");
        assert_eq!(buf.get(0..6), b"012345");
    }

    #[test]
    fn get_across_acks_and_retransmits() {
        let mut buf = SendBuffer::new();
        for segment in [&b"abc"[..], b"def", b"ghi", b"jkl"] {
            buf.write(segment.into());
        }
        assert_eq!(buf.poll_transmit(64), (0..12, true));

        assert_eq!(buf.get(7..12), b"hi");
        assert_eq!(buf.get(1..12), b"bc");
        assert_eq!(buf.get(10..12), b"kl");

        buf.ack(0..4);
        assert_eq!(buf.get(10..12), b"kl");
        assert_eq!(buf.get(4..12), b"ef");

        buf.ack(4..10);
        assert_eq!(buf.get(10..12), b"kl");
        buf.ack(10..11);
        assert_eq!(buf.get(11..12), b"l");
    }

    #[test]
    fn retransmit() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with extra data!";
        buf.write(MSG.into());
        // Transmit two frames
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (16..23, true));
        // Lose the first, but not the second
        buf.retransmit(0..16);
        // Ensure we only retransmit the lost frame, then continue sending fresh data
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (23..MSG.len() as u64, true));
        // Lose the second frame
        buf.retransmit(16..23);
        assert_eq!(buf.poll_transmit(16), (16..23, true));
    }

    #[test]
    fn ack() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..8, true));
        buf.ack(0..8);
        assert_eq!(aggregate_unacked(&buf), &MSG[8..]);
        assert_eq!(buf.acknowledged_offset(), 8);
    }

    #[test]
    fn ordered_ack_reuses_descriptors_and_releases_the_complete_backing() {
        let mut buf = SendBuffer::new();
        for _ in 0..50 {
            buf.write(Bytes::from_static(b"abc"));
            buf.write(Bytes::from_static(b"defgh"));
            assert_eq!(buf.poll_transmit(64).0, 0..8);
            buf.ack(0..0);
            buf.ack(0..2);
            assert_eq!(buf.acknowledged_offset(), 2);
            assert_eq!(buf.buffered(), 8);
            buf.ack(0..1);
            buf.ack(1..5);
            assert_eq!(buf.acknowledged_offset(), 5);
            assert_eq!(buf.buffered(), 5);
            assert_eq!(aggregate_unacked(&buf), b"fgh");
            buf.ack(5..8);
            assert!(buf.acks.is_empty() && buf.is_fully_acked());
            assert_eq!(buf.buffered(), 0);
            let slots = buf.unacked_segments.capacity();
            assert!((2..=REUSABLE_SEGMENTS).contains(&slots));
            buf.clear();
            assert_eq!(buf.unacked_segments.capacity(), slots);
            assert_eq!(buf.acknowledged_offset(), 0);
        }
        for _ in 0..256 {
            buf.write(Bytes::from_static(b"ab"));
        }
        assert!(buf.unacked_segments.capacity() > REUSABLE_SEGMENTS);
        buf.clear();
        assert!(buf.unacked_segments.capacity() <= REUSABLE_SEGMENTS);
        assert_eq!(buf.buffered(), 0);
    }

    #[test]
    fn reordered_and_overlapping_ack_ranges_match_the_byte_oracle() {
        let bytes: Vec<_> = (0..221u8).collect();
        for seed in 1..=32u64 {
            let mut buf = SendBuffer::new();
            for chunk in bytes.chunks(13) {
                buf.write(Bytes::copy_from_slice(chunk));
            }
            assert_eq!(buf.poll_transmit(512).0, 0..221);
            let mut positions: Vec<_> = (0..bytes.len()).collect();
            let mut state = seed;
            for i in (1..positions.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                positions.swap(i, (state >> 32) as usize % (i + 1));
            }
            let mut done = vec![false; bytes.len()];
            for i in positions {
                let stop = (i + 1 + (i % 7)).min(bytes.len());
                done[i..stop].fill(true);
                buf.ack(i as u64..stop as u64);
                let prefix = done.iter().position(|v| !*v).unwrap_or(bytes.len());
                assert_eq!(buf.acknowledged_offset(), prefix as u64);
                assert_eq!(aggregate_unacked(&buf), &bytes[prefix..]);
                assert_eq!(buf.buffered(), (bytes.len() - prefix / 13 * 13) as u64);
            }
            assert!(buf.is_fully_acked() && buf.acks.is_empty());
            assert_eq!(buf.buffered(), 0);
        }
    }

    #[test]
    fn reordered_ack() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with extra data!";
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (16..23, true));
        buf.ack(16..23);
        assert_eq!(aggregate_unacked(&buf), MSG);
        assert_eq!(buf.acknowledged_offset(), 0);
        buf.ack(0..16);
        assert_eq!(aggregate_unacked(&buf), &MSG[23..]);
        assert_eq!(buf.acknowledged_offset(), 23);
        assert!(buf.acks.is_empty());
    }

    #[test]
    fn ack_in_and_out_of_order() {
        let mut buf = SendBuffer::new();
        let data: Vec<u8> = (0..20_000u32).map(|n| (n * 7 % 251) as u8).collect();
        let mut written = 0;
        let mut acked = 0;
        for round in 0..400usize {
            let len = 1 + round * 13 % 97;
            if written + len <= data.len() {
                buf.write(Bytes::copy_from_slice(&data[written..written + len]));
                written += len;
            }
            let read = |buf: &mut SendBuffer, range: Range<u64>| {
                let mut start = range.start;
                let mut out = Vec::new();
                while start < range.end {
                    let piece = buf.get(start..range.end).to_vec();
                    assert!(!piece.is_empty(), "round {round}: nothing at {start}");
                    start += piece.len() as u64;
                    out.extend_from_slice(&piece);
                }
                out
            };
            let ahead = (acked + round * 31 % 150).min(written);
            assert_eq!(
                read(&mut buf, acked as u64..ahead as u64),
                &data[acked..ahead],
                "round {round}: from the front"
            );
            let back = acked + (ahead - acked) / 3;
            assert_eq!(
                read(&mut buf, back as u64..ahead as u64),
                &data[back..ahead],
                "round {round}: behind the last lookup"
            );
            if round % 3 == 0 {
                let skip = (acked + 5).min(written);
                let end = (skip + 40).min(written);
                buf.ack(skip as u64..end as u64);
                buf.ack(acked as u64..skip as u64);
                acked = end;
            } else {
                let end = (acked + round % 50).min(written);
                buf.ack(acked as u64..end as u64);
                acked = end;
            }
            assert_eq!(
                aggregate_unacked(&buf),
                &data[acked..written],
                "round {round}"
            );
        }
    }

    fn aggregate_unacked(buf: &SendBuffer) -> Vec<u8> {
        let mut result = Vec::new();
        for segment in buf.unacked_segments.iter() {
            result.extend_from_slice(&segment[..]);
        }
        result
    }
}
