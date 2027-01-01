//! Fuzz the production LSAPI packet reader (the one that parses every lsphp
//! response) on a whole packet stream. The packets it yields must not depend on how
//! the bytes were split across socket reads, and must be the packets a reference decoder
//! written apart from it ([`decode`]) finds in the same bytes.
#![no_main]

use hj_lsapi::proto::{HOST_LSAPI_ENDIAN, MAX_PACKET_LEN};
use libfuzzer_sys::fuzz_target;

thread_local! {
    static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("runtime");
}

type Packets = (Vec<(u8, bool, Vec<u8>)>, bool);

fn read(chunks: Vec<Vec<u8>>) -> Packets {
    RUNTIME.with(|runtime| runtime.block_on(hj_lsapi::handler::fuzz_read_packets(chunks)))
}

/// Every packet in `wire`, and whether what follows the last one is not a packet: a header
/// that cannot be one, or a packet cut short.
fn decode(mut wire: &[u8]) -> Packets {
    let mut packets = Vec::new();
    while let [b'L', b'S', ptype @ 1..=9, flag, a, b, c, d, ..] = *wire {
        // The sender's byte order is this host's unless its flag differs from ours.
        let little_endian = flag & 1 == HOST_LSAPI_ENDIAN;
        let len = if little_endian {
            u32::from_le_bytes([a, b, c, d])
        } else {
            u32::from_be_bytes([a, b, c, d])
        } as usize;
        if len > MAX_PACKET_LEN {
            break;
        }
        let Some(body) = wire.get(8..len) else {
            break;
        };
        packets.push((ptype, little_endian, body.to_vec()));
        wire = &wire[len..];
    }
    (packets, !wire.is_empty())
}

fuzz_target!(|data: &[u8]| {
    let Some((&split, wire)) = data.split_first() else {
        return;
    };
    let whole = read(vec![wire.to_vec()]);
    let step = usize::from(split % 32) + 1;
    let pieces = read(wire.chunks(step).map(<[u8]>::to_vec).collect());
    assert_eq!(whole, pieces, "packets depend on how the bytes arrived");

    assert_eq!(
        whole,
        decode(wire),
        "the reader and the reference decoder disagree"
    );
});
