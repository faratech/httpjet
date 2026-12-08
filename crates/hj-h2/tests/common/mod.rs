use hj_h2::frame::{self, FrameHeader};
use hj_h2::hpack::Encoder;
use tokio::io::AsyncReadExt;

pub async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<(FrameHeader, Vec<u8>)> {
    let mut h = [0u8; FrameHeader::LEN];
    r.read_exact(&mut h).await.ok()?;
    let hdr = FrameHeader::parse(&h).unwrap();
    let mut p = vec![0u8; hdr.length as usize];
    r.read_exact(&mut p).await.ok()?;
    Some((hdr, p))
}

#[allow(dead_code)]
pub fn get(enc: &mut Encoder, wire: &mut Vec<u8>, sid: u32) {
    let mut block = Vec::new();
    enc.encode_header(&mut block, ":method", "GET");
    enc.encode_header(&mut block, ":path", "/");
    enc.encode_header(&mut block, ":scheme", "https");
    enc.encode_header(&mut block, ":authority", "example.com");
    frame::write_frame(
        wire,
        frame::kind::HEADERS,
        frame::flags::END_HEADERS | frame::flags::END_STREAM,
        sid,
        &block,
    );
}
