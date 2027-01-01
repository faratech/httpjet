// Each test binary uses its own part of this.
#![allow(dead_code)]

use hj_h2::frame::{self, FrameHeader};
use hj_h2::hpack::Encoder;
use tokio::io::AsyncReadExt;

mod transport;

/// Serves one connection over `io` with the loop the server runs in production.
pub async fn serve<IO, S, F>(
    io: IO,
    service: S,
    config: hj_h2::server::Config,
    shutdown: Option<tokio_util::sync::CancellationToken>,
) -> std::io::Result<()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: Fn(hj_core::Request) -> F + Send + 'static,
    F: Future<Output = hj_core::Response> + 'static,
{
    transport::on_monoio(move || {
        hj_h2::server::serve_local_with_prefix(
            transport::Transport(io),
            Vec::new(),
            service,
            config,
            shutdown,
        )
    })
    .await
}

pub async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<(FrameHeader, Vec<u8>)> {
    let mut h = [0u8; FrameHeader::LEN];
    r.read_exact(&mut h).await.ok()?;
    let hdr = FrameHeader::parse(&h).unwrap();
    let mut p = vec![0u8; hdr.length as usize];
    r.read_exact(&mut p).await.ok()?;
    Some((hdr, p))
}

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
