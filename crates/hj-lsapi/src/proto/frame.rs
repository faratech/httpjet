//! LSAPI response packets: the packet header check ([`parse_packet_header`]), the rules for
//! what may precede the response head ([`before_head`]), and the RESP_HEADER parser
//! ([`RespHeader`] / [`parse_resp_header`]).
//!
//! The packet *builders* (BEGIN_REQUEST assembly) live in [`super::builder`];
//! the shared constants + [`PacketType`] come from the parent [`super`] module.

use bytes::Bytes;

use super::*;

/// The 8-byte header every LSAPI packet starts with, checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHead {
    pub ptype: PacketType,
    /// The length of the whole packet, these 8 bytes included.
    pub len: usize,
    /// How this packet's integers are read, its length included. lsphp writes them
    /// host-native (LE on every arch we run on) and flags them with this host's
    /// LSAPI_ENDIAN, so they are swapped ONLY on a true cross-endian mismatch (never for
    /// a co-located lsphp): see [`HOST_LSAPI_ENDIAN`].
    pub little_endian: bool,
}

/// Check a packet header. Every LSAPI reader goes through this one.
pub fn parse_packet_header(header: &[u8; PACKET_HEADER_LEN]) -> Result<PacketHead, &'static str> {
    let [b0, b1, ptype, flag, len @ ..] = *header;
    if [b0, b1] != [VERSION_B0, VERSION_B1] {
        return Err("lsapi bad magic");
    }
    let little_endian = flag & ENDIAN_BIT == HOST_LSAPI_ENDIAN;
    let len = if little_endian {
        u32::from_le_bytes(len)
    } else {
        u32::from_be_bytes(len)
    } as usize;
    if !(PACKET_HEADER_LEN..=MAX_PACKET_LEN).contains(&len) {
        return Err("lsapi implausible packet length");
    }
    let ptype = PacketType::from_u8(ptype).ok_or("lsapi unknown packet type")?;
    Ok(PacketHead {
        ptype,
        len,
        little_endian,
    })
}

/// What a packet that arrives before the response head means to the request.
#[derive(Debug, PartialEq, Eq)]
pub enum BeforeHead {
    /// RESP_HEADER: the response begins.
    Head,
    /// The worker behind the connection names itself.
    Pid(u32),
    /// PHP error output, to be logged.
    Stderr,
    /// An acknowledgement: read on.
    Ack,
    /// lsphp closed a kept-alive connection between two requests. lsapilib does that when
    /// more workers are busy than it allows, so it has not read the request just sent: it may
    /// be sent again on a fresh connection.
    Retired,
    /// The script may have run, so the request fails for good and the socket is closed.
    Fail(&'static str),
}

/// Judge a packet that arrives before the response head, for both LSAPI clients.
/// `first_packet`: nothing was read for this request before it. `reused`: the connection
/// already served a request. `accept_pid` starts out true: only the first STDERR packet, and
/// only ahead of an acknowledgement, can carry the worker's PID.
pub fn before_head(
    ptype: PacketType,
    body: &[u8],
    first_packet: bool,
    reused: bool,
    accept_pid: &mut bool,
) -> BeforeHead {
    match ptype {
        PacketType::RespHeader => BeforeHead::Head,
        PacketType::StderrStream => match lsapi_worker_pid(body) {
            Some(pid) if std::mem::take(accept_pid) => BeforeHead::Pid(pid),
            _ => {
                *accept_pid = false;
                BeforeHead::Stderr
            }
        },
        PacketType::ReqReceived => {
            *accept_pid = false;
            BeforeHead::Ack
        }
        PacketType::ConnClose if first_packet && reused => BeforeHead::Retired,
        PacketType::RespEnd | PacketType::ConnClose => {
            BeforeHead::Fail("lsapi response ended before headers")
        }
        PacketType::InternalError => BeforeHead::Fail("lsapi internal error"),
        // Body bytes or a request-side packet ahead of the header mean the peer is out of
        // step. Skipping one delivered a clean 200 missing its first chunk.
        PacketType::RespStream | PacketType::BeginRequest | PacketType::AbortRequest => {
            BeforeHead::Fail("lsapi response packet before headers")
        }
    }
}

fn lsapi_worker_pid(body: &[u8]) -> Option<u32> {
    let pid = body.strip_prefix(b"\0PID")?.try_into().ok()?;
    u32::try_from(i32::from_ne_bytes(pid))
        .ok()
        .filter(|pid| *pid > 0)
}

/// A received LSAPI packet: a type plus its whole body (without the 8-byte packet header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsapiFrame {
    pub ptype: PacketType,
    pub body: Bytes,
    /// How the body's int32/u16 fields are read: see [`PacketHead::little_endian`].
    pub little_endian: bool,
}

/// A parsed RESP_HEADER: the HTTP status code and the response header lines
/// (`(name, value)` pairs, with surrounding whitespace trimmed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespHeader {
    pub status: u16,
    /// Decoded STRAIGHT into `http` types (#316): the former `Vec<(String, String)>`
    /// forced a second parse+alloc pass in the handler, which discarded invalid
    /// entries anyway. Lines that are not valid UTF-8 or carry an invalid
    /// name/value are dropped here (a malformed value previously survived only as
    /// U+FFFD-mangled bytes and is now dropped with the line).
    pub headers: Vec<(http::HeaderName, http::HeaderValue)>,
}

/// Parse a RESP_HEADER packet body (everything after the 8-byte packet header).
///
/// `little_endian` selects how the int32/u16 fields are read; callers normally
/// pass `true` because the local server and lsphp run with the same endianness
/// Single-pass streaming parser for an LSAPI `RESP_HEADER` payload. Invokes
/// `on_header` for each valid header without allocating an intermediate `Vec`,
/// returning `(status_code, header_count_hint)`.
pub fn parse_resp_header_raw_into(
    mut body: &[u8],
    little_endian: bool,
    mut on_header: impl FnMut(&[u8], &[u8]) -> std::io::Result<()>,
) -> std::io::Result<(u16, usize)> {
    fn bad(msg: &str) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("LSAPI RESP_HEADER: {msg}"),
        )
    }
    if body.len() < 8 {
        return Err(bad("truncated resp_info"));
    }
    let rd_i32 = |b: &mut &[u8]| -> i32 {
        let v = if little_endian {
            i32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            i32::from_be_bytes([b[0], b[1], b[2], b[3]])
        };
        *b = &b[4..];
        v
    };
    let cnt = rd_i32(&mut body);
    let status = rd_i32(&mut body);
    if !(0..=4096).contains(&cnt) {
        return Err(bad("implausible header count"));
    }
    let cnt = cnt as usize;
    if !(0..=599).contains(&status) {
        return Err(bad("implausible status"));
    }

    let Some((lens, mut body)) = body.split_at_checked(cnt * 2) else {
        return Err(bad("truncated length array"));
    };
    let (lens, _) = lens.as_chunks::<2>();

    for &len in lens {
        let len = usize::from(if little_endian {
            u16::from_le_bytes(len)
        } else {
            u16::from_be_bytes(len)
        });
        if body.len() < len {
            return Err(bad("truncated header strings"));
        }
        let (line, rest) = body.split_at(len);
        body = rest;
        // strip a single trailing NUL that the length counts.
        let line = match line.last() {
            Some(0) => &line[..line.len() - 1],
            _ => line,
        };
        // Byte-level split: obs-text (0x80-0xFF) is legal in a value and LSWS passes it
        // raw, so a Latin-1 Location must not drop the header (#895).
        let (name, value) = match line.iter().position(|&b| b == b':') {
            Some(i) => {
                let (name, value) = line.split_at(i);
                (
                    name.trim_ascii(),
                    value.get(1..).unwrap_or_default().trim_ascii(),
                )
            }
            None => {
                // tolerate a bare line by treating it as a header with empty value
                if line.trim_ascii().is_empty() {
                    continue;
                }
                (line.trim_ascii(), &b""[..])
            }
        };
        on_header(name, value)?;
    }

    Ok((status as u16, cnt))
}

pub fn parse_resp_header_into(
    body: &[u8],
    little_endian: bool,
    mut on_header: impl FnMut(
        http::header::HeaderName,
        http::header::HeaderValue,
    ) -> std::io::Result<()>,
) -> std::io::Result<(u16, usize)> {
    parse_resp_header_raw_into(body, little_endian, |name, value| {
        if let (Ok(hn), Ok(hv)) = (
            http::header::HeaderName::from_bytes(name),
            http::header::HeaderValue::from_bytes(value),
        ) {
            on_header(hn, hv)?;
        }
        Ok(())
    })
}

/// and we always emit little-endian.
pub fn parse_resp_header(body: &[u8], little_endian: bool) -> std::io::Result<RespHeader> {
    let mut headers = Vec::new();
    let (status, _) = parse_resp_header_into(body, little_endian, |hn, hv| {
        headers.push((hn, hv));
        Ok(())
    })?;
    Ok(RespHeader { status, headers })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{BufMut, BytesMut};

    #[test]
    fn a_packet_header_is_checked_before_its_body_is_read() {
        let header = |magic: &[u8; 2], ptype: u8, flag: u8, len: [u8; 4]| {
            let mut header = [0; PACKET_HEADER_LEN];
            header[..2].copy_from_slice(magic);
            header[2..4].copy_from_slice(&[ptype, flag]);
            header[4..].copy_from_slice(&len);
            parse_packet_header(&header)
        };
        // lsphp on this host flags its little-endian packets with its own LSAPI_ENDIAN,
        // which is BIG on aarch64 (#1304); only the other flag swaps the bytes.
        let cross = HOST_LSAPI_ENDIAN ^ ENDIAN_BIT;
        let max = MAX_PACKET_LEN as u32;
        for len in [8, 9, 0x0102, max] {
            for ptype in 1..=9 {
                let head = |little_endian| PacketHead {
                    ptype: PacketType::from_u8(ptype).unwrap(),
                    len: len as usize,
                    little_endian,
                };
                let native = header(b"LS", ptype, HOST_LSAPI_ENDIAN, len.to_le_bytes());
                assert_eq!(native, Ok(head(true)));
                let swapped = header(b"LS", ptype, cross, len.to_be_bytes());
                assert_eq!(swapped, Ok(head(false)));
            }
        }
        let reject = |magic, ptype, len: u32| {
            header(magic, ptype, HOST_LSAPI_ENDIAN, len.to_le_bytes()).unwrap_err()
        };
        for len in [0, 7, max + 1, u32::MAX] {
            assert_eq!(reject(b"LS", 4, len), "lsapi implausible packet length");
        }
        for ptype in [0, 10, 255] {
            assert_eq!(reject(b"LS", ptype, 8), "lsapi unknown packet type");
        }
        for magic in [b"LT", b"XS", b"\0\0"] {
            assert_eq!(reject(magic, 4, 8), "lsapi bad magic");
        }
        // A little-endian length under the other flag is not silently accepted.
        assert!(header(b"LS", 4, cross, 8u32.to_le_bytes()).is_err());
    }

    #[test]
    fn packets_before_the_head_mean_the_same_to_every_client() {
        use BeforeHead::*;
        let ended = Fail("lsapi response ended before headers");
        let out_of_step = Fail("lsapi response packet before headers");
        for first in [false, true] {
            for reused in [false, true] {
                let judge = |ptype| before_head(ptype, b"", first, reused, &mut true);
                assert_eq!(judge(PacketType::RespHeader), Head);
                assert_eq!(judge(PacketType::StderrStream), Stderr);
                assert_eq!(judge(PacketType::ReqReceived), Ack);
                assert_eq!(judge(PacketType::RespEnd), ended);
                // Only a kept-alive connection closed before anything came back shows
                // that the request was not read (#1197).
                let close = if first && reused { &Retired } else { &ended };
                assert_eq!(&judge(PacketType::ConnClose), close);
                assert_eq!(
                    judge(PacketType::InternalError),
                    Fail("lsapi internal error")
                );
                assert_eq!(judge(PacketType::RespStream), out_of_step);
                assert_eq!(judge(PacketType::BeginRequest), out_of_step);
                assert_eq!(judge(PacketType::AbortRequest), out_of_step);
            }
        }
    }

    #[test]
    fn only_the_first_stderr_packet_can_name_the_worker() {
        let pid = |pid: i32| {
            let mut body = *b"\0PID\0\0\0\0";
            body[4..].copy_from_slice(&pid.to_ne_bytes());
            body
        };
        let stderr = |body: &[u8], accept_pid: &mut bool| {
            before_head(PacketType::StderrStream, body, true, true, accept_pid)
        };
        let accept = &mut true;
        assert_eq!(stderr(&pid(1234), accept), BeforeHead::Pid(1234));
        assert_eq!(stderr(&pid(1234), accept), BeforeHead::Stderr);
        for not_a_pid in [&pid(0)[..], &pid(-1), b"\0PIDshort", b"stderr!"] {
            let accept = &mut true;
            assert_eq!(stderr(not_a_pid, accept), BeforeHead::Stderr);
            assert_eq!(stderr(&pid(1234), accept), BeforeHead::Stderr);
        }
        let accept = &mut true;
        before_head(PacketType::ReqReceived, b"", true, true, accept);
        assert_eq!(stderr(&pid(1234), accept), BeforeHead::Stderr);
    }

    #[test]
    fn resp_header_parses() {
        // Build a RESP_HEADER body the way lsphp would (little-endian).
        let lines: [&str; 2] = [
            "Content-Type: text/html; charset=UTF-8",
            "X-Powered-By: PHP/8",
        ];
        let mut body = BytesMut::new();
        body.put_i32_le(lines.len() as i32); // m_cntHeaders
        body.put_i32_le(200); // m_status
        // length array: each line length includes trailing NUL
        for l in &lines {
            body.put_u16_le((l.len() + 1) as u16);
        }
        for l in &lines {
            body.extend_from_slice(l.as_bytes());
            body.put_u8(0);
        }

        let parsed = parse_resp_header(&body, true).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.headers.len(), 2);
        assert_eq!(parsed.headers[0].0.as_str(), "content-type");
        assert_eq!(parsed.headers[0].1, "text/html; charset=UTF-8");
        assert_eq!(parsed.headers[1].0.as_str(), "x-powered-by");
        assert_eq!(parsed.headers[1].1, "PHP/8");
    }

    // (#990) The length table is read in place: both byte orders, and a table or
    // string area cut short, behave as before.
    #[test]
    fn resp_header_reads_the_length_table_in_place() {
        let lines: [&str; 3] = ["Set-Cookie: a=1", "Set-Cookie: b=2", "X-LiteSpeed-Tag: T1"];
        let mut be = BytesMut::new();
        be.put_i32(lines.len() as i32);
        be.put_i32(200);
        for l in &lines {
            be.put_u16((l.len() + 1) as u16);
        }
        for l in &lines {
            be.extend_from_slice(l.as_bytes());
            be.put_u8(0);
        }
        let parsed = parse_resp_header(&be, false).unwrap();
        let seen: Vec<_> = parsed
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.to_str().unwrap()))
            .collect();
        assert_eq!(
            seen,
            [
                ("set-cookie", "a=1"),
                ("set-cookie", "b=2"),
                ("x-litespeed-tag", "T1")
            ]
        );

        let table_end = 8 + lines.len() * 2;
        let err = parse_resp_header(&be[..table_end - 1], false).unwrap_err();
        assert!(err.to_string().contains("truncated length array"), "{err}");
        let err = parse_resp_header(&be[..be.len() - 1], false).unwrap_err();
        assert!(
            err.to_string().contains("truncated header strings"),
            "{err}"
        );
    }

    /// Regression (#895): an obs-text byte in a value keeps the header.
    #[test]
    fn resp_header_keeps_obs_text_values() {
        let lines: [&[u8]; 2] = [b"Location: /caf\xe9.php", b"X-After: yes"];
        let mut body = BytesMut::new();
        body.put_i32_le(lines.len() as i32);
        body.put_i32_le(302);
        for l in &lines {
            body.put_u16_le((l.len() + 1) as u16);
        }
        for l in &lines {
            body.extend_from_slice(l);
            body.put_u8(0);
        }
        let parsed = parse_resp_header(&body, true).unwrap();
        assert_eq!(parsed.headers.len(), 2);
        assert_eq!(parsed.headers[0].0.as_str(), "location");
        assert_eq!(parsed.headers[0].1.as_bytes(), b"/caf\xe9.php");
    }
}
