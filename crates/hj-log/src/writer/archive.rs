//! Bounded scratch for the serialized log archive worker.
//! Each successful roll finishes one gzip member before resetting the
//! compressor. A failed roll drops its state along with the incomplete stream.
use super::GZIP_READ_BUF_CAPACITY;
use flate2::{Compress, Compression, FlushCompress, Status};
use std::io::{self, Read, Write};

pub(super) struct Scratch {
    codec: Compress,
    input: Vec<u8>,
    output: Vec<u8>,
    write_buf: Vec<u8>,
}

impl Default for Scratch {
    fn default() -> Self {
        Self {
            codec: Compress::new_gzip(Compression::fast(), 15),
            input: vec![0; GZIP_READ_BUF_CAPACITY],
            output: vec![0; GZIP_READ_BUF_CAPACITY],
            write_buf: Vec::with_capacity(GZIP_READ_BUF_CAPACITY),
        }
    }
}

impl Scratch {
    pub(super) fn archive(
        &mut self,
        reader: &mut impl Read,
        writer: &mut impl Write,
    ) -> io::Result<()> {
        self.write_buf.clear();
        loop {
            let n = match reader.read(&mut self.input) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            let data = self
                .input
                .get(..n)
                .ok_or_else(|| io::Error::other("invalid log reader length"))?;
            if data.is_empty() {
                break;
            }
            compress(
                &mut self.codec,
                data,
                &mut self.output,
                &mut self.write_buf,
                writer,
                FlushCompress::None,
            )?;
        }
        compress(
            &mut self.codec,
            &[],
            &mut self.output,
            &mut self.write_buf,
            writer,
            FlushCompress::Finish,
        )?;
        let flush_res = if !self.write_buf.is_empty() {
            writer.write_all(&self.write_buf)
        } else {
            Ok(())
        };
        self.write_buf.clear();
        flush_res?;
        self.codec.reset();
        Ok(())
    }
}

fn write_buffered(data: &[u8], write_buf: &mut Vec<u8>, writer: &mut impl Write) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    if write_buf.len() + data.len() > GZIP_READ_BUF_CAPACITY {
        if !write_buf.is_empty() {
            let res = writer.write_all(write_buf);
            write_buf.clear();
            res?;
        }
        if data.len() >= GZIP_READ_BUF_CAPACITY {
            return writer.write_all(data);
        }
    }
    write_buf.extend_from_slice(data);
    Ok(())
}

fn compress(
    codec: &mut Compress,
    mut input: &[u8],
    output: &mut [u8],
    write_buf: &mut Vec<u8>,
    writer: &mut impl Write,
    flush: FlushCompress,
) -> io::Result<()> {
    loop {
        let before_in = codec.total_in();
        let before_out = codec.total_out();
        let result = codec.compress(input, output, flush)?;
        let consumed = codec.total_in().saturating_sub(before_in) as usize;
        let written = codec.total_out().saturating_sub(before_out) as usize;
        let Some(data) = output.get(..written) else {
            return Err(io::Error::other("invalid gzip output length"));
        };
        write_buffered(data, write_buf, writer)?;
        input = input
            .get(consumed..)
            .ok_or_else(|| io::Error::other("invalid gzip input length"))?;
        if result == Status::StreamEnd {
            if flush != FlushCompress::Finish || !input.is_empty() {
                return Err(io::Error::other("premature end of log archive"));
            }
            return Ok(());
        }
        if consumed == 0 && written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "gzip made no progress",
            ));
        }
        if input.is_empty() && flush != FlushCompress::Finish {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_scratch_resets_history_crc_and_sizes_for_each_member() {
        let mut compressor = Scratch::default();
        let mut state = 0x87111111u32;
        let mixed: Vec<u8> = (0..3 * GZIP_READ_BUF_CAPACITY + 17)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 16) as u8
            })
            .collect();
        let same = vec![b'x'; 2 * 1024 * 1024];
        for _ in 0..3 {
            for input in [
                &mixed[..],
                b"a short access line\n",
                b"",
                &same,
                &mixed[..GZIP_READ_BUF_CAPACITY],
            ] {
                let mut bytes = Vec::new();
                compressor.archive(&mut &input[..], &mut bytes).unwrap();
                assert!(bytes.starts_with(&[0x1f, 0x8b]));
                let mut extracted = Vec::new();
                let mut decoder = flate2::bufread::GzDecoder::new(bytes.as_slice());
                decoder.read_to_end(&mut extracted).unwrap();
                assert_eq!(extracted, input);
                assert!(decoder.into_inner().is_empty());
                assert_eq!(compressor.codec.total_in(), 0);
                assert_eq!(compressor.codec.total_out(), 0);
            }
        }
    }

    #[test]
    fn propagate_failure_when_finishing_an_archive() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let result = Scratch::default().archive(&mut io::empty(), &mut Full);
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOSPC));
    }
}
