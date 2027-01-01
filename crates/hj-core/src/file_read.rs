//! Positional file reads that never wait for the disk.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

/// Read `want` bytes at `off` into `buf` if the page cache already holds them.
///
/// `buf` is emptied first. It ends up holding `want` bytes (`Some(want)`), or none at the
/// end of the file (`Some(0)`). On a short read, and when the kernel or the filesystem
/// cannot answer without waiting, the result is `None`: `buf` is empty, keeps its
/// capacity, and the caller reads the same range with a call that may block.
pub fn read_resident(
    file: &File,
    buf: &mut Vec<u8>,
    off: u64,
    want: usize,
) -> io::Result<Option<usize>> {
    buf.clear();
    buf.reserve(want);
    let Ok(off) = libc::off_t::try_from(off) else {
        return Ok(None);
    };
    // The kernel writes straight into the spare capacity. No `&mut [u8]` covers it before
    // that, and the bytes need no zeroing first.
    let Some(spare) = buf.spare_capacity_mut().get_mut(..want) else {
        return Ok(None);
    };
    let iov = libc::iovec {
        iov_base: spare.as_mut_ptr().cast(),
        iov_len: spare.len(),
    };
    // SAFETY: `file` keeps the descriptor open for the call, and `iov` names `want`
    // writable bytes that `buf` owns and nothing else borrows.
    let n = unsafe { libc::preadv2(file.as_raw_fd(), &iov, 1, off, libc::RWF_NOWAIT) };
    match usize::try_from(n) {
        Ok(n) if n == want || n == 0 => {
            // SAFETY: the kernel wrote the first `n` bytes of the spare capacity of the
            // empty `buf`, and `n <= want <= capacity`.
            unsafe { buf.set_len(n) };
            Ok(Some(n))
        }
        Ok(_) => Ok(None),
        Err(_) => {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(
                    libc::EAGAIN | libc::EINTR | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL,
                ) => Ok(None),
                _ => Err(err),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This source file: it lies on a real filesystem, while a temporary directory is often
    /// tmpfs, which refuses `RWF_NOWAIT`. Reading it once puts it into the page cache.
    fn resident_file() -> Option<(File, Vec<u8>)> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/file_read.rs");
        let bytes = std::fs::read(path).unwrap();
        let file = File::open(path).unwrap();
        if read_resident(&file, &mut Vec::new(), 0, 1).unwrap() == Some(1) {
            return Some((file, bytes));
        }
        eprintln!("skipped: {path} cannot be read with RWF_NOWAIT");
        None
    }

    fn dirty(len: usize) -> Vec<u8> {
        vec![0xa5; len]
    }

    #[test]
    fn an_exact_read_returns_the_bytes_at_the_offset() {
        let Some((file, bytes)) = resident_file() else {
            return;
        };
        for (off, want) in [(0, 64), (0, bytes.len()), (17, 100), (bytes.len() - 5, 5)] {
            let mut buf = Vec::new();
            let read = read_resident(&file, &mut buf, off as u64, want).unwrap();
            assert_eq!(read, Some(want));
            assert_eq!(buf, &bytes[off..off + want]);
        }
    }

    #[test]
    fn the_old_bytes_of_a_recycled_buffer_never_come_back() {
        let Some((file, bytes)) = resident_file() else {
            return;
        };
        let mut buf = dirty(4096);
        let capacity = buf.capacity();
        assert_eq!(read_resident(&file, &mut buf, 3, 40).unwrap(), Some(40));
        assert_eq!(buf, &bytes[3..43]);
        assert_eq!(buf.capacity(), capacity, "a large enough buffer is reused");

        // End of file: an empty result, not the 40 bytes of the read before.
        let end = bytes.len() as u64;
        assert_eq!(read_resident(&file, &mut buf, end, 40).unwrap(), Some(0));
        assert!(buf.is_empty());
    }

    #[test]
    fn a_short_read_is_refused_and_leaves_the_buffer_empty() {
        let Some((file, bytes)) = resident_file() else {
            return;
        };
        // What a file looks like that lost its tail after its length was read.
        let mut buf = dirty(bytes.len() + 512);
        let capacity = buf.capacity();
        let want = bytes.len() + 1;
        assert_eq!(read_resident(&file, &mut buf, 0, want).unwrap(), None);
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), capacity);

        let near_end = bytes.len() as u64 - 7;
        assert_eq!(read_resident(&file, &mut buf, near_end, 8).unwrap(), None);
        assert!(buf.is_empty());
    }

    #[test]
    fn a_descriptor_that_cannot_be_read_is_an_error() {
        let path = std::env::temp_dir().join(format!("hj-read-resident-{}", std::process::id()));
        let file = File::create(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut buf = dirty(16);
        let err = read_resident(&file, &mut buf, 0, 8).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
        assert!(buf.is_empty());
    }
}
