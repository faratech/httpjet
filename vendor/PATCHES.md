# Patched upstream crates

These directories use exact crates.io releases or the pinned upstream revisions below,
with HTTPJet changes layered on top. Cargo cannot
deduplicate SemVer-incompatible requirements without changing the dependent crate's manifest, so
the workspace patches them locally until upstream releases accept the newer dependency lines.

The path patches are a binary-workspace integration mechanism: crates published independently do
not inherit a consumer's top-level `[patch.crates-io]`. Do not publish these fork directories under
the upstream package names, and remove or upstream the patches before publishing workspace crates.
Each patched package is also pinned with an exact `=` requirement so a future compatible crates.io
release cannot silently outrank and bypass the local fork during `cargo update`.
The dependency update script excludes the forks and their coupled Flume, Nix, and Hashbrown lines;
upgrade each pair together so the deduplicated graph cannot silently split again.

| Crate | Upstream release | crates.io source revision | Local patch |
|---|---:|---|---|
| `dashmap` | 7.0.0-rc2 | `366ce7e7872866a06de66eb95002fa6cf2c117a7` | Hashbrown 0.15 to 0.17.2; preserve `inline-more`; calculate optional `typesize` accounting directly from Hashbrown 0.17 allocations; use the lock_api 0.5 stateless guards and parking_lot_core 0.10 on Rust 1.95. |
| `monoio` | 0.2.4 | `f7827ddd54e0a6c7e9d1805109df041fd101994b` | Flume 0.11 to 0.12.0 and Nix 0.26 to 0.32.0; declare the Nix `process` and `sched` features used by CPU affinity; remove a Rust 1.96-invalid `must_use` attribute from a trait implementation; suppress upstream internal dead-code warnings in feature-subset builds.; MULTISHOT op support (#334): a `MultiShot` slab lifecycle that bounds pending owned accept completions to 4,096 per stream (plus one terminal error without a descriptor) and immediately closes excess descriptors, preserving terminal completion and cancellation, and queues per-CQE results while `IORING_CQE_F_MORE` is set (detached streams close owned fds instead of leaking them; the terminal CQE frees the slot; drop cancels the armed SQE via AsyncCancel), a `MultiOp<T>` handle with `poll_next_completion`, an `AcceptMulti` op (no per-connection sockaddr — callers use getpeername), and `TcpListener::accept_multi()` returning an `AcceptMultiStream`; io_uring driver only, the legacy driver reports `Unsupported`; set `SOCK_CLOEXEC` atomically on regular and multishot io_uring accepts so accepted client sockets cannot leak through a concurrent process spawn; port the driver to io-uring 0.7 (generic `Builder<S, C>` defaults, 2026-09 dependency refresh) with the multishot lifecycle re-applied unchanged; make Unix `SharedFd::try_unwrap` move its valid driver state out of a `ManuallyDrop` instead of constructing an invalid uninitialized enum, and apply the same ownership-transfer pattern to `UnixListener::into_raw_fd`; disable the TCP-oriented default `SO_REUSEPORT` option in `UnixListener::bind`, since Linux rejects it for AF_UNIX; lift Socket2 0.5 to 0.6 (TCP_NODELAY accessors renamed `tcp_nodelay`/`set_tcp_nodelay`) and the legacy driver's Mio 0.8 to 1.x, and replace the unmaintained fxhash with rustc-hash 2 for the runtime's FxHashMap caches (2026-10 dependency refresh); expose `TcpStream::set_tcp_user_timeout` (Linux, via the existing Socket2 `all` dependency) so httpjet can bound unacknowledged sends, including zero-window probing (2026-10-13 audit). |
| `monoio-rustls` | 0.4.0 | `30c43d9bcdc3a3f2ecbd193be0f262e2a9b1d922` | Lift thiserror 1 to 2 (2026-10 dependency refresh); implement owning-buffer `writev` instead of the upstream first-iovec-only stub so native HTTP/2 vectored flushes remain correct and efficient; include the upstream dual-license texts omitted from the crates.io package.; write only owned ciphertext: every flush takes the queued records out of rustls (one record, or a batch of up to 32) and sends them in one `write` or `writev` (#971), so there is no ciphertext write buffer and no copy, and an idle connection holds nothing (#494); drop the client side (`TlsConnector`, the stream type generic over client and server), `unsafe_io` and the `monoio-io-wrapper` dependency, which httpjet does not use; drop the upstream `connect` example and its dev-dependencies so `cargo test -p monoio-rustls` can run the fork's tests from the workspace; drop the unused `bytes` dependency (rustc `unused_crate_dependencies`); a write that failed, or whose future was dropped mid-flight (a read that flushed alerts, cancelled by a shutdown select), may have left part of a record on the wire, so every later write returns `BrokenPipe` without touching the socket, and nothing panics (#1050); `writev` converts up to 64 iovecs to plaintext slices on the stack (was 8), so a native HTTP/2 flush batch builds no descriptor `Vec`, and an empty iovec becomes an empty slice instead of a slice over a possibly null base. |
| `openssl` | 0.10.83 | `bf869697a7b704856c3c4b15dd6c1bafbac77fd4` | Implement `foreign-types` 0.5 using the existing wrapper names and pointer layout; use upstream `openssl-sys` 0.9.119; the crate source carries no upstream private-key fixtures (see the notes below to run its tests). |
| `pprof` | 0.15.0 | `c2d6e7b9aa0abf405fcd435d949e6502771fbce0` | Nix 0.26 to 0.32.0; retain one process-lifetime `OwnedFd` validation pipe initialized before sampling, eliminating the upstream atomic close/reopen race while keeping signal-time checks allocation-free; probe candidate addresses through the raw write(2) pointer without first constructing an unvalidated Rust slice; prefer the frame-pointer backend when both alternative unwinder features are present so Cargo's all-features validation is well-defined; make elided output lifetimes explicit for Rust 1.97 lint cleanliness; drop the unused `cfg-if` and `prost-derive` dependencies (rustc `unused_crate_dependencies`; the generated protobuf types derive through `prost`). |
| `quinn-proto` | 0.11.19 | `8192ed399a26a6e8f0aba43d10ec8badaa5b905e` | Replace per-space `sent_packets: BTreeMap<u64, SentPacket>` with O(1) `SentPacketQueue` (`VecDeque<Option<SentPacket>>` handling `PacketNumberFilter` gaps) and add `free_send: Vec<Box<Send>>` stream pooling (`Send::reinit` + `SendBuffer::clear`) mirroring upstream `free_recv`. Expose the contiguous acknowledged offset from the send buffer so the HTTP/3 response deadline can distinguish a slow stream from a stalled one. |
| `quinn-udp` | 0.6.3 | `1863a9a193a1eb76aa3ac95dcdb723b5f308ad2f` | Experimental H3 send batching (see the quinn-udp section below). |
| `rustls` | 0.23.49 | `b2228364e2f5165f81be82d9d1e8f871a22cf190` | Transfer a bounded batch of already encoded TLS records to the owning transport. The record layer still controls encryption, ordering, and keys. Keep the borrowed descriptors for a two-slice plaintext write on the stack. A single queued record uses one descriptor for the ciphertext write. |

`monoio` also exposes `ProvidedBufRing::register_prefault` for the QUIC and TLS TCP receivers. It controls which bytes each worker touches on startup. Every slot retains its full initialized length and the same lease and recycling rules. The ordinary registration API continues to touch all pages.

In `quinn-proto`, a send acknowledgement that starts at the outstanding prefix can release it directly when the deferred range set is empty. Gaps and pending acknowledgements still use the ordered merge. Recycled send streams keep space for at most four empty segment descriptors each, with up to 64 streams per connection. Reset drops any payload and clears the ranges. When rebasing, run the send-buffer tests against the bytewise reference, including partially overlapping acknowledgements and out-of-order delivery.

`quinn-proto` also builds packets with less per-packet work. `poll_transmit` sets the loss detection timer once per transmit instead of after every packet (`settle_loss_timer`, before `total_sent` grows). `populate_packet` and `write_stream_frames` fill the caller's `SentFrames` instead of returning it: the returned copy was read back in wider loads than it had been written with, which waits until the packet's payload copy has left the store buffer. The per-packet `send` span is built only when trace logging is on.

`quinn-proto`'s pacer lets a connection with nothing in flight send a burst to a near peer: 64 KiB, halved for every 16 ms of round trip (`BURST_RTT_LOG`), within the congestion window. It paces at two windows per round trip instead of 1.25 while the window is below half the slow start threshold (`Controller::in_early_slow_start`, cubic and new_reno). `Connection::send_wait` says what unsent data waits for, and `Connection::finishes_within` whether it fits into a number of datagrams.

In early slow start the window also grows while the application has nothing more to send, as long as it is less than twice what is in flight (`Connection::window_in_use`, as `tcp_is_cwnd_limited` does for TCP). Upstream stops its growth as soon as one transmit finds nothing to send. With the bursts above that held the window at the size of one burst, and several files at once then waited for it: 8.5% less throughput on 64 KiB files at 10 ms round trip than without the bursts, and 9% more with this rule.

`quinn-proto` opens a stream with the `Recv` that was freed last (`get_or_insert_recv`), up to 64 per connection. Upstream gives a freed one to the stream its peer may open last, so a connection allocates one for each of the streams it allows and then goes round all of them. A closed connection leaves its two stream tables, already sized, and up to eight stream halves of each kind to the next one on its thread (`Spare` in `streams/state.rs`, 16 per thread); everything in them is reset. A `Recv` keeps its buffer list only up to 32 entries.

`quinn-proto` reads a run of PADDING as one frame (`Iter::try_next` in `frame.rs`). Upstream goes through the frame loop once per byte, about a thousand times for each padded packet of a new connection.

`quinn-proto` sets the loss detection timer again when a connection changes its path: in `migrate`, and when path validation fails and the old path comes back. Upstream (0.11.19 and the base below) leaves it as the other path had set it, so it can run out where nothing is in flight. That trips a debug assertion, and a release build counts a probe timeout that was none. After a failed validation it also sends one probe on the old path. What was sent on the failed path no longer counts as in flight, so nothing would notice its loss, and upstream says nothing until the peer does or the idle timeout ends the connection.

## Current upstream bases

Use the crate's package directory within the upstream tree. The versions in
Cargo remain exact pins even when the source incorporates unreleased commits.

| Fork | Upstream repository | Current base | Package directory |
|---|---|---|---|
| `dashmap` | `xacrimon/dashmap` | `366ce7e7872866a06de66eb95002fa6cf2c117a7` | `.` |
| `monoio` | `bytedance/monoio` | `8675e9406ea7943c441d969e38c3f5fc198ef6d1` | `monoio/` |
| `monoio-rustls` | `monoio-rs/monoio-tls` | `30c43d9bcdc3a3f2ecbd193be0f262e2a9b1d922` | `monoio-rustls/` |
| `openssl` | `rust-openssl/rust-openssl` | `9c5f0774d476db2e4278259fa5688e6651752d1e` | `openssl/` |
| `pprof` | `tikv/pprof-rs` | `01cff82dbe6fe110a707bf2b38d8ebb1d14a18f8` | `.` |
| `quinn-proto` | `quinn-rs/quinn` | `ae95a333f7e3c56406b357b013438a75abbdf94d` | `quinn-proto/` |
| `quinn-udp` | `quinn-rs/quinn` | `72f03d46210409be84d57368461779e8e5e80e9a` | `quinn-udp/` |
| `rustls` | `rustls/rustls` | `7c2540f35a6dd9e1ef08f3e89da58537a3747e6f` | `rustls/` |

### December 26, 2026 refresh

The hashes in the first table refer to the published crates. The second
table records the upstream inputs for the next three-way merge. Keep the
exact Cargo version pins and the unmodified release identities in
`tools/vendor-pins`. They let the advisory check match the underlying
releases.

* The OpenSSL fork now includes the upstream short-buffer handling in
  both signing interfaces. The local Foreign Types 0.5 integration and
  the omission of upstream test keys remain in place.
* Rustls follows the `rel-0.23` maintenance branch. Its optional Brotli,
  Hashbrown and test dependencies were refreshed. The paired Monoio
  adapter still uses the 0.23 record and plaintext APIs.
* Quinn Proto follows `0.11.x`. Its upstream in-order acknowledgement
  path and segment lookup cursor now work with the local send pool.
  `clear` resets the cursor and at most four empty descriptors survive.
  Receive window changes reuse a local stream and ordering is checked
  before removing a stream from the map. The padding scan retains the
  local implementation and both sets of tests.
  The optional qlog 0.18 adapter carries Quinn's upstream changes
  `70d083b`, `d8db7a0`, `c9b40f1`, `bfbf1b9` and `454baa5` from the
  main branch. These keep the event schema, timestamps and loss trigger
  calculation consistent with that dependency.
* Quinn UDP tracks its 0.6.3 development line. It checks the control
  message length and keeps the local Linux batching interface. The
  `0.11.x` branch of the Quinn repository contains a different UDP line.
* DashMap represents both guard states with unit tokens. Only the local
  stateless lock can detach a guard. The lock implementations share the
  new lock and parking libraries with the workspace.
* Monoio now uses windows-sys 0.101 for its Windows target. The driver
  imports the corresponding WDK definitions and uses the pointer-valued
  handles. File opening checks that the result fits the stored handle
  representation. Linux continues to use the existing io_uring path.
  Its statx time conversions infer each destination field's type on
  musl as they already did for nanoseconds.
* The profiling fork uses Prost 0.14, the SmallVec 2 type arguments and
  updated lock dependencies. Framehop keeps its allocation policy on the
  unwind cache. Standalone development features
  are checked independently of the server's profiling build.

Rebase the rustls and monoio-rustls receive changes together. Rustls exposes
`Reader::read_into_spare` for the adapter. Both adapter read paths publish only
the prefix that rustls initialized.

Monoio's multishot accepts share upstream's `MaybeFd` ownership model.
A discarded result closes its descriptor on drop. Multishot completions are
handled before upstream's `SEND_ZC` notification logic. pprof uses SHA-2 0.11
for the build-time proto checksum, removing the old `generic-array` chain.
The OpenSSL fork implements `foreign-types` 0.5 using the existing wrapper
names and pointer layout. It uses upstream `openssl-sys` 0.9.119. The crate
source contains no upstream private-key fixtures. To run its tests, copy the
fork to scratch, restore the `test/` directory from the verified 0.10.83
crate archive, and extract the PEM string in its original `src/pkey_ctx.rs`
into `test/httpjet-upstream-pkey-ctx.pem` in the scratch copy.

The Monoio runtime exposes `ready_batch_size()` to the HTTP/1 transport.
The hint copies the scheduler's existing queue-length sample at the start
of the local turn. It does not inspect the task queue during a poll or
change the scheduler's turn budget.

Rustls also encrypts a TLS 1.3 AES-GCM record of 2 KiB or more straight from its
plaintext slices into the record buffer (`crypto/aws_lc_rs/tls13.rs`,
`PrefixedPayload::with_payload_appended_by`, `OutboundChunks::for_each_slice`), which removes one copy of the plaintext. The multi-part
AES-GCM lives in the workspace crate `crates/hj-gcm`, so rustls stays free of `unsafe`. The
sealing key aws-lc builds for TLS 1.3 anchors its nonce mask on the first record it seals
and assumes that record has sequence 0, so the gather path never takes record 0.
`RUSTLS_HJ_GATHER_SEAL=0` turns it off; `crates/hj-tls/tests/gather_seal.rs` runs a real
connection through it.

Since 0.23.49 a server picks the strongest group the client lists. The fork applies that
ranking to the groups the client sent a key share for, and to the others only when there is
no such group (`choose_suite_and_kx_group` in `server/hs.rs`). Cloudflare shares X25519 and
only lists the post-quantum groups, so upstream's choice costs each of its connections a
HelloRetryRequest. `crates/hj-tls/tests/key_exchange.rs` covers the choice. Three upstream
integration tests therefore fail on the fork: `test_client_sends_share_for_less_preferred_group`
and `test_client_sends_selected_key_shares` expect that retry, and `buf_read` expects two
small records not to be merged on receive. quinn-proto passes
the packet number space to `read_hs_in_space`, which replaced `read_hs` in 0.23.47.

The Rustls queue transfer and the Monoio Rustls writer are one change. Replay
them together whenever either upstream base changes. The I/O adapter owns each
detached batch until the write completes. After a canceled or failed write the
adapter sends nothing more on that connection.

## Repeat a refresh

1. Obtain clean snapshots of the recorded base and the proposed new revision
   from upstream. Verify the full Git commit IDs before exporting them (or use
   verified crates.io archives for a published release). Use the same snapshot
   format for both inputs. Use the package directories from the table.
2. Run `python3 scripts/rebase-vendor.py CRATE OLD_CRATE_DIR NEW_CRATE_DIR /var/tmp/NEW_STAGE`.
   It copies the result to `NEW_STAGE/crate`, preserving local-only files and
   three-way merging tracked files. Resolve every entry in `conflicts.txt`.
   Review upstream additions and renames against the staged result.
3. Review `Cargo.upstream.diff` and carry forward relevant manifest changes
   in the normalized local manifest, including new features, targets and
   dependencies. Keep exact pins and coupled requirements in sync. Update
   the base table and any crate-specific provenance. Apply the reviewed result
   to the checkout, including reviewed deletions. Keep upstream test keys and
   `*.orig` files out of the export.
4. Refresh all affected lockfiles. Check the resolved vendor paths and
   duplicate dependency lines, run RustSec and the license check, and rerun
   the workspace, vendor, and affected loopback protocol gates. If upstream
   has adopted all local behavior, remove the patch only after those gates
   also pass against the upstream release.

### Checking the QUIC transport

Run `python3 -I scripts/check-quinn.py` alongside the standalone Quinn
tests. It checks the server and test feature sets, including the selected
Rustls fork and AWS-LC, before running the library tests in a temporary
copy. The standalone default build uses Ring. Passing `rustls/default`
on the command line can inadvertently select Ring through Quinn's own
`rustls` feature.

The upstream 0.11.x tests were written with Rustls 0.23.46. With 0.23.49
and AWS-LC, a ClientHello can span two Initial datagrams. The local tests
account for the actual first flight, buffered bytes and retransmissions.
The three fixtures requiring one callback per flight or an ALPN error
during the first accept use a 2048-byte simulated path. The ordinary
retry tests still run on the default path. Padding tests cover both a
split flight and one large enough to fit the entire handshake. These are
test-only link settings.

## quinn-udp 0.6.3 (H3 send batching)

Pinned with `try_send_batch` for Linux/Android. Preserves scalar ancillary and
GSO fallback behavior, and reports only accepted prefixes. See
[`quinn-udp/HTTPJET-VENDOR.md`](quinn-udp/HTTPJET-VENDOR.md). The crates.io
`Cargo.toml.orig` is not kept: Debian's `dh_clean` deletes `*.orig` files, which
changed the release source tree under the package build.

## monoio (uring driver): foreign wakers drained after the blocking wait

`vendor/monoio/src/driver/uring/mod.rs` `inner_park`: after `tick()` returns from a blocking
wait, the foreign-waker queue is drained once more. Upstream drains it only before waiting, so a
task woken from another thread (the bridge reply, a streamed chunk) was found on the next park,
which entered the kernel with an empty submission queue before the task could run: one wasted
`io_uring_enter` per cross-thread wake. The park still enters the kernel every time (the cooperative
task-run invariant is unchanged). Carry this hunk through every monoio refresh.

## monoio: no epoll driver in the default build

httpjet only ever builds `IoUringDriver`. `legacy` is therefore not a default feature of the fork,
so neither the epoll driver nor monoio's use of `mio` is compiled. The fork's library tests run
without it. Almost every file in its `tests/` runs each case on both drivers
(`monoio::test_all`) and needs `--features legacy`. `src/driver/legacy/iocp/`, which no module
declaration named, is deleted; `src/driver/iocp/` is the one Windows uses.

## monoio (uring driver): poll for a moment before sleeping

`vendor/monoio/src/driver/uring/mod.rs` `park_spin`, `poll_before_sleep` and their two calls in
`inner_park`, with `monoio::hold_park_spin` exported from `lib.rs`. Before a blocking wait the
thread submits what is queued and watches the completion queue for up to `HJ_PARK_SPIN_US`
microseconds (default 15, 0 turns it off, 100 is the most). `Luck` stops a thread whose polls find
nothing (then one poll in up to 1,024 waits) and one that other programs keep taking off its CPU
(`ru_nivcsw`, looked at every 256 polls: at 4 or more it sleeps at once for 8,192 waits). httpjet
holds it while the core serves more than two connections or waits for PHP
(`crates/httpjet/src/uring/idle_poll.rs`). The unit tests (`park_spin_tests`) don't run with the
workspace: compile the two modules alone with `rustc --test`.

### monoio: a timer takes the waker of its latest poll (2026-12-22, #1474)

`time/driver/entry.rs` `StateCell::poll`: upstream keeps the waker of the first poll and ignores
later ones. The HTTP/2 loop polls a new handler once with a waker that does nothing, so a timer
started in that poll expired without waking anybody. The stored waker is now replaced when the new
one would wake a different task. Carry this hunk through every monoio refresh.

### monoio: accepted sockets are non-blocking (2026-11-29)

`driver/op/accept.rs`: the single-shot and multishot io_uring accepts pass
`SOCK_CLOEXEC | SOCK_NONBLOCK` (the legacy driver's `accept4` already did). httpjet used to
set `O_NONBLOCK` with an `F_GETFL`/`F_SETFL` pair per TLS connection in
`uring/directio.rs`; that pair is gone (a debug assertion checks the flag), and the raced
std-accept path in `uring/mod.rs` sets it itself. io_uring socket ops are unaffected by
`O_NONBLOCK`; TLS connections already ran with it. Carry this hunk through every monoio refresh.

### monoio: provided buffer rings, multishot recv/recvmsg, and sparse fixed files (2026-12-03)

`driver/uring/buf_ring.rs` (re-exported as `monoio::buf_ring` on Linux `iouring`): adds
`ProvidedBufRing` (`IORING_REGISTER_PBUF_RING` / `IORING_UNREGISTER_PBUF_RING`),
`RecvMultiStream` (`IORING_OP_RECV` multishot, including `RecvMultiEvent::{Data, Eof, Rearm}`
distinguishing peer EOF from `ENOBUFS`/missing-`F_MORE` re-arms), `RecvMsgMultiStream`
(`IORING_OP_RECVMSG_MULTI`), `reap_completions()` (zero-syscall userspace CQ ring harvest for
in-pump multishot UDP ACK draining), and `register_fixed_files` / `FixedFd`
(`IORING_REGISTER_FILES2` sparse fixed-file table), all built on the existing `MultiOp`
lifecycle with automatic buffer recycling on lease drop. Carry this module through every
monoio refresh.

### monoio: operations own the fixed-file slot and the data their SQE names (2026-12-10, #1402)

An SQE is only queued when an operation is created and reaches the kernel at the next submit,
which resolves a fixed-file index then. `FixedFd` was a slot number unregistered at once on drop,
and httpjet's pool handed the slot to the next connection, so a write queued by a connection that
was dropped in the same turn went to the next connection's socket (demonstrated by
`queued_write_fixed_never_reaches_slot_successor`). Now `FixedFd` is a reference-counted handle:
`write_fixed`, `RecvMultiStream::new_fixed` and `RecvMsgMultiStream::new_fixed` take `&FixedFd`
and their operations hold a clone, which a dropped operation keeps in the slab until its
completion. When the last holder goes, `FixedSlot::drop` only records the slot as retired (no
syscall, no `CURRENT`, so it is safe after the runtime is gone); `UringInner` clears retired
entries at the end of `tick()` and before each park, then calls the owner's release hook
(`FixedFd::register_pooled`). `register` on a slot still held returns `ResourceBusy`. Likewise
`MultiOp::drop` now hands its data to the lifecycle (`Lifecycle::MultiShot { parked }`), which
keeps it until the terminal CQE as `Op` does: a dropped `RecvMsgMultiStream`'s `msghdr` stayed
referenced by its queued SQE after being freed. Syscalls are unchanged (one table update at
registration, one at release). Carry these hunks through every monoio refresh.

### monoio + monoio-rustls + rustls: synchronous borrowed-slice staging & decrypted plaintext drain (2026-12-07)

`monoio/src/io/async_write_rent.rs`, `monoio/src/io/async_read_rent.rs`,
`monoio-rustls/src/stream.rs`, and `rustls/src/conn.rs`: adds opt-in `stages_borrowed_slices`,
`stage_borrowed_slices(&[IoSlice<'_>])`, `flush_staged`, and `drain_staged_read(&mut Vec<u8>)`
hooks (plus stack `[&[u8]; 8]` / `[&[u8]; 64]` slice staging inside
`ConnectionCommon::write_vectored`) so `monoio_rustls::Stream` and `WriteHalf` encrypt borrowed
H1/H2 plaintext slices synchronously into pooled owned TLS record buffers before `.await`
(eliminating `OwnedIoVec`, `Vec<&[u8]>`, and `Vec<u8>` ownership copies without ever passing
borrowed pointers to `io_uring`) and drain buffered decrypted `rustls` plaintext in one turn.
Carry these hunks through refreshes.

### rustls + monoio-rustls: larger per-worker TLS record and batch pools (2026-12-08)

`rustls/src/msgs/message/outbound.rs` (`BUCKET_LIMIT` 128 → 512) and `monoio-rustls/src/stream.rs`
(`RECORD_BATCH_POOL_CAP`, 128 empty record batches): under `MIMALLOC_PURGE_DELAY=0`, multiplexed HTTP/2 connections
simultaneously hold 128–384 16 KiB TLS record buffers per worker; capping the thread-local pool at
128 returned overflow buffers to mimalloc, triggering immediate `MADV_DONTNEED` + kernel
`clear_highpages` page-zeroing faults (~12.7% CPU on 40 KiB H2 page-cache bursts). Raising the
bounded thread-local pool caps eliminates those faults while staying bounded per worker. Carry
these constants through refreshes.

### monoio: `RecvMultiStream::stop` (2026-12-24)

`monoio/src/driver/uring/buf_ring.rs`: cancels a multishot receive without dropping its stream, so
the owner still gets what arrived before the cancel took effect; the stream then ends with
`ECANCELED` or `Rearm`. `StandingRecv` (httpjet `uring/directio.rs`) changes a connection over to
single receives with it. Carry this hunk through refreshes.

### monoio: `write_fixed` sends (2026-12-24)

`WriteFixed` is a `IORING_OP_SEND` with `MSG_NOSIGNAL` instead of a `IORING_OP_WRITE`: the same
bytes and the same partial results, without the file layer in between (1-2% more small H1 replies on a
full core). It therefore takes sockets only.

### rustls: deframer pool and consumed/dropped record recycling (2026-12-28)

- `rustls/src/msgs/deframer/buffers.rs` (`deframer_pool`): bounded 64-slot per-thread pool for `16 KiB..=32 KiB` `DeframerVecBuffer` backing `Vec<u8>`s (100% safe Rust, recycled on `Drop` and reused lazily on `take_for_read` / `prepare_read`).
- `rustls/src/vecbuf.rs` (`ChunkVecBuffer::consume` + `Drop`): returns consumed and dropped `!retain_reusable` TLS record `Vec<u8>` chunks to `recycle_tls_record_vec` so handshake and cancelled-connection ciphertext buffers stay warm instead of hitting `MADV_DONTNEED`. Carry these hunks through refreshes.

### rustls: separate pre-initialized small scatter bucket in `record_pool` (2026-12-28)

`rustls/src/msgs/message/outbound.rs` (`record_pool::Pool`): separates `small_scatter` (4 KiB slabs pre-initialized once at allocation in 100% safe Rust for `try_take_small_initialized`) from `small` (overflow/cleared slabs for `take()`). `recycle` returns every `SMALL_SLAB_CAP` slab directly to `small_scatter` without clearing regardless of `buf.len()` (preventing `< 256 B` H2 control frames and TLS 1.3 handshake/`close_notify` records from draining `small_scatter`), and `take()` falls back to `small_scatter` when `small` is empty. Keeps single-slice `<= 4 KiB` TLS 1.3 records on zero-copy `seal_out_of_place_scatter`. Carry this hunk through refreshes.

### monoio: `write_fixed`, `writev_fixed`, and `poll_writable_fd` (`IOSQE_FIXED_FILE` / `POLLOUT`) (2026-12-08 / 2026-12-28)

`monoio/src/driver/uring/buf_ring.rs`: adds cancellation-safe `write_fixed<T: IoBuf>(slot, buf)` (`IORING_OP_SEND` + `types::Fixed` + `MSG_NOSIGNAL`), `writev_fixed<T: IoVecBuf>(slot, buf)` (`IORING_OP_SENDMSG` + `types::Fixed` + `MSG_NOSIGNAL`, populating its boxed `msghdr.msg_iov` inside `OpAble::uring_op` so dropped/parked futures keep a valid kernel pointer), and `poll_writable_fd(fd)` (`IORING_OP_POLL_ADD` `POLLOUT` for non-blocking `sendfile` wakeups). Carry these hunks through refreshes.

### quinn-udp: disable unused `SO_TIMESTAMPNS` socket option & cmsg decode (2026-12-28)

`quinn-udp/src/unix.rs`: stops enabling `SO_TIMESTAMPNS` on Linux/Android UDP sockets and removes the `SCM_TIMESTAMPNS` cmsg decode branch (`RecvMeta.timestamp` remains `None` for API compatibility). Avoids kernel per-packet timestamp generation and ancillary buffer overhead when callers never read `RecvMeta.timestamp`. Carry this hunk through refreshes.

### quinn-proto: lazy `StreamsState` remote stream materialization (2026-12-28)

`quinn-proto/src/connection/streams/{state.rs,mod.rs,recv.rs}`: adds `materialized_remote: [u64; 2]` watermark and `ensure_remote_materialized(id)` so new QUIC connections do not eagerly insert `max_remote_bi + max_remote_uni` (`528`) `(StreamId, None)` map entries at handshake or on `MAX_STREAMS` renewal. Bidirectional streams materialize both halves together on first frame/API access, preserving all `stream_freed` and flow-control invariants. Carry these hunks through refreshes.

### monoio: sleep until the earliest timer is due (2027-01-01)

`monoio/src/time/driver/wheel/{level.rs,mod.rs}`: each wheel slot remembers the earliest deadline filed in
it, and `next_expiration_time`, which only decides how long the thread parks, returns that instead of the
start of the slot. Upstream wakes at the slot start too, finds no timer due and files the entries again
one level down: a 2 s timer cost an idle thread about 2.5 wake-ups instead of one. Cascading itself
still goes by slot starts, and the top level still wakes at them because it also holds timers beyond its
range. The write-only `InnerState::next_wake` and its `poll_at` are gone. The wheel tests do not run
with the workspace (`crates/hj-h2/tests/idle_wakeups.rs` does): copy the crate out, drop its
`dev-dependencies`, add an empty `[workspace]` table and run `cargo test --lib time::`. Carry these hunks
through every monoio refresh.

### monoio: a timer two years ahead does not hide nearer ones (2027-01-01)

`monoio/src/time/driver/wheel/level.rs` `next_occupied_slot`: the search starts after the slot the
clock is in and looks at that slot last. On the top level it can only hold timers a whole turn
(about 2.2 years) or more ahead. Upstream starts at that slot, so such a timer was returned first,
with a time two years away, and timers on the top level, including short ones that cross a 12.4-day
slot edge, were missed: they fired late, and one cancelled after its slot had passed stayed in the
list of that slot, as a pointer to freed memory. Timers beyond the wheel still wake the thread once
per turn and are filed again. Covered by `a_timer_a_whole_turn_ahead_does_not_hide_a_nearer_one` and
`the_wheel_never_oversleeps_a_timer` in `wheel/mod.rs`. Carry this hunk through every monoio
refresh.

### monoio: half-closed `O_NONBLOCK` socket writes wait on `EPOLLOUT` without `EPOLLRDHUP` (2027-01-01)

`monoio/src/driver/uring/buf_ring.rs`, `driver/op/{poll.rs,send.rs,write.rs}`, and
`net/{tcp,unix}/stream.rs`: Linux `io_uring` unconditionally adds `EPOLLRDHUP`
(`IO_POLL_UNMASK`) to poll masks. On a TCP or Unix stream socket whose peer has half-closed
(`shutdown(SHUT_WR)`), `EPOLLRDHUP` stays set, so a blocked `IORING_OP_SENDMSG` (`writev_fixed`)
or `IORING_OP_WRITEV` (`TcpStream::writev` / `UnixStream::writev`) on an `O_NONBLOCK` socket
wakes immediately on `EPOLLRDHUP`, falls back to `io-wq`, hits `O_NONBLOCK`, and completes with
`-EAGAIN`; likewise `IORING_OP_POLL_ADD(POLLOUT)` completes immediately with only `POLLRDHUP`.
On that cold `WouldBlock` / `POLLRDHUP`-only path, monoio now waits for genuine
`EPOLLOUT | EPOLLERR | EPOLLHUP` (excluding `EPOLLRDHUP`) via a temporary `OwnedFd` epoll
descriptor polled with `IORING_OP_POLL_ADD(POLLIN)` (with `IORING_OP_TIMEOUT` fallback under
`EMFILE`/`ENFILE`/`ENOMEM`) and retries via nonblocking `sendmsg`/`send`. Normal non-half-closed
writes pay zero extra syscalls; stalled half-closed peers park with zero `io-wq` threads and zero
spinning, cancel cleanly on drop/timeout, and wake immediately on peer `RST`. Carry these hunks
through every monoio refresh.
