# httpjet

A Linux web server written in Rust: it reads LiteSpeed-compatible
XML, speaks LSAPI to `lsphp`, and serves HTTP/1.1, HTTP/2, and HTTP/3 with TLS,
static files, proxying, rewrites, compression, and an opt-in page cache.

> **Production note.** httpjet runs in production: it replaced LiteSpeed as
> the origin server for [WindowsForum.com](https://windowsforum.com) on an
> x86_64 origin and for [MoonTimeNow.com](https://moontimenow.com) and
> [ThisDayInHistory.ai](https://thisdayinhistory.ai) on an ARM64 origin, all
> behind Cloudflare. Validate your configuration with `check --strict` and
> test on alternate ports before cutover. Visit
> **[httpjet.net](https://httpjet.net)** and read the full documentation at
> **[httpjet.net/docs/](https://httpjet.net/docs/)**.

## Contents

- [Documentation](#documentation)
- [Features at a glance](#features-at-a-glance)
- [Performance](#performance)
- [Install on Linux](#install-on-linux)
- [Build and try it](#build-and-try-it)
- [Configuration](#configuration)
- [Capability limits](#capability-limits)
- [Operations](#operations)
- [Development](#development)
- [Security and contributing](#security-and-contributing)
- [License](#license)

## Documentation

Complete technical documentation, architecture diagrams, interactive `.htaccess` / cache-key / build-by-build benchmark explorers, and configuration references are hosted at **[httpjet.net/docs/](https://httpjet.net/docs/)**:

- **[Quickstart](https://httpjet.net/docs/quickstart)** — Build from source, validate a LiteSpeed config tree with `check --strict`, and serve on loopback.
- **[Architecture](https://httpjet.net/docs/architecture)** — The 20 `hj-*` workspace crates, the frozen `hj-core` contract, the `io_uring` transport bridge, and the request pipeline.
- **[Protocol stacks](https://httpjet.net/docs/protocols)** — HTTP/1.1, native HTTP/2 (zero-allocation HPACK), HTTP/3 over QUIC, `sendfile(2)`, and `kTLS` on one `io_uring` transport.
- **[LSAPI & PHP](https://httpjet.net/docs/lsapi)** — Native LSAPI wire codec, persistent `lsphp` external pool, generation tracking, and process jail.
- **[Rewrite & `.htaccess`](https://httpjet.net/docs/rewrite)** — Apache `mod_rewrite` engine, dense-DFA prefilter, `fast_memo` eligibility, and interactive `.htaccess` inspector.
- **[Origin Page Cache](https://httpjet.net/docs/page-cache)** — LSCache-compatible public/private tiers, W-TinyLFU admission, `jetcache` tmpfs file tier, and per-vhost zstd dictionaries.
- **[Configuration Reference](https://httpjet.net/docs/configuration)** & **[CLI Reference](https://httpjet.net/docs/cli)** — Filterable LiteSpeed XML directive and `httpjet` flag references.
- **[Performance Benchmarks](https://httpjet.net/performance/)** & **[Migrating from LiteSpeed](https://httpjet.net/docs/migration)** — Three-way benchmarks (dedicated-client and loopback), production attribution, and validation-first cutover guide.
- **[LLM Documentation Corpus (`llms-full.txt`)](https://httpjet.net/llms-full.txt)** — Single-file Markdown reference of all 21 documentation pages.

## Features at a glance

Verified against the crate layout and the `httpjet` binary's argument
definitions in `crates/httpjet/src/main.rs`:

| Area | What is implemented |
|---|---|
| Protocols | HTTP/1.1, native HTTP/2 (including RFC 8441 WebSockets and multiplexed gRPC), HTTP/3 (QUIC with DCID cBPF steering, connection migration, and `FixedFd`), TLS/mTLS, opt-in ACME automatic HTTPS, transactional TCP/Unix/QUIC listener reloads |
| Configuration & Middleware | Both LiteSpeed XML (`--root`) and declarative `httpjet.toml` (`--config`, scaffolded via `httpjet init`) with `force_https`, `spa_fallback`, `redirects`, proxy `strip_prefix`, CORS (with preflight), Basic Auth, external `forward_auth` (TCP/TLS/UDS keep-alive pool), built-in JWT/JWKS (`HS256/384/512`, `RS256/384/512`, `PS256`, `ES256/384`, `EdDSA`), per-route rate limiting, `error_pages`, opt-in `autoindex`, and `/healthz` |
| PHP | Native LSAPI to `lsphp` (on-core across HTTP/1.1, HTTP/2, and HTTP/3), with an optional standalone supervised pool (`httpjet lsphp`, `httpjet lsphp-reload`) |
| Content & Gateways | Static files, reverse proxy with HTTP/1 & HTTP/2 WebSockets, SSE, shared upstream HTTP/2 gRPC multiplexing, and LiteSpeed ESI fragment assembly |
| Rewrites & `.htaccess` | Apache `mod_rewrite` / `.htaccess`, `mod_headers` (value expressions, formatters, `echo`, `note`, status/header guards, `RequestHeader`), `FileETag`, directory-scoped `AddOutputFilterByType DEFLATE`, scoped `H2EarlyHints` |
| Compression | Response zstd, Brotli, and gzip; gzip request decompression by default, Brotli/zstd opt-in via `--request-decompression-extra` |
| Caching | Opt-in LSCache-equivalent full-page cache (`--page-cache`, off by default) with public/private tiers and per-vhost zstd dictionaries; short-TTL origin (microcache) caching |
| Access control & WAF | LiteSpeed-compatible IP allow/deny, offline GeoIP/ASN, embedded ModSecurity v3 request/response inspection (with cache gating and audit logging), optional WAF sidecar |
| Operations & Telemetry | Loopback Prometheus metrics (`--metrics-addr`, default `127.0.0.1:9090`) with split `FastBridge` attribution, true on-core `lsapi_ttfb` vs `lsapi_dispatch`, sampled H1/PHP stage histograms, optional loopback admin API, and serialized background log-archive gzip |

The `httpjet` binary is under `crates/httpjet`; reusable components are the
`hj-*` crates (`hj-config`, `hj-lsapi`, `hj-h2`, `hj-pagecache`, `hj-proxy`,
`hj-rewrite`, `hj-tls`, and others). Optional Cargo features are off by
default: `acme`, `ocsp`, `otel`, `profiling`, `allocount`, and the staged
`ktls`.

## Performance

### [HTTPJet v0.3.9](https://github.com/faratech/httpjet/releases/tag/v0.3.9)

For a large PHP GET that already passed request and response policy,
HTTPJet can send the completed response and its approved context to a
pipeline worker for compression. H2 and H3 keep their existing stream
and memory limits. A cache fill, purge, cookie change, error or sliced
encode still uses the full dispatch path when required. The
`httpjet_resumed_page_total` counter records completed handoffs by
protocol. Set `HJ_RESUME_RENDERED_PAGE=0` to disable this shortcut.

For HTTP/2, a pipeline worker takes the oldest approved page waiting for
compression. This protects streams that would otherwise wait for a
specific worker to be scheduled. `HJ_H2_PAGE_FIFO=0` restores the
preference for assigning a page directly to a parked worker. HTTP/3
has its own queue and does not use this switch.

The PHP pool is shared. When a serving thread has at least eight
requests waiting, it can pass a released slot to a worker with no
PHP slot of its own. The worker still waits in the regular queue until
it receives a slot. This works across protocols and keeps the same limit
on PHP concurrency. A busy worker can transfer at most one of every
eight releases by default. `HJ_LSAPI_TURN_INTERVAL=0` disables this
transfer. The `httpjet_lsapi_turn_interval` gauge and
`httpjet_lsapi_slot_transfers_total` counter show the setting and use.

When PHP responses of 48–256 KiB overlap, a worker can share an in-flight zstd
frame. Each request still executes PHP and produces its own headers.
Sharing requires the same site, URI, protocol, compression profile and
exactly identical HTML. Cookie, authorization, query, cache-control and
ETag cases are excluded. The original send owns the input bytes.
HTTP/2 checks only the current worker. After a local miss, HTTP/3 can
check one other worker's frame without waiting for a lock. Both lookups
use weak references. Set `HJ_H3_ZSTD_PEERS=0` to keep HTTP/3 lookups
local or `HJ_PHP_ZSTD_OVERLAP=0` to disable all frame sharing.
The `httpjet_php_frame_peers_enabled` gauge shows which protocols can
look across workers. `httpjet_php_frame_peer_hits_total` counts those
matches. Watch `httpjet_php_frame_active` and
`httpjet_php_frame_total` for occupancy and reuse by protocol.

Temporary responses and encoder output with a known size bound up to
128 KiB can start in a smaller buffer. The shared free list retains its
32 MiB limit. `httpjet_response_pool_shared_charge_bytes` measures the
shared allowance in use. `httpjet_response_pool_misses_total` counts
new allocations within the size limit and
`httpjet_response_pool_discards_total` counts returns to a full pool.

To tune HTTP/3 independently, use `HJ_H3_PAGE_POLICY=adaptive` with
`HJ_FAST_HTML_ZSTD=h3`. This limits the compression preset to eligible
buffered PHP pages on a QUIC worker handling overlapping PHP requests
after eight consecutive large pages. Lone requests and pages handed
to the pipeline keep their normal encoding.
HTTP/1.1, HTTP/2, shared cache encodings, static variants and progressive
streams keep their configured compression settings. TCP and QUIC track
open PHP work and waiting pages separately. They still share physical
CPUs and the backend pool. Compare HTTP/2 alone and with the same
background HTTP/3 load before changing an installation.

`HJ_FAST_HTML_ZSTD=1` selects the preset across protocols. It trades
compression ratio for lower CPU cost on
eligible HTML responses when the selected coding is zstd at level 1–3.
It uses a smaller match table for buffered pages of 16–512 KiB, including
cache fills that share their egress frame, and a level 1 encoder sized
for 256 KiB on progressive HTML streams. Strong entity tags, proxied
streams and higher compression levels keep their usual settings.
Negotiation and `no-transform` still apply. The preset is off by default.
Measure body bytes, latency and CPU on representative content before use.
Use `httpjet doctor --metrics-only` or the
`httpjet_fast_html_zstd_enabled` and `httpjet_fast_html_zstd_h3_only`
gauges to confirm the running setting.

`HJ_H3_PAGE_POLICY=observe` records per-worker HTTP/3 connections, PHP
page placement and transform times. `adaptive` also allows a worker
serving consecutive large PHP pages to compress more of them locally.
The worker tracks simultaneous handlers on each connection and hands
off large transforms when other streams are active. The default is off.
This is independent of the HTTP/3 engine and TLS configuration.

For a useful comparison, alternate the same binary with and without
the preset at the same arrival rate. Check all decoded response bodies,
including those that finish after the load window. Keep any synthetic
results separate from the published release measurements below.

### [HTTPJet v0.3.8](https://github.com/faratech/httpjet/releases/tag/v0.3.8) vs v0.3.7-5

In the December 25 x86 tests, PHP throughput increased by 11% on HTTP/1.1,
16% on HTTP/2 and 25% on HTTP/3. Throughput for 20 MB transfers increased
by 10–24%. PHP pages on eight HTTP/3 connections had a longer p99
(1.39 to 1.65 ms). Polling also increased CPU per small request on four
connections. The release notes give the connection counts and run lengths.

Both versions used profile-guided builds. The signed packages use generic
CPU targets without PGO. Most tests preceded the final PHP scheduling
change. The [full December 23 comparison](https://httpjet.net/performance/v0.3.7/)
covers the previous release.

### [HTTPJet v0.3.6](https://github.com/faratech/httpjet/releases/tag/v0.3.6) vs v0.3.5

All four core HTTP/3 serving workloads won **10 out of 10** paired rounds
with **+5.57% to +11.97%** higher throughput and **−13.70% to −15.25%**
lower server CPU per request. Static 64 KiB HTTP/3 gained +4.80% RPS
(−14.30% p99). HTTP/1.1 and HTTP/2 throughput stayed within ~1–2% of
v0.3.5 while tail latencies tightened on cookied cache H2 (−12.04% p99),
64 KiB H2 (−7.73% p99, −4.47% p50), cached page H2 (−5.04% p99), and H1
static/rewrite (−3.73% / −3.11% p99).

**Dedicated x86-64 lab, December 19, 2026.** We built both revisions with
profile-guided optimization (PGO) on one `c4-highmem-8` Spot VM
(`rustc 1.100.1`). Four vCPUs ran the server and four ran the load
generator over loopback TLS. Ten interleaved pairs completed **53.2 million
requests with zero errors** (plus 21.28 million same-build control
requests). Rates and latencies are medians across rounds. Arrows show
v0.3.5 → v0.3.6. Lower p50, p99 and CPU are better.

| Workload | v0.3.5 req/s | v0.3.6 req/s | Throughput | p50 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|---:|
| H2 empty body | 2,133,602 | 2,137,314 | +0.17% | 0.070 → 0.070 | 0.220 → 0.222 |
| H2 static 1 KiB | 1,833,417 | 1,819,908 | −0.74% | 0.083 → 0.084 | 0.246 → 0.248 |
| H2 static 64 KiB | 169,968 | 171,659 | +0.99% | 0.952 → 0.909 | 2.070 → 1.910 |
| H2 rewrite rules | 1,385,412 | 1,399,034 | +0.98% | 0.113 → 0.112 | 0.198 → 0.195 |
| H2 cached page | 1,582,245 | 1,584,621 | +0.15% | 0.268 → 0.266 | 0.625 → 0.593 |
| H2 cached page with cookie | 1,589,910 | 1,569,898 | −1.26% | 0.269 → 0.269 | 0.652 → 0.574 |
| H1 static 1 KiB | 478,573 | 475,541 | −0.63% | 0.192 → 0.193 | 0.375 → 0.361 |
| H1 rewrite rules | 441,828 | 439,453 | −0.54% | 0.209 → 0.210 | 0.370 → 0.358 |
| H1 PHP | 81,023 | 79,208 | −2.24% | 0.464 → 0.471 | 0.818 → 0.820 |
| H2 PHP | 78,683 | 77,731 | −1.21% | 1.580 → 1.600 | 1.940 → 1.985 |
| H3 empty body | 574,456 | 579,846 | +0.94% | 0.635 → 0.634 | 0.850 → 0.847 |
| H3 static 1 KiB | 418,746 | 468,860 | +11.97% | 0.880 → 0.771 | 1.219 → 1.082 |
| H3 rewrite rules | 213,504 | 228,650 | +7.09% | 1.760 → 1.635 | 2.158 → 2.023 |
| H3 cached page | 194,087 | 207,737 | +7.03% | 1.925 → 1.797 | 2.391 → 2.239 |
| H3 cached page with cookie | 192,290 | 203,010 | +5.57% | 1.956 → 1.832 | 2.427 → 2.300 |
| H3 PHP | 48,869 | 48,046 | −1.68% | 7.815 → 7.938 | 9.520 → 9.697 |
| H3 static 64 KiB | 49,264 | 51,628 | +4.80% | 6.082 → 6.576 | 17.487 → 14.985 |

Honest slower rows: `php-h1` fell 2.24% RPS, `php-h3` fell 1.68%,
`cache-cookie-h2` fell 1.26% (while p99 fell 12.04%), and `php-h2` fell
1.21%.

[Method and charts](https://httpjet.net/performance/v0.3.6/) ·
[HTTP/1.1 and HTTP/2 rounds](https://httpjet.net/docs/assets/release-matched-h12-rounds-2026-12-19-v0.3.6.tsv) ·
[HTTP/3 rounds](https://httpjet.net/docs/assets/release-matched-h3-rounds-2026-12-19-v0.3.6.tsv) ·
[Same-build controls](https://httpjet.net/docs/assets/release-matched-controls-2026-12-19-v0.3.6.tsv)

### [HTTPJet v0.3.5](https://github.com/faratech/httpjet/releases/tag/v0.3.5) vs v0.3.4

Throughput in the dedicated lab stayed within 2% of v0.3.4 on all 17 workloads.
The largest latency change was on 64 KiB HTTP/3 transfers. The median fell
5.08%, while p99 rose 38.84% in the 8,000-request test. A separate
file-backed test on x86-64 and ARM64 found larger gains for rewrites,
byte ranges and cached PHP.

**Dedicated x86-64 lab, December 13, 2026.** We built both release tags
with profile-guided optimization (PGO) on one `c4-highmem-8` Spot VM. Four vCPUs ran the server and four
ran the load generator over loopback TLS. Ten interleaved pairs completed
**53.2 million requests with zero errors**. Four additional same-build pairs
are reported separately. Rates and latencies are medians across rounds.
Arrows show v0.3.4 → v0.3.5. Lower p50 and p99 are better.

| Workload | v0.3.4 req/s | v0.3.5 req/s | Throughput | p50 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|---:|
| H2 empty body | 2,160,597 | 2,197,697 | +1.72% | 0.069 → 0.069 | 0.230 → 0.226 |
| H2 static 1 KiB | 1,860,375 | 1,830,095 | −1.63% | 0.082 → 0.082 | 0.245 → 0.234 |
| H2 static 64 KiB | 175,603 | 178,195 | +1.48% | 0.918 → 0.837 | 1.855 → 1.605 |
| H2 rewrite rules | 1,394,434 | 1,402,312 | +0.56% | 0.111 → 0.111 | 0.196 → 0.192 |
| H2 cached page | 1,599,937 | 1,618,036 | +1.13% | 0.265 → 0.267 | 0.584 → 0.594 |
| H2 cached page with cookie | 1,595,490 | 1,612,145 | +1.04% | 0.267 → 0.268 | 0.583 → 0.589 |
| H1 static 1 KiB | 491,724 | 489,204 | −0.51% | 0.188 → 0.189 | 0.361 → 0.379 |
| H1 rewrite rules | 449,495 | 452,351 | +0.64% | 0.205 → 0.205 | 0.369 → 0.348 |
| H1 PHP | 82,312 | 82,733 | +0.51% | 0.449 → 0.455 | 0.828 → 0.797 |
| H2 PHP | 79,876 | 80,664 | +0.99% | 1.565 → 1.550 | 1.905 → 1.900 |
| H3 empty body | 591,111 | 594,773 | +0.62% | 0.625 → 0.626 | 0.837 → 0.841 |
| H3 static 1 KiB | 429,676 | 428,279 | −0.33% | 0.863 → 0.864 | 1.135 → 1.124 |
| H3 rewrite rules | 218,634 | 218,859 | +0.10% | 1.722 → 1.725 | 2.115 → 2.117 |
| H3 cached page | 198,989 | 198,217 | −0.39% | 1.886 → 1.892 | 2.309 → 2.332 |
| H3 cached page with cookie | 196,551 | 195,095 | −0.74% | 1.920 → 1.921 | 2.375 → 2.381 |
| H3 PHP | 50,927 | 50,451 | −0.93% | 7.486 → 7.598 | 8.565 → 9.214 |
| H3 static 64 KiB | 51,024 | 51,413 | +0.76% | 6.633 → 6.296 | 11.453 → 15.901 |

With 80,000 requests per round for the same 64 KiB file, HTTP/3 p99 rose
from 10.195 to 10.716 ms (+5.11%). It was higher in eight of ten pairs.
The median absolute difference in the same-build controls was 7.12%.
[Longer HTTP/3 test and controls](https://httpjet.net/docs/assets/release-h3-64k-long-2026-12-13-v0.3.5.tsv).

HTTP/3 PHP p99 also rose, by 7.59%. It was higher in every pair.
The largest throughput decline was 1.63% for 1 KiB HTTP/2 responses.

HTTP/1.1 and HTTP/2 used `h2load` with fresh connections. HTTP/3 used a
rebuilt Quinn and Hyperium h3 client with 96 warmed connections, four
streams each and full body verification. Compare builds within a row.
The public Linux packages use portable CPU targets. These measurements
describe the PGO builds.

[Method and charts](https://httpjet.net/performance/v0.3.5/) ·
[HTTP/1.1 and HTTP/2 rounds](https://httpjet.net/docs/assets/release-matched-h12-rounds-2026-12-13-v0.3.5.tsv) ·
[HTTP/3 rounds](https://httpjet.net/docs/assets/release-matched-h3-rounds-2026-12-13-v0.3.5.tsv) ·
[Same-build controls](https://httpjet.net/docs/assets/release-matched-controls-2026-12-13-v0.3.5.tsv)

### Native PGO builds on x86-64 and ARM64

A separate test compared v0.3.5 with v0.3.4 on two hosts using one worker
per server, a file-backed cache and private loopback listeners. Each build
completed 2,808,000 requests across 13 workloads, three protocols and
one or eight requests in flight. Tests included byte ranges, rewrites, conditional
responses, cache hits and PHP. Host and protocol rows group the same data.

| Scope | Throughput | Typical p50 | Typical p99 | CPU per request |
|---|---:|---:|---:|---:|
| Both hosts | +30.59% | −16.91% | −16.34% | −35.07% |
| x86-64 | +23.52% | −17.53% | −18.10% | −35.03% |
| ARM64 | +33.45% | −15.82% | −15.01% | −35.08% |
| HTTP/1.1 | +32.99% | −17.53% | −17.03% | −35.84% |
| HTTP/2 | +26.34% | −12.30% | −14.72% | −29.88% |
| HTTP/3 | +32.16% | −20.76% | −19.01% | −37.89% |

Throughput uses total requests divided by summed duration. Latency
changes are medians of paired changes across configurations. CPU time
covers HTTPJet and excludes PHP and the client. These results depend
on the workload mix and do not predict latency at the CDN edge.

[Native results and 95% intervals](https://httpjet.net/docs/assets/release-native-summary-2026-12-13-v0.3.5.tsv) ·
[All native timings](https://httpjet.net/docs/assets/release-native-rounds-2026-12-13-v0.3.5.tsv)

### Three-server comparison on the shared x86-64 host

Each server served the same static file over TLS to 50 connections.
Values are requests per second. Short tests used nine rotated rounds
of 20,000 requests. Warmed tests used three rounds of ten seconds each
after two seconds of warm-up. The servers and clients shared eight vCPUs.

| Test | HTTPJet 0.3.5 | OpenLiteSpeed | nginx 1.30.4 |
|---|---:|---:|---:|
| HTTP/1.1 · 1 KiB · short | 191,547 | 200,160 | 142,330 |
| HTTP/1.1 · 1 KiB · warmed | 251,375 | 187,537 | 193,409 |
| HTTP/2 · 1 KiB · short | 412,712 | 392,842 | 186,564 |
| HTTP/2 · 1 KiB · warmed | 595,990 | 445,196 | 260,295 |
| HTTP/2 · 64 KiB · short | 100,504 | 59,236 | 35,415 |
| HTTP/2 · 64 KiB · warmed | 110,929 | 65,659 | 56,069 |

OpenLiteSpeed led the short HTTP/1.1 test. HTTPJet led the warmed tests
shown here. The short 1 KiB HTTP/2 ranges for HTTPJet and OpenLiteSpeed overlapped.
HTTPJet and nginx wrote access logs. OpenLiteSpeed had logging disabled
in the main run. The [complete comparison](https://httpjet.net/performance/comparisons/)
includes more paths and the [release details](https://httpjet.net/performance/v0.3.5/)
include a separate OpenLiteSpeed run with rewrite rules and logging enabled.

### Historical measurements

Dedicated-client table, measured 2026-11-11 for the 0.2.0 release in the topology LiteSpeed and nginx
publish their benchmarks in: `h2load` (nghttp2) on a **dedicated
load-generator VM** (c4-highcpu-8, same cloud zone) against servers unpinned
on the full host, over the private network, with production traffic live.
Three rotated passes per cell, median shown; 1M requests per HTTP/2 cell. The
servers ran one at a time on one port the VPC firewall allows; nginx completes
50,000 requests per HTTP/2 cell (`keepalive_requests 1000` on 50 connections,
set for parity), so its HTTP/2 cells are short and noisier.

| Workload | httpjet 0.2.0 | OpenLiteSpeed | nginx |
|---|---:|---:|---:|
| HTTP/2, empty body, c=50 ×100 | **1,258,411 req/s** | 977,577 req/s | 483,512 req/s |
| HTTP/2, 1 KiB file, c=50 ×100 | **1,240,530 req/s** | 779,834 req/s | 409,423 req/s |
| HTTP/1.1, 1 KiB file, c=100 (`h2load --h1`) | **517,643 req/s** | 353,405 req/s | 424,879 req/s |
| HTTP/1.1, 1 KiB file, c=100 (`wrk`, 15 s) | **571,500 req/s** | 377,631 req/s | 430,111 req/s |

For version-to-version comparison, every release from v0.0.1 to v0.2.4 was
re-measured on 2026-11-21 under **identical conditions** on a dedicated lab VM
(c4-highmem-8, loopback, server pinned to 4 cores, load generator on the
other 4, each release PGO-built from its tag the same way, 3 rotated rounds,
median shown). Before benching, each binary passed the same functional
checks (start, static file, `.htaccess` page, PHP page, page-cache hit,
empty and 64 KiB files, config lint) — 15 of 15 pass.

| Workload (lab VM, 4 server / 4 loadgen cores, Unified PGO) | httpjet 0.2.2 | httpjet 0.2.3 | **httpjet 0.2.4** | 0.2.4 vs 0.2.3 |
|---|---:|---:|---:|---:|
| HTTP/2 empty body (`c=32 × 10`) | 904.0K | 860.1K | **1,291.7K** | **+50.2%** |
| HTTP/2 static 1 KiB (`c=32 × 10`) | 794.6K | 849.1K | **1,092.6K** | **+28.7%** |
| Heavy 806-line `.htaccess` H2 (`c=32 × 10`) | 672.6K | 656.9K | **879.5K** | **+33.9%** |
| Page-cache hit H2 (37 KB, `c=32 × 32`) | 679.3K | 720.3K | **849.6K** | **+18.0%** |
| HTTP/1.1 static 1 KiB (`c=100`) | 378.8K | 383.4K | **415.7K** | **+8.4%** |
| Heavy 806-line `.htaccess` H1 (`c=100`) | 341.6K | 343.1K | **381.5K** | **+11.2%** |
| PHP/LSAPI H1 (`c=40`) | 39.6K | 39.6K | **41.8K** | **+5.6%** |

In the same 2026-11-21 lab three-way, `nginx` reached 312K (HTTP/2 empty),
215K (HTTP/2 1 KiB), 265K (HTTP/2 `/robots.txt`, without `.htaccess`), 269K
(HTTP/1.1 1 KiB), and 334K (`wrk` HTTP/1.1) against httpjet 0.2.4's **1,161K**
(3.73×), **933K** (4.33×), **940K** (3.54×), **416K** (1.54×), and **486K**
(1.46×). (OpenLiteSpeed does not run in the lab layout; its cross-server
comparison is the dedicated-client table above.) Two caveats travel with
the lab data: absolute numbers move with VM placement — compare within a
run, not across runs — and PHP for v0.0.1–v0.0.3 measures cold `lsphp`-pool
ramp rather than steady state (warm, v0.0.1 sustains ~32K req/s).

These are loopback-class synthetic numbers: they isolate the server's code
path, not end-user latency. The lab is reproducible from this repo
(`scripts/lab/lab-up.sh` brings it up, `lab-down.sh` deletes it). The full
methodology, the per-release speed curve, per-round TSVs, checks, and all
raw logs are at
[httpjet.net/docs/performance](https://httpjet.net/docs/performance) and on
the [benchmark page](https://httpjet.net/benchmarks/).

### 0.3.3 (dedicated lab)

Same-VM 10-round interleaved matched Unified-PGO comparison on a dedicated GCE
`c4-highmem-8` VM (loopback, 4 server / 4 load-generator vCPUs, **340 runs,
53,200,000 requests, 0 errors**, 2026-12-07, `0.3.3` with `lto = "fat"` vs prior
`23f87323` checkpoint; raw TSVs and interactive charts at
[httpjet.net/docs/performance#release-0-3-3](https://httpjet.net/docs/performance#release-0-3-3)):

| Workload (c4-highmem-8, 10-round matched) | 23f87323 req/s | 0.3.3 req/s | Change | 23f87323 p99 | 0.3.3 p99 |
|---|---:|---:|---:|---:|---:|
| H2 empty body | 1,621,768 | 1,592,615 | −1.80% | 0.274 ms | **0.273 ms** |
| H2 static 1 KiB | 1,384,971 | 1,379,784 | −0.37% | 0.304 ms | **0.294 ms** |
| H2 static 64 KiB | 134,588 | **134,765** | **+0.13%** | 2.080 ms | 2.390 ms |
| H2 heavy `.htaccess` | 1,030,641 | **1,049,517** | **+1.83%** | 0.237 ms | 0.237 ms |
| H2 page-cache hit | 1,197,277 | **1,207,097** | **+0.82%** | 0.954 ms | **0.881 ms** |
| H2 cookied cache | 787,790 | **1,144,008** | **+45.22%** | 4.780 ms | **3.175 ms** |
| H1 static 1 KiB | 369,272 | **371,409** | **+0.58%** | 0.508 ms | **0.499 ms** |
| H1 heavy `.htaccess` | 339,099 | 338,214 | −0.26% | 0.457 ms | 0.457 ms |
| H1 PHP/LSAPI | 60,177 | **70,787** | **+17.63%** | 1.125 ms | **0.933 ms** |
| H2 PHP/LSAPI | 56,216 | **67,207** | **+19.55%** | 2.755 ms | **2.275 ms** |
| H3 empty body | 206,401 | **220,046** | **+6.61%** | 2.982 ms | **2.080 ms** |
| H3 static 1 KiB | 183,782 | 183,064 | −0.39% | 3.623 ms | **2.569 ms** |
| H3 heavy `.htaccess` | 93,811 | 89,541 | −4.55% | 27.886 ms | 29.212 ms |
| H3 page-cache hit | 99,113 | **99,249** | **+0.14%** | 26.007 ms | **25.878 ms** |
| H3 cookied cache | 99,080 | 96,881 | −2.22% | 26.739 ms | **26.634 ms** |
| H3 PHP/LSAPI | 40,465 | **40,522** | **+0.14%** | 15.214 ms | **14.626 ms** |
| H3 static 64 KiB | 19,154 | 18,731 | −2.21% | 53.684 ms | 64.815 ms |

### 0.3.2 vs 0.2.9 (dedicated lab)

Same-VM 10-round interleaved matched Unified-PGO comparison on a dedicated GCE
`c4-highmem-8` VM (loopback, 4 server / 4 load-generator vCPUs, **340 runs,
53,200,000 requests, 0 errors**, 2026-12-03, `0.3.2` with `lto = "fat"`; raw
TSVs and interactive charts at
[httpjet.net/docs/performance#release-0-3-2](https://httpjet.net/docs/performance#release-0-3-2)):

| Workload (c4-highmem-8, 10-round matched) | 0.2.9 req/s | 0.3.2 req/s | Change | 0.2.9 p99 | 0.3.2 p99 |
|---|---:|---:|---:|---:|---:|
| H2 empty body | 1,757,607 | **1,788,213** | **+1.74%** | 0.142 ms | **0.132 ms** |
| H2 static 1 KiB | 1,509,905 | **1,556,574** | **+3.09%** | 0.224 ms | **0.217 ms** |
| H2 static 64 KiB | 152,524 | **153,229** | **+0.46%** | 2.050 ms | 2.070 ms |
| H2 heavy `.htaccess` | 1,146,603 | **1,185,052** | **+3.35%** | 0.200 ms | **0.195 ms** |
| H2 page-cache hit | 1,318,265 | 1,314,780 | −0.26% | 0.828 ms | 0.874 ms |
| H2 cookied cache | 165,479 | **957,806** | **+478.81%** | 10.625 ms | **1.070 ms** |
| H1 static 1 KiB | 407,918 | **413,352** | **+1.33%** | 0.467 ms | **0.462 ms** |
| H1 heavy `.htaccess` | 375,915 | **376,702** | **+0.21%** | 0.424 ms | **0.417 ms** |
| H1 PHP/LSAPI | 68,244 | **69,198** | **+1.40%** | 1.020 ms | **1.008 ms** |
| H2 PHP/LSAPI | 63,092 | **64,876** | **+2.83%** | 2.575 ms | **2.490 ms** |
| H3 empty body | 139,549 | **217,023** | **+55.52%** | 3.420 ms | **2.426 ms** |
| H3 static 1 KiB | 121,439 | **186,623** | **+53.68%** | 4.222 ms | **2.804 ms** |
| H3 heavy `.htaccess` | 101,094 | **144,992** | **+43.42%** | 4.762 ms | 6.305 ms |
| H3 page-cache hit | 98,116 | **121,871** | **+24.21%** | 5.178 ms | 22.432 ms |
| H3 cookied cache | 61,317 | **114,572** | **+86.85%** | 9.788 ms | 22.729 ms |
| H3 PHP/LSAPI | 44,596 | 43,414 | −2.65% | 13.482 ms | 14.144 ms |
| H3 static 64 KiB | 11,780 | 11,743 | −0.32% | 39.184 ms | 50.117 ms |

### 0.3.1-2 vs 0.2.9 (dedicated lab & ARM64 verification)

Same-VM 10-round interleaved matched Unified-PGO comparison on a dedicated GCE
`c4-highmem-8` VM (loopback, 4 server / 4 load-generator vCPUs, **340 runs,
53,200,000 requests, 0 errors**, 2026-12-02; raw TSVs and interactive charts at
[httpjet.net/docs/performance#release-0-3-1](https://httpjet.net/docs/performance#release-0-3-1)):

| Workload (c4-highmem-8, 10-round matched) | 0.2.9 req/s | 0.3.1-2 req/s | Change | 0.2.9 p99 | 0.3.1-2 p99 |
|---|---:|---:|---:|---:|---:|
| H2 empty body | 1,799,623 | **1,825,442** | **+1.43%** | 0.128 ms | **0.127 ms** |
| H2 static 1 KiB | 1,592,906 | **1,601,908** | **+0.57%** | 0.197 ms | **0.189 ms** |
| H2 static 64 KiB | 166,781 | 165,192 | −0.95% | 1.830 ms | 1.955 ms |
| H2 heavy `.htaccess` | 1,202,390 | 1,189,837 | −1.04% | 0.186 ms | 0.196 ms |
| H2 page-cache hit | 1,441,135 | 1,437,609 | −0.24% | 0.611 ms | 0.676 ms |
| H2 cookied cache | 160,482 | **164,758** | **+2.66%** | 10.505 ms | **10.140 ms** |
| H1 static 1 KiB | 418,901 | **420,895** | **+0.48%** | 0.439 ms | 0.446 ms |
| H1 heavy `.htaccess` | 387,198 | **392,520** | **+1.37%** | 0.409 ms | 0.412 ms |
| H1 PHP/LSAPI | 59,403 | **63,050** | **+6.14%** | 1.210 ms | **1.110 ms** |
| H2 PHP/LSAPI | 55,513 | **58,225** | **+4.88%** | 6.945 ms | **6.480 ms** |
| H3 empty body | 153,102 | **153,985** | **+0.58%** | 3.143 ms | **3.056 ms** |
| H3 static 1 KiB | 128,869 | 127,999 | −0.68% | 3.787 ms | 3.815 ms |
| H3 heavy `.htaccess` | 110,221 | 108,069 | −1.95% | 4.087 ms | 4.162 ms |
| H3 page-cache hit | 107,100 | 106,576 | −0.49% | 4.429 ms | **4.403 ms** |
| H3 cookied cache | 67,117 | **68,364** | **+1.86%** | 8.840 ms | 8.843 ms |
| H3 PHP/LSAPI | 44,829 | **45,479** | **+1.45%** | 13.575 ms | **13.283 ms** |
| H3 static 64 KiB | 13,391 | 13,156 | −1.76% | 43.785 ms | **41.740 ms** |

In separate isolated matched native-PGO **ARM64** comparisons (`unshare`+`chroot`
jail, calibrated A/A controls, alternating AB/BA pairs, two chained 17.6M-request
8-workload runs comparing 0.3.0 against 0.2.9 `c4200be2`), `0.3.0` improved
`php-h1` (11M matched requests total) by **~+2.82% RPS**, **~−4.63% CPU/req**,
**~−2.36% p50**, and **~−5.49% p99**, while also reducing CPU/req on
`static-h2` (−2.58%) and `heavy-h1` (−4.81%) and p50 on `cache-h2` (−4.07%).

## Install on Linux

The installer is designed for fresh Linux servers on **amd64/x86-64 or arm64/aarch64**.
The kernel and service sandbox must allow **io_uring**; there is no epoll fallback.
The installer reports startup failures caused by io_uring restrictions and does
not change the host's global kernel policy. A Rust toolchain, LiteSpeed, PHP and
a domain name are not required on the target server.

### Install a published release

Download the installer from the latest GitHub release, then run it with root privileges:

```bash
curl -fsSLo install.sh https://github.com/faratech/httpjet/releases/latest/download/install.sh
sudo sh ./install.sh
```

The published script contains the archive's public key and release URLs. The
repository's [`install.sh.in`](packaging/installer/install.sh.in) is a template
with placeholders; it cannot install a release until the publisher renders it.
Published release assets carry GitHub Actions publication attestations. To check
the downloaded installer with the optional GitHub CLI before running the second command:

```bash
gh attestation verify ./install.sh --repo faratech/httpjet \
  --signer-workflow faratech/httpjet/.github/workflows/installer-publish-now.yml
```

The [GitHub release downloads](https://github.com/faratech/httpjet/releases/latest) also provide
DEB, RPM and static Linux archives for both architectures, plus source code.
The installer configures the signed package repository when a native package
manager is supported.

The default `--method auto` chooses a native DEB/APT or RPM package on recognized
Debian/Ubuntu or Fedora/RHEL/SUSE family systems running systemd with the matching
package manager. It otherwise uses a signed portable archive and detects systemd,
OpenRC, runit or a supported SysV layout. You can choose the portable archive and
service adapter explicitly:

```bash
sudo sh ./install.sh --method binary --init openrc
```

If the host uses an unrecognized supervisor, use `--init none` to install without
enabling or starting a service, then run it in the foreground:

```bash
sudo sh ./install.sh --method binary --init none
sudo httpjetctl run
```

Use `--version X.Y.Z-N` to select a specific published release; without it the
installer selects the signed stable release. See the
[installer notes](packaging/installer/README.md) for all options and prerequisites.
NixOS and Guix use the [NixOS module](packaging/nix/README.md) and
[Guix service](packaging/guix/README.md); immutable systems such as CoreOS use
the [container route](packaging/release/images/README.md).

### Docker and Docker Desktop with WSL 2

Run the published Linux container on Docker Engine or Docker Desktop with the
WSL 2 backend. Docker's default seccomp profile blocks io_uring, so download
both the Compose file and the supplied profile into a new directory:

```bash
curl -fsSLo compose.yaml https://raw.githubusercontent.com/faratech/httpjet/main/packaging/docker/compose.yaml
curl -fsSLo seccomp-httpjet.json https://raw.githubusercontent.com/faratech/httpjet/main/packaging/oci/seccomp-httpjet.json
docker compose up -d
```

Open `http://localhost:8080/` or `https://localhost:8443/`. The container
creates a self-signed certificate, so browsers warn until you configure a
trusted one. The certificate and logs are kept in named volumes. The host kernel
and container security policy must allow io_uring; there is no epoll fallback.

For PowerShell commands, Docker Desktop settings, a direct WSL 2 installation,
custom content and troubleshooting, see the [Docker and WSL 2 guide](packaging/docker/README.md).

### Microsoft WSL Containers (`wslc`)

Microsoft's WSL Containers runtime is separate from Docker Desktop. It can
pull the public image, but **httpjet did not start in the WSL Containers 3.0.3
Windows runner we tested**: its `io_uring_setup` call was denied with `EPERM`.
A comparison in the WSL session shows io_uring works for the same image with a
narrow per-container seccomp profile, but the current `wslc` CLI cannot select
that profile, and Windows-facing networking remains unresolved. See the
[WSL Containers diagnostics](packaging/docker/README.md#microsoft-wsl-containers-wslc)
and [comparison run](https://github.com/faratech/httpjet/actions/runs/40460449802).

### What the installer does

1. Checks the architecture, package manager and init system. It refuses an
   unmanaged httpjet installation or an occupied TCP port 80 or 443 rather than taking
   over an existing server.
2. Installs missing prerequisites through supported package managers. Portable
   installations need CA certificates, curl, GPG, OpenSSL, Python 3.8+ and util-linux
   `setpriv`; Python and `setpriv` remain required to manage the service.
3. Verifies signed repository metadata and packages, or the portable release
   manifest and archive hash, before installing the selected payload.
4. Creates a dedicated non-root `httpjet` account and installs a static welcome
   page at `/var/www/httpjet`. It validates the configuration and starts and
   enables the service on a fresh installation when an init adapter is selected.

Fresh installs serve the welcome page at `http://SERVER-IP/` and `https://SERVER-IP/`
on ports 80 and 443. HTTPS starts with a unique self-signed certificate, so browsers
warn until you configure a trusted certificate. HTTP is not automatically redirected
to HTTPS. Open TCP ports 80 and 443 in your firewall if the server must be reachable
from outside the host. Existing configurations, certificates and service state are
preserved on upgrades.

The default private key is `/etc/httpjet/tls/default.key` and its certificate is
`/etc/httpjet/tls/default.crt`. To use a certificate you already have, set `keyFile` and
`certFile` on the HTTPS listener in `/etc/httpjet/conf/httpd_config.xml`, validate
with `httpjet --root /etc/httpjet check --strict`, then restart the service.
`/etc/httpjet/listeners.env` controls the packaged HTTPS bind address.

PHP execution, page caching, metrics and automatic `.htaccess` loading are
disabled. PHP-shaped source paths are denied by the default rewrite rules. Configure application features explicitly
before using them.

### Enable automatic HTTPS

The signed Linux packages and portable archive include ACME. To enroll a site
with Let's Encrypt, point each public hostname at the server and make TCP port
80 reachable for HTTP-01 validation. In `/etc/httpjet/conf/httpd_config.xml`,
map the same exact hostnames to the vhost on both the active HTTP and HTTPS
listeners. For the stock configuration, keep the vhost name `localhost` and
replace `localhost,www.localhost,*` in both `<domain>` entries with the public
hostnames you configured in DNS.

After reviewing the CA terms, add these values to `/etc/httpjet/listeners.env`,
using the XML vhost name for `HTTPJET_ACME_VHOSTS`.

```ini
HTTPJET_ACME_VHOSTS=localhost
HTTPJET_ACME_ACCEPT_TERMS=true
```

Run `httpjet --root /etc/httpjet check --strict --packaged-listeners` and restart
the installed service. HTTPJet stores the account and certificates under
`/var/lib/httpjet/acme-managed`, renews them automatically, and redirects the
enrolled hostnames to HTTPS after their certificate is ready. For wildcard
certificates, use an explicit managed site manifest with DNS-01.

### Configure and manage the server

Put static content in `/var/www/httpjet`. The default LiteSpeed-compatible XML
configuration is under `/etc/httpjet/conf/`; logs are under `/var/log/httpjet`.
Check a fresh installation locally (the second command accepts the self-signed
certificate for this loopback check only):

```bash
curl -f http://127.0.0.1/
curl -fk https://127.0.0.1/
```

After editing configuration, validate it before restarting:

```bash
httpjet --root /etc/httpjet check --strict
```

For a native systemd installation, manage the service with systemd:

```bash
sudo systemctl restart httpjet
systemctl status httpjet
journalctl -u httpjet -n 50
```

For a portable installation, `httpjetctl` uses the recorded service adapter:

```bash
sudo httpjetctl status
sudo httpjetctl restart
sudo httpjetctl update
sudo httpjetctl rollback
sudo httpjetctl uninstall
```

Portable rollback uses a previous release retained locally; versioned payloads
live under `/opt/httpjet`. Native installations use their package manager for
updates and removal. Reruns and updates preserve administrator configuration,
website content and stopped or disabled service states. Portable uninstall
preserves configuration, content, logs, the account and its ownership record;
on Debian, `apt purge` removes packaged configuration and empty disposable
directories. Installation ownership prevents a silent switch between methods.

The [release operations guide](packaging/release/README.md) explains signing,
hosting and qualification. The matrix defines the distributions and environments
that must be tested for a release; installation on an untested distribution is
not evidence that it has been qualified.

## Build and try it

Requires Linux with io_uring and Rust 1.101.0 or newer (the workspace
`rust-version`).

```bash
git clone https://github.com/faratech/httpjet.git
cd httpjet
cargo build --release -p httpjet
target/release/httpjet --root "$PWD/examples/litespeed" check --strict
target/release/httpjet --root "$PWD/examples/litespeed" serve \
  --http-addr 127.0.0.1:8080 --https-addr "" --workers 1 --no-php
curl -H 'Host: example.test' http://127.0.0.1:8080/
```

Use `--root` with an existing LiteSpeed configuration tree. Root selection is
explicit `--root`, then `HTTPJET_ROOT`, then an installed `/etc/httpjet` tree
when its main configuration exists, then `/usr/local/lsws`. With no subcommand,
`httpjet` runs `check`. Run
`httpjet serve --help` for runtime options.

## Configuration

httpjet reads a LiteSpeed configuration tree: `conf/httpd_config.xml` under
the server root, plus one XML file per virtual host. Start from the bundled,
synthetic quick-start fixture:

- [`examples/litespeed/conf/httpd_config.xml`](examples/litespeed/conf/httpd_config.xml) — server, tuning, listener, and vhost map
- [`examples/litespeed/conf/vhosts/example.test.xml`](examples/litespeed/conf/vhosts/example.test.xml) — per-vhost document root and rewrite settings
- [`examples/litespeed/example/public/index.html`](examples/litespeed/example/public/index.html) — the page the quick start serves

Validate any tree before serving it:

```bash
target/release/httpjet --root /path/to/litespeed check --strict
```

Treat `check --strict` warnings as review items, not as proof of LiteSpeed
parity (see [Capability limits](#capability-limits)).

## Capability limits

Compatibility covers only the implemented and tested directive and protocol
surface:

- LiteSpeed XML is the configuration format; directives outside the
  implemented subset do not behave as they would under LiteSpeed.
- XML `autoIndex` at server or vhost scope enables HTTPJet’s built-in
  HTML listing for ordinary document-root directories without an index file.
  Listings are off by default. Vhosts inherit the server setting unless they
  explicitly override it. `Options -Indexes` and static-context `autoIndex=0`
  suppress listings. Enabled listings require the built-in generator. An active
  custom `autoIndexURI` or an attempt to enable listings inside a static context
  rejects the configuration. Context location mappings and rewritten paths do not
  produce built-in listings.
- `.htaccess` response-header operations are intentionally a subset of
  Apache `mod_headers`; unsupported forms are ignored rather than emulated.
- Request decompression is bounded: gzip keeps its existing default
  behavior, while Brotli and zstd uploads are opt-in
  (`--request-decompression-extra`) under a transport-independent policy.
- Short-TTL origin caching works today; reusable route-policy controls for
  microcache are not yet exposed.
- The page cache is opt-in and additionally gated per vhost and per
  response; it is inert unless enabled.
- FastCGI supports explicit named processors and CGI suffix mappings to an
  independently supervised backend. It does not spawn application processes.

## Operations

### Local diagnostics

`httpjet doctor` checks the selected configuration and samples a running
server's loopback metrics for five seconds. It never starts a server,
reloads PHP or changes configuration. On a fresh package installation
the metrics listener is disabled. Start with the offline check.

```sh
httpjet --root /etc/httpjet doctor --offline --packaged-listeners
httpjet --root /etc/httpjet doctor --offline --listener-mode legacy
httpjet --config ./httpjet.toml doctor --seconds 60
httpjet doctor --metrics-only --metrics-addr 127.0.0.1:9090 --seconds 0 --format json
```

Use a numeric loopback address. A zero-second window reports cumulative
counters. The signed change in open connections needs two observations.
The handler latency figures are histogram bucket ceilings for individually
timed handlers. HTTP/2 and HTTP/3 completion percentiles use sampled successful
transport completions. Check the sample count before interpreting p99.
With fewer than 200 samples one or two responses decide it. The JSON field
`completion_tail` counts the sampled responses over 32.8, 65.5, 131.1 and
262.1 ms, and shows where they waited when the server reports it.
The PHP first-byte mean covers measured LSAPI responses across all protocols.
The JSON field `php_ttfb_by_protocol` also gives counts, means and p50/p99
bucket ceilings for each protocol. It is empty with older servers. Each
measured LSAPI response contributes once, including requests handed from a
serving core to the pipeline. Counts exclude attempts with no first byte.
HTTP/1.0 and HTTP/1.1 share the `h1` group. Prometheus exposes the same
breakdown as `httpjet_lsapi_ttfb_by_protocol_seconds` with a `proto` label.
PHP acquisition is part of dispatch. The upstream 5xx
counts include 503 responses and cover matching backend statuses.
HTTP/2 and HTTP/3 send stalls are reported separately. Cache lookup counts
exclude loopback, while web-process CPU and page faults include background
activity and exclude separate PHP workers. Read both the raw fault counts
and per-request figures alongside connection growth after a restart.
Missing values appear as `n/a` or JSON `null`. Read failures, counter
resets and configuration errors return a nonzero status. Warnings and
performance suggestions are advisory. Configuration checks describe
the supplied files, which can differ from the running server's settings.

### Other tools

- **OCI / containers:** a hardened, non-root
  [OCI example](packaging/oci/README.md) documents the required writable
  mounts, separate TCP/UDP publication for HTTP/3, io_uring runtime
  requirements, and its non-privileged smoke gate. It is an adoption
  example, not the production deployment model.
- **systemd:** unit examples and install steps are in
  [`packaging/systemd/README.md`](packaging/systemd/README.md).
- **ACME (optional):** [automatic HTTPS](#enable-automatic-https) is opt-in at
  runtime. When building from source, enable it with `--features acme`.
- **OCSP stapling (optional):** available with `--features ocsp` and an
  explicit responder URL. It is for compatible certificate authorities,
  not current Let's Encrypt certificates (whose issuer retired OCSP).
- **Fuzzing:** targets and the continuous corpus checks are described in
  [`fuzz/README.md`](fuzz/README.md).

## Development

```bash
cargo fmt --all --check
cargo check -p httpjet --bin httpjet
cargo test --workspace
```

## Security and contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) (focused changes, regression tests,
signed commits), [SECURITY.md](SECURITY.md) (private vulnerability
reporting and the production trust boundary), and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Donations support maintenance only; they do not buy features or influence.
Funding links will appear in GitHub's Sponsor button when enabled.

## License

httpjet is [GPL-3.0-only](LICENSE), with no paid edition or license key. It
is independent of and not endorsed by LiteSpeed Technologies.
