//! T-COMPAT-082 — timeouts parity.
//!
//! Port of the upstream unit tests in Caddy v2.11.9's
//! `modules/caddyhttp/timeouts/timeouts_test.go` (the `http.handlers.timeouts` middleware,
//! oracle `timeouts.go`) onto this build's public surfaces.
//!
//! ## Upstream middleware shape (oracle `timeouts.go`)
//!
//! The `timeouts` directive overrides the server-wide idle timeouts for one route:
//! `read_timeout` / `read_min_rate` wrap or override the request body with an
//! `IdleTimeoutReader`, `write_timeout` / `write_min_rate` / `max_write_chunk` do the same for
//! the response writer, both restored when the handler returns. Caddyfile spellings: the token
//! form `timeouts <duration>` (sets both read and write) and the block form with
//! `read_timeout`, `read_min_rate`, `write_timeout`, `write_min_rate`, `max_write_chunk`.
//!
//! ## What this build has today
//!
//! * `http.handlers.timeouts` is **not implemented**: the Caddyfile adapter lists `timeouts`
//!   in `RECOGNISED_UNIMPLEMENTED_DIRECTIVES` (`crates/config/src/adapter.rs`), so it is
//!   rejected as `config.unsupported` ("recognised construct, not implemented by this build")
//!   rather than `config.invalid` ("unrecognized directive"). Caddy v2.11.9 registers the
//!   module, which is why the unsupported (not invalid) class is the parity match.
//! * The only per-transfer timeout surface in `caddy-rs-http` is the min-rate deadline on
//!   [`StreamingBody::with_min_rate`]: `deadline = Start + window + transferred/min_rate`
//!   (credit), re-checked on every `poll_frame`, aborting with [`BodyError::MinRate`] once
//!   exhausted. A huge `min_rate` zeroes the credit, which is exactly the "hard, non-idle-reset
//!   deadline" the upstream test guards against.
//! * Server-wide idle timeouts (`idle_timeout`, `read_idle_timeout`, `write_idle_timeout`) live
//!   in `caddy-rs-server` (`ServerLimits`), a different package; the per-route override machinery
//!   (`IdleTimeoutReader`/`IdleTimeoutWriter`, in-place `Override`, restore-on-return) has no
//!   counterpart here yet.
//!
//! The upstream tests that need the missing handler are ported as `#[ignore]`-marked divergence
//! records: each keeps the oracle's name, assertions, and expected values, and pins the
//! currently observable state (the directive-level gap) until the handler lands.

use std::time::{Duration, Instant};

use bytes::Bytes;
use caddy_rs_config::adapt;
use caddy_rs_http::{BodyError, StreamingBody};
use tokio::sync::mpsc;

/// Oracle token form: `timeouts <duration>` sets both the read and write timeout.
const TIMEOUTS_TOKEN_CADDYFILE: &str = ":8080 {\n\ttimeouts 30s\n\trespond ok\n}\n";

/// Oracle block form, spelled with the JSON field names from `timeouts.go`.
const TIMEOUTS_BLOCK_CADDYFILE: &str = ":8080 {\n\ttimeouts {\n\t\tread_timeout 5s\n\t\tread_min_rate 1024\n\t\twrite_timeout 10s\n\t\twrite_min_rate 2048\n\t\tmax_write_chunk 4096\n\t}\n\trespond ok\n}\n";

/// The oracle's `pacedReader`: `chunk_count` chunks of `chunk_size` bytes, sleeping `delay`
/// before each one, simulating a client that trickles a request body.
fn spawn_paced_body(
    chunk_size: usize,
    chunk_count: usize,
    delay: Duration,
) -> mpsc::Receiver<Result<Bytes, BodyError>> {
    let (tx, rx) = mpsc::channel(chunk_count.max(1));
    tokio::spawn(async move {
        for _ in 0..chunk_count {
            tokio::time::sleep(delay).await;
            let chunk = Bytes::from(vec![0u8; chunk_size]);
            // A consumer that aborts (e.g. a fired min-rate deadline) drops the receiver.
            if tx.send(Ok(chunk)).await.is_err() {
                break;
            }
        }
        // Channel closes here: end of stream, mirroring `pacedReader`'s `io.EOF`.
    });
    rx
}

/// Pins the currently observable timeouts state: the directive is a recognised Caddy v2.11.9
/// construct that this build does not implement yet, in both Caddyfile spellings.
///
/// The located `config.unsupported` error renders as
/// ``configuration at `{path}` is not supported by this build: {feature}`` (CoreError's
/// Display), where the feature is the adapter's `directive `timeouts`; see …` wording — so
/// the directive name appears *after* the "not supported by this build" marker, not before.
fn assert_timeouts_directive_gap() {
    for caddyfile in [TIMEOUTS_TOKEN_CADDYFILE, TIMEOUTS_BLOCK_CADDYFILE] {
        let error = adapt(caddyfile).expect_err("`timeouts` is not implemented by this build yet");
        let message = error.to_string();
        assert_eq!(error.code(), "config.unsupported", "{message}");
        assert!(
            message.contains("is not supported by this build: directive `timeouts`"),
            "{message}"
        );
    }
}

/// Port of `TestTimeouts_ReadTimeoutIsIdleReset` (oracle, 150 ms timeout; 8 chunks of 8 bytes,
/// `timeout/4` apart — cumulative transfer ~1.75× the timeout, every gap well under it).
///
/// Oracle: the read timeout is an *idle* reset, so the trickle survives with `200 OK`.
/// This build's analogue is the credit-based min-rate deadline: with a small `min_rate`, the
/// allowance grows with transferred bytes (`window + transferred/min_rate`), so the same
/// trickle completes. Gaps here are 60 ms against a 200 ms window (cumulative ~420 ms > 2×
/// window); at 64 B/s the 64-byte transfer earns 1 s of credit, far outlasting the trickle.
#[tokio::test]
async fn timeouts_read_timeout_is_idle_reset() {
    const WINDOW: Duration = Duration::from_millis(200);
    const DELAY: Duration = Duration::from_millis(60);
    const CHUNK_SIZE: usize = 8;
    const CHUNK_COUNT: usize = 8;

    let start = Instant::now();
    let body = StreamingBody::from_chunks(spawn_paced_body(CHUNK_SIZE, CHUNK_COUNT, DELAY))
        .with_min_rate(64, WINDOW, start);

    let bytes = body
        .into_bytes()
        .await
        .expect("trickle within the credit-backed allowance must survive");
    assert_eq!(
        bytes.len(),
        CHUNK_SIZE * CHUNK_COUNT,
        "all trickled bytes must arrive"
    );
}

/// The other half of the oracle's guard comment: "a hard (non-idle-reset) deadline would kill
/// this". `min_rate = u64::MAX` zeroes the credit, reducing the deadline to the bare window —
/// the hard-deadline mode — and the same trickle is then cut with [`BodyError::MinRate`].
#[tokio::test]
async fn timeouts_hard_deadline_cuts_a_trickle_body() {
    const WINDOW: Duration = Duration::from_millis(200);
    const DELAY: Duration = Duration::from_millis(60);
    const CHUNK_SIZE: usize = 8;
    const CHUNK_COUNT: usize = 8;

    let start = Instant::now();
    let body = StreamingBody::from_chunks(spawn_paced_body(CHUNK_SIZE, CHUNK_COUNT, DELAY))
        .with_min_rate(u64::MAX, WINDOW, start);

    let error = body
        .into_bytes()
        .await
        .expect_err("a hard deadline (zero credit) must cut the trickle");
    match error {
        BodyError::MinRate {
            min_rate,
            transferred,
        } => {
            assert_eq!(
                min_rate,
                u64::MAX,
                "credit must be zero for the hard-deadline mode"
            );
            assert!(
                transferred <= (CHUNK_SIZE * CHUNK_COUNT) as u64,
                "transferred {transferred} must not exceed the trickle size"
            );
        }
        other => panic!("expected BodyError::MinRate, got {other:?}"),
    }
}

/// Directive-level parity for `http.handlers.timeouts`: Caddy v2.11.9 registers the module, so
/// both Caddyfile spellings must be the *unsupported* class (recognised construct, this build
/// lacks it), never the malformed-Caddyfile `config.invalid` class.
#[test]
fn timeouts_directive_is_recognised_but_unsupported() {
    assert_timeouts_directive_gap();
}

/// Control for the test above, mirroring the adapter's class split: a directive name Caddy
/// itself does not know is `config.invalid` with Caddy's "unrecognized directive" wording, so
/// `timeouts` landing in the unsupported class is what makes it a stock-compat match.
#[test]
fn unrecognised_directive_stays_invalid_not_unsupported() {
    let error = adapt(":8080 {\n\ttotally_bogus\n\trespond ok\n}\n")
        .expect_err("an unrecognised directive is invalid Caddyfile");
    let message = error.to_string();
    assert_eq!(error.code(), "config.invalid", "{message}");
    assert!(
        message.contains("unrecognized directive: totally_bogus"),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// Divergence records: upstream tests that need the missing `http.handlers.timeouts`
// handler (and the `IdleTimeoutReader`/`IdleTimeoutWriter` override machinery). Each keeps
// the oracle's assertions verbatim-in-prose; the body pins the directive-level gap. Un-ignore
// (and port for real) when the handler lands.
// ---------------------------------------------------------------------------

/// Port of `TestTimeoutsStopsReadDeadlineBeforeReturning` (oracle, 1 s read timeout).
///
/// Oracle assertions: a `readDeadlineRecorder` ResponseWriter sees exactly one non-zero
/// `SetReadDeadline` during the handler; after `ServeHTTP` returns, draining the body records
/// no further deadline (the deadline was stopped before returning, not left armed for the
/// drain). Divergence: `caddy-rs-http` has no response-writer/read-deadline wrapper surface;
/// the server crate enforces timeouts at the hyper boundary instead.
#[test]
#[ignore = "divergence T-COMPAT-082: no SetReadDeadline surface in caddy-rs-http (upstream IdleTimeoutReader/writer wrappers are unported)"]
fn timeouts_stops_read_deadline_before_returning() {
    assert_timeouts_directive_gap();
}

/// Port of `TestTimeoutsSkipsDrainDeadlineWithoutBody` (oracle, 1 s read timeout).
///
/// Oracle assertions: a bodyless GET through the timeouts handler records *zero* deadlines —
/// the drain deadline is skipped when there is no request body. Divergence: same missing
/// read-deadline recorder surface as above.
#[test]
#[ignore = "divergence T-COMPAT-082: no read-deadline recorder surface in caddy-rs-http"]
fn timeouts_skips_drain_deadline_without_body() {
    assert_timeouts_directive_gap();
}

/// Port of `TestTimeouts_WriteMaxChunkOverride` (oracle: 10 000-byte write, `max_chunk` 100,
/// 1 s write timeout).
///
/// Oracle assertions: the response still delivers all 10 000 bytes (`EqualValues(size, n)`) —
/// the chunking bounds each underlying write without losing data. Divergence: `MaxWriteChunk`
/// has no handler surface here; the field name is only known to `caddy-rs-config-tx`'s
/// validation vocabulary.
#[test]
#[ignore = "divergence T-COMPAT-082: no MaxWriteChunk write-chunking surface in caddy-rs-http"]
fn timeouts_write_max_chunk_override() {
    assert_timeouts_directive_gap();
}

/// Port of `TestTimeoutsTakePrecedence` (oracle: short 100 ms / long 2 s / pause 300 ms over a
/// 2-chunk paced body).
///
/// Oracle table (expected status): route extends server-wide → 200; route shortens
/// server-wide → 408; inner extends outer → 200; inner shortens outer → 408; inner extends
/// both → 200. The most specific scope wins. Divergence: needs the nested timeouts handler
/// stack plus the server-wide idle-timeout context (`caddyhttp.IdleTimeoutReader`,
/// `ContextWithIdleTimeouts`), none of which exist in this crate yet.
#[test]
#[ignore = "divergence T-COMPAT-082: no nested timeouts handler stack / server-wide idle context in caddy-rs-http"]
fn timeouts_take_precedence() {
    assert_timeouts_directive_gap();
}

/// Port of `TestTimeoutsOverrideServerWide` (oracle: server-wide 1 h, route 1 min,
/// `MaxChunk` 1000 → 100).
///
/// Oracle assertions: inside the handler the *same* reader/writer objects are overridden in
/// place (`assert.Same` on `w` and `r.Body`, `Deadline.Timeout == 1 min`, `MaxChunk == 100`);
/// a read arms the deadline within `[before+1 min, now+1 min]`; on return the server-wide
/// settings are back (`1 h`, `MaxChunk 1000`) and the re-armed deadlines land within the
/// server-wide window. Divergence: needs the in-place `Override`/restore machinery.
#[test]
#[ignore = "divergence T-COMPAT-082: no in-place IdleTimeoutReader/Writer override+restore in caddy-rs-http"]
fn timeouts_override_server_wide() {
    assert_timeouts_directive_gap();
}

/// Port of `TestTimeoutsKeepServerWideMaxWriteChunk` (oracle: server-wide `MaxChunk` 1000,
/// route `WriteTimeout` 1 min with no `MaxWriteChunk`).
///
/// Oracle assertion: `writer.MaxChunk` stays 1000 inside the handler — a route write timeout
/// without its own chunk bound keeps the server-wide bound. Divergence: same missing writer
/// surface as `timeouts_write_max_chunk_override`.
#[test]
#[ignore = "divergence T-COMPAT-082: no server-wide MaxWriteChunk writer surface in caddy-rs-http"]
fn timeouts_keep_server_wide_max_write_chunk() {
    assert_timeouts_directive_gap();
}

/// Port of `TestTimeoutsRearmReadDeadlineHTTP2` (oracle: server-wide 100 ms armed by a pre-handler
/// 8-byte read, route 2 s, 300 ms pause over HTTP/2 + TLS).
///
/// Oracle assertions: `resp.ProtoMajor == 2` and `200 OK` — the route timeout *re-arms* the
/// deadline the server-wide reader had armed, because on HTTP/2 the deadline is a timer that
/// fails the body even with no read in flight. Divergence: needs both the handler and the
/// h2 deadline-rearm machinery.
#[test]
#[ignore = "divergence T-COMPAT-082: no HTTP/2 read-deadline re-arm surface in caddy-rs-http"]
fn timeouts_rearm_read_deadline_http2() {
    assert_timeouts_directive_gap();
}
