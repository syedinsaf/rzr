//! Live progress reporting for extraction paths that do not stream through
//! `VolumeReader` (reverse tail-truncation, multi-volume RAR, and the 7z
//! fallback extractor).
//!
//! `VolumeReader` reports its own speed internally; these paths previously
//! sent only a final `speed_bps: 0.0` event, so the GUI's Speed and ETA
//! stayed at `0 B/s` / `--:--` for the whole run.
//!
//! Speed is the run's *overall average* — bytes consumed in this run over
//! elapsed wall-clock time — rather than the rate of the last interval.
//! A per-interval estimate overstates speed when the caller reports work
//! that is only buffered in memory: the 7z fallback's pipelined writer
//! decodes far ahead of the disk, so a 1 MiB interval measures decode-into-
//! RAM time, not end-to-end throughput, and the ETA derived from it claims
//! the run is nearly done when it is not. The overall average is bounded by
//! what actually completed in wall-clock time, so the ETA derived from it
//! cannot be inflated that way. Reports arriving before
//! `MIN_SPEED_SAMPLE` has elapsed keep the previous speed (usually `0.0`):
//! the first burst of buffered work would otherwise publish a decode-only
//! speed. `finish` always publishes the true average, so the final event
//! always carries a usable speed.

use crate::ProgressEvent;
use crossbeam_channel::Sender;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Minimum elapsed time before an intermediate `report` publishes a speed.
/// Shorter intervals would measure buffering bursts, not throughput.
const MIN_SPEED_SAMPLE: Duration = Duration::from_millis(100);

/// Live speed/ETA reporter for batch-oriented extraction paths.
///
/// Callers report the cumulative amount of archive consumed so far (`done`,
/// measured against `total`) and the amount actually freed (`freed`).
/// Reverse extraction consumes from the tail, so `done` is `total - cutoff`
/// where `cutoff` is the offset the archive was truncated to after a batch;
/// that value also stays correct when resuming, unlike a running count of
/// reclaimed bytes, which restarts from zero on resume.
pub struct ProgressReporter {
    tx: Option<Sender<ProgressEvent>>,
    total: u64,
    initial_done: u64,
    started: Instant,
    speed: f64,
}

impl ProgressReporter {
    /// `initial_done` is the amount already consumed before this run started
    /// (0 for a fresh extraction, the resumed cutoff for a resume).
    pub fn new(tx: Option<Sender<ProgressEvent>>, total: u64, initial_done: u64) -> Self {
        Self {
            tx,
            total,
            initial_done,
            started: Instant::now(),
            speed: 0.0,
        }
    }

    /// Whether any progress channel was supplied. Callers may still call
    /// `report` unconditionally; it becomes a no-op when there is no
    /// receiver.
    pub fn is_active(&self) -> bool {
        self.tx.is_some()
    }

    /// Record progress after a batch, refreshing the speed estimate from
    /// the run's overall average once enough wall-clock time has elapsed
    /// for the estimate to mean anything.
    ///
    /// Every call emits (subject to a sender being present): batches are the
    /// natural unit of work here, and a minimum-interval throttle would drop
    /// the only event for a fast batch, leaving `speed` at zero. The GUI
    /// polls at 40 ms and drains the channel, so one event per batch is safe.
    pub fn report(&mut self, done: u64, freed: u64) {
        if self.tx.is_none() {
            return;
        }
        if self.started.elapsed() >= MIN_SPEED_SAMPLE {
            self.refresh_speed(done);
        }
        self.send(done, freed);
    }

    /// Emit the final event with the run's overall average speed, however
    /// short the run was.
    pub fn finish(&mut self, done: u64, freed: u64) {
        if self.tx.is_none() {
            return;
        }
        self.refresh_speed(done);
        self.send(done, freed);
    }

    fn refresh_speed(&mut self, done: u64) {
        let dt = self.started.elapsed().as_secs_f64();
        if dt > 0.0 {
            self.speed = done.saturating_sub(self.initial_done) as f64 / dt;
        }
    }

    fn send(&self, done: u64, freed: u64) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(ProgressEvent::Progress {
                read_bytes: done,
                total_bytes: self.total,
                freed_bytes: freed,
                speed_bps: self.speed,
            });
        }
    }
}

/// Minimum gap between live reports from parallel workers. The GUI polls
/// every 40 ms, so 25 ms keeps at most one event per poll while still
/// letting the bar move smoothly within a batch.
const LIVE_THROTTLE: Duration = Duration::from_millis(25);

struct LiveState {
    inner: ProgressReporter,
    last_done: u64,
    last_emit: Instant,
}

/// Thread-safe reporter for work *inside* a parallel batch.
///
/// The reverse extractors (ZIP, TAR, 7z) run up to four entries or blocks
/// concurrently and previously reported only once per batch, after the
/// tail was truncated, so a 20-entry archive showed five leaps instead of
/// a smooth bar. Workers report their own byte counts as they go; the
/// `done` values are interpolated onto the archive-offset scale, so this
/// is a faithful progress signal, not an estimate. `freed` is 0 mid-batch
/// because nothing is reclaimed until the batch's truncation runs;
/// `checkpoint` (batch end) carries the true `reclaimed_total`.
///
/// Reports are serialized through one mutex, kept strictly monotonic
/// (workers finish out of order), and throttled. `ProgressReporter`'s
/// 100 ms speed gate still applies, so the first burst of work inside a
/// batch never publishes a speed.
pub struct LiveReporter {
    state: Mutex<LiveState>,
}

impl LiveReporter {
    pub fn new(tx: Option<Sender<ProgressEvent>>, total: u64, initial_done: u64) -> Self {
        Self {
            state: Mutex::new(LiveState {
                inner: ProgressReporter::new(tx, total, initial_done),
                last_done: initial_done,
                // One throttle window in the past so the first report goes out
                // immediately; later ones are throttled against this.
                last_emit: Instant::now()
                    .checked_sub(LIVE_THROTTLE)
                    .unwrap_or_else(Instant::now),
            }),
        }
    }

    /// Record mid-batch progress from a worker thread. Only reports that
    /// advance `done` past the last emitted value and at least
    /// `LIVE_THROTTLE` after the previous emission go out.
    pub fn report(&self, done: u64, freed: u64) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if done <= guard.last_done || guard.last_emit.elapsed() < LIVE_THROTTLE {
            return;
        }
        guard.last_done = done;
        guard.last_emit = Instant::now();
        guard.inner.report(done, freed);
    }

    /// Record a batch boundary (after journal save and tail truncation).
    /// Always emits, carrying the batch's true reclaimed byte count.
    pub fn checkpoint(&self, done: u64, freed: u64) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.last_done = guard.last_done.max(done);
        guard.inner.report(done, freed);
    }

    /// Emit the final event with the run's overall average speed.
    pub fn finish(&self, done: u64, freed: u64) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.inner.finish(done, freed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossbeam_channel::bounded;
    use std::time::Duration;

    fn drain_progress(
        rx: &crossbeam_channel::Receiver<ProgressEvent>,
    ) -> Vec<(u64, u64, u64, f64)> {
        let mut out = Vec::new();
        while let Ok(ProgressEvent::Progress {
            read_bytes,
            total_bytes,
            freed_bytes,
            speed_bps,
        }) = rx.try_recv()
        {
            out.push((read_bytes, total_bytes, freed_bytes, speed_bps));
        }
        out
    }

    #[test]
    fn reporter_emits_nothing_without_a_sender() {
        let mut r = ProgressReporter::new(None, 100, 0);
        r.report(50, 50);
        r.finish(100, 100);
    }

    #[test]
    fn finish_reports_full_progress_with_nonzero_speed() {
        let (tx, rx) = bounded::<ProgressEvent>(8);
        let mut r = ProgressReporter::new(Some(tx), 1000, 0);
        r.finish(1000, 1000);
        let events = drain_progress(&rx);
        assert_eq!(events.len(), 1);
        let (read, total, freed, speed) = events[0];
        assert_eq!((read, total, freed), (1000, 1000, 1000));
        assert!(speed > 0.0, "expected a positive speed, got {speed}");
    }

    #[test]
    fn report_emits_after_every_batch_with_a_positive_speed() {
        let (tx, rx) = bounded::<ProgressEvent>(8);
        // Resume: 400 of 1000 bytes were already consumed by the prior run.
        let mut r = ProgressReporter::new(Some(tx), 1000, 400);
        r.report(500, 500);
        let first = drain_progress(&rx);
        assert_eq!(first.len(), 1, "first batch must emit immediately");
        assert_eq!(first[0].0, 500);
        std::thread::sleep(Duration::from_millis(120));
        r.report(700, 700);
        let events = drain_progress(&rx);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, 700);
        assert!(events[0].3 > 0.0);
    }

    #[test]
    fn live_reporter_stays_monotonic_and_throttles_bursts() {
        // Workers finish out of order, so a report for a smaller `done`
        // than the last emission must not move the bar backwards.
        let (tx, rx) = bounded::<ProgressEvent>(4096);
        let live = LiveReporter::new(Some(tx), 1000, 0);
        for done in [100u64, 300, 250, 400] {
            live.report(done, 0);
        }
        let events = drain_progress(&rx);
        assert_eq!(
            events.len(),
            1,
            "burst reports must be throttled: {events:?}"
        );
        assert_eq!(events[0].0, 100);
        live.checkpoint(400, 400);
        let events = drain_progress(&rx);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, 400);
        assert_eq!(events[0].2, 400);
        std::thread::sleep(Duration::from_millis(30));
        live.report(500, 0);
        let events = drain_progress(&rx);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, 500);
    }

    #[test]
    fn live_reporter_without_a_sender_is_a_noop() {
        let live = LiveReporter::new(None, 100, 0);
        live.report(50, 0);
        live.checkpoint(50, 50);
        live.finish(100, 100);
    }

    #[test]
    fn burst_reports_do_not_inflate_speed_beyond_run_average() {
        // Regression test for the 7z fallback: the pipelined writer lets the
        // decode loop report many 1 MiB chunks in milliseconds, far ahead of
        // the disk. A per-interval EMA published those decode-only rates and
        // the GUI showed ETA 0:01 for a run that took 10-20 s. The speed must
        // stay 0.0 until real elapsed time has passed, and afterwards must
        // never exceed done / elapsed, i.e. the run's overall average.
        let (tx, rx) = bounded::<ProgressEvent>(4096);
        let mut r = ProgressReporter::new(Some(tx), 1_000_000_000, 0);
        for done in (1..=100).map(|i| i * 1_048_576) {
            r.report(done, 0);
        }
        let burst = drain_progress(&rx);
        assert_eq!(burst.len(), 100);
        assert!(
            burst.iter().all(|(_, _, _, speed)| *speed == 0.0),
            "burst reports must not publish a decode-only speed: {burst:?}"
        );

        std::thread::sleep(Duration::from_millis(120));
        r.report(10_000_000, 0);
        let events = drain_progress(&rx);
        assert_eq!(events.len(), 1);
        let speed = events[0].3;
        assert!(
            speed > 0.0,
            "expected a positive speed after the gate, got {speed}"
        );
        // At least MIN_SPEED_SAMPLE has elapsed, so the average is bounded
        // by done / 0.1 s. A burst-inflated estimate would be many times this.
        assert!(
            speed <= 10_000_000f64 / 0.1,
            "speed {speed} exceeds the run average bound"
        );
    }
}
