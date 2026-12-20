//! An exact sliding-window rate limiter that enforces several limits at once.
//!
//! A [`RateLimiter`] holds one or more [`Limit`]s, for example
//! 1,200 requests per 5 minutes **and** 200 requests per second.
//! Each call to [`RateLimiter::acquire`] or [`RateLimiter::try_acquire`] that succeeds is an
//! *admission*. The limiter records every admission in one log of instants and charges every
//! limit with that one record, at the same instant and under one lock.
//!
//! # Guarantee
//!
//! For each limit, at most `requests` admissions happen in any half-open interval
//! `[t, t + per)`. An admission at `t0` frees its slot at exactly `t0 + per`.
//! Each admission happens at the earliest instant at which every limit has room and no
//! [block](RateLimiter::block_until) is active (see [Timer resolution](#timer-resolution)).
//!
//! # Why not GCRA or a token bucket
//!
//! GCRA and token-bucket limiters (for example the `governor`, `leaky-bucket` and `ratelimit`
//! crates) control the *average* rate. To express `1200/5m` they use a burst of 1,200 and a
//! refill of 1,200 tokens per 5 minutes, that is, one token every 250 ms:
//!
//! 1. At `t = 0` the bucket is full, so 1,200 requests pass at once.
//! 2. From `t = 0` to `t = 5m` the bucket refills one token every 250 ms, so about 1,199 more
//!    requests pass before `t = 5m`.
//!
//! The interval `[0, 5m)` then holds about 2,400 requests, twice the declared limit. A server
//! that counts requests in a sliding window rejects the second half with HTTP 429. This crate
//! keeps the instant of every admission inside the window, so the count in any window is
//! exact and never exceeds the limit.
//!
//! # Clock
//!
//! The limiter reads time only through [`tokio::time::Instant`] and waits only through
//! [`tokio::time::sleep_until`]. Tests can therefore control time with
//! `tokio::time::pause()` and `tokio::time::advance()`. All arithmetic uses integer
//! [`Duration`]s and [`Instant`]s; no floating point is involved.
//!
//! # Tracing
//!
//! With the Cargo feature `tracing` (off by default), [`RateLimiter::acquire`] records the time
//! it waits for a slot as one `sliding_log_limiter.wait` span, at level INFO. An admission that
//! does not wait creates no span. Without the feature, the crate depends on Tokio only.
//!
//! # Timer resolution
//!
//! [`RateLimiter::try_acquire`] reports the exact wait, to the nanosecond.
//! [`RateLimiter::acquire`] sleeps with a Tokio timer, which has a resolution of 1 ms and never
//! fires early. `acquire` therefore admits at the first wake-up at or after the earliest
//! permitted instant, which can be up to about 1 ms later, plus scheduling latency. The
//! admission is recorded at the instant it actually happens, so a late wake-up never weakens
//! the guarantee.
//!
//! # Fairness
//!
//! <div class="warning">
//!
//! Fairness between concurrent waiters is **not** guaranteed. When several tasks wait for the
//! same instant, the first task that takes the lock is admitted and the others wait again.
//! A task can be overtaken by later callers any number of times.
//!
//! </div>
//!
//! # Memory
//!
//! The log keeps the admissions of the last [history](RateLimiter::history). Each call to
//! [`acquire`](RateLimiter::acquire), [`try_acquire`](RateLimiter::try_acquire) and
//! [`admitted_within`](RateLimiter::admitted_within) drops the older ones. For each limit, the log can hold at most
//! `requests * ceil(history / per)` entries, and the smallest of these values bounds the log.
//! With the default history (the longest window), the log holds at most the `requests` of the
//! limit with the longest window.
//!
//! # Example
//!
//! ```
//! use std::num::NonZeroU32;
//! use std::time::Duration;
//!
//! use sliding_log_limiter::{Limit, RateLimiter};
//!
//! # #[tokio::main(flavor = "current_thread", start_paused = true)]
//! # async fn main() {
//! let limiter = RateLimiter::new([
//!     Limit { requests: NonZeroU32::new(1200).unwrap(), per: Duration::from_secs(300) },
//!     Limit { requests: NonZeroU32::new(200).unwrap(), per: Duration::from_secs(1) },
//! ])
//! .unwrap();
//!
//! limiter.acquire().await; // Waits until both limits have room, then admits.
//! assert_eq!(limiter.admitted_within(Duration::from_secs(1)), Ok(1));
//! # }
//! ```

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// One rate limit: at most `requests` admissions in any half-open interval of length `per`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limit {
  /// The maximum number of admissions in any interval of length `per`.
  pub requests: NonZeroU32,
  /// The length of the sliding window. [`RateLimiter::new`] and [`RateLimiter::with_history`]
  /// reject a zero duration.
  pub per: Duration,
}

/// The reason why [`RateLimiter::new`] or [`RateLimiter::with_history`] rejects a
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
  /// The list of limits is empty.
  NoLimits,
  /// A limit has a zero `per` duration.
  ZeroDuration,
  /// The history is shorter than the longest limit window.
  HistoryTooShort {
    /// The requested history length.
    history: Duration,
    /// The longest `per` among the limits, which is the minimum history length.
    longest_window: Duration,
  },
}

impl fmt::Display for ConfigError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::NoLimits => f.write_str("a rate limiter needs at least one limit"),
      Self::ZeroDuration => f.write_str("a limit window must be longer than zero"),
      Self::HistoryTooShort {
        history,
        longest_window,
      } => write!(
        f,
        "history {history:?} is shorter than the longest limit window {longest_window:?}"
      ),
    }
  }
}

impl Error for ConfigError {}

/// The error from [`RateLimiter::admitted_within`] when the window is longer than the history.
///
/// The limiter forgets admissions older than its history, so it cannot count them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowTooLong {
  /// The requested window.
  pub window: Duration,
  /// The history of the limiter, which is the longest window it can count.
  pub history: Duration,
}

impl fmt::Display for WindowTooLong {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "window {:?} is longer than the limiter history {:?}",
      self.window, self.history
    )
  }
}

impl Error for WindowTooLong {}

/// The error from [`RateLimiter::try_acquire`] when the limiter cannot admit now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Throttled {
  wait: Duration,
}

impl Throttled {
  /// Returns how long the caller must wait before an admission becomes possible.
  ///
  /// The value is exact unless other callers are admitted or extend the block in the
  /// meantime; those events can only make the wait longer. When the earliest permitted
  /// instant cannot be represented as an [`Instant`], the value is [`Duration::MAX`].
  #[must_use]
  pub fn wait(&self) -> Duration {
    self.wait
  }
}

impl fmt::Display for Throttled {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "rate limited, retry after {:?}", self.wait)
  }
}

impl Error for Throttled {}

/// An exact sliding-window rate limiter that enforces several [`Limit`]s at once.
///
/// See the [crate documentation](crate) for the guarantee, the clock, fairness and memory use.
/// Share a limiter between tasks through a reference or an [`Arc`](std::sync::Arc).
#[derive(Debug)]
pub struct RateLimiter {
  limits: Box<[Limit]>,
  history: Duration,
  state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
  /// Admission instants in ascending order. Holds every admission younger than `history`.
  log: VecDeque<Instant>,
  /// No admission happens before this instant.
  blocked_until: Option<Instant>,
}

/// When the next admission becomes possible.
enum Earliest {
  /// An admission is possible at the current instant.
  Now,
  /// An admission becomes possible at this future instant.
  At(Instant),
  /// The earliest permitted instant is later than the last representable [`Instant`].
  Never,
}

impl RateLimiter {
  /// Creates a limiter that enforces every limit in `limits`.
  ///
  /// The history is the longest `per` among the limits.
  ///
  /// # Errors
  ///
  /// Returns [`ConfigError::NoLimits`] when `limits` is empty, and
  /// [`ConfigError::ZeroDuration`] when a limit has a zero `per`.
  pub fn new(limits: impl IntoIterator<Item = Limit>) -> Result<Self, ConfigError> {
    let limits = validate(limits)?;
    let history = longest_window(&limits);
    Ok(Self::from_parts(limits, history))
  }

  /// Creates a limiter that enforces every limit in `limits` and keeps admissions for
  /// `history`, so that [`admitted_within`](Self::admitted_within) can count windows up to
  /// that length.
  ///
  /// # Errors
  ///
  /// Returns the errors of [`new`](Self::new), and [`ConfigError::HistoryTooShort`] when
  /// `history` is shorter than the longest `per` among the limits.
  pub fn with_history(
    limits: impl IntoIterator<Item = Limit>,
    history: Duration,
  ) -> Result<Self, ConfigError> {
    let limits = validate(limits)?;
    let longest_window = longest_window(&limits);
    if history < longest_window {
      return Err(ConfigError::HistoryTooShort {
        history,
        longest_window,
      });
    }
    Ok(Self::from_parts(limits, history))
  }

  fn from_parts(limits: Box<[Limit]>, history: Duration) -> Self {
    Self {
      limits,
      history,
      state: Mutex::new(State::default()),
    }
  }

  /// Returns the limits that this limiter enforces, in the order given at construction.
  #[must_use]
  pub fn limits(&self) -> &[Limit] {
    &self.limits
  }

  /// Returns how long the limiter keeps admissions, which is the longest window that
  /// [`admitted_within`](Self::admitted_within) accepts.
  #[must_use]
  pub fn history(&self) -> Duration {
    self.history
  }

  /// Waits until every limit has room and no block is active, then records one admission.
  ///
  /// The admission is recorded in every limit at the same instant, under one lock.
  ///
  /// # Cancel safety
  ///
  /// This method is cancel-safe. The future records the admission and completes in the same
  /// step, so dropping it while it waits records nothing and reserves nothing.
  ///
  /// # Panics
  ///
  /// Panics when the future must wait and runs outside a Tokio runtime with the time driver
  /// enabled, as [`tokio::time::sleep_until`] does.
  pub async fn acquire(&self) {
    // With the `tracing` feature, the wait for a slot is one span, created at the
    // first wait: an admission without waiting creates no span.
    #[cfg(feature = "tracing")]
    let mut span: Option<tracing::Span> = None;
    loop {
      // The guard is dropped at the end of this block, before the future sleeps.
      let wake_at = {
        let mut state = self.lock();
        let now = Instant::now();
        match self.earliest(&mut state, now) {
          Earliest::Now => {
            state.log.push_back(now);
            return;
          }
          Earliest::At(instant) => Some(instant),
          Earliest::Never => None,
        }
      };
      let wait = async move {
        match wake_at {
          // The earliest permitted instant never moves earlier: an admission or a longer
          // block can only move it later. Sleeping until `wake_at` therefore never misses
          // an admission opportunity. Other tasks can take the slot first, so check again.
          Some(wake_at) => tokio::time::sleep_until(wake_at).await,
          // No admission is possible before the end of the representable time, and
          // nothing can make the earliest instant earlier.
          None => std::future::pending::<()>().await,
        }
      };
      #[cfg(feature = "tracing")]
      {
        use tracing::Instrument;
        let span = span.get_or_insert_with(|| tracing::info_span!("sliding_log_limiter.wait"));
        wait.instrument(span.clone()).await;
      }
      #[cfg(not(feature = "tracing"))]
      wait.await;
    }
  }

  /// Records one admission now if every limit has room and no block is active.
  ///
  /// # Errors
  ///
  /// Returns [`Throttled`] with the time until the earliest permitted instant when the
  /// limiter cannot admit now. A rejected call records nothing.
  pub fn try_acquire(&self) -> Result<(), Throttled> {
    let mut state = self.lock();
    let now = Instant::now();
    match self.earliest(&mut state, now) {
      Earliest::Now => {
        state.log.push_back(now);
        Ok(())
      }
      Earliest::At(instant) => Err(Throttled {
        wait: instant.duration_since(now),
      }),
      Earliest::Never => Err(Throttled {
        wait: Duration::MAX,
      }),
    }
  }

  /// Prevents any admission before `instant`, for example to honour an HTTP `Retry-After`
  /// header.
  ///
  /// The block ends at the latest instant passed to this method. A later call with an
  /// earlier instant does not shorten an active block. An instant in the past has no effect.
  /// A block does not record an admission and does not change any count.
  pub fn block_until(&self, instant: Instant) {
    let mut state = self.lock();
    state.blocked_until = Some(match state.blocked_until {
      Some(current) => current.max(instant),
      None => instant,
    });
  }

  /// Returns the exact number of admissions in the last `window`, that is, in the half-open
  /// interval `(now - window, now]`.
  ///
  /// An admission exactly `window` old is not counted.
  ///
  /// # Errors
  ///
  /// Returns [`WindowTooLong`] when `window` is longer than the [history](Self::history).
  pub fn admitted_within(&self, window: Duration) -> Result<usize, WindowTooLong> {
    if window > self.history {
      return Err(WindowTooLong {
        window,
        history: self.history,
      });
    }
    let mut state = self.lock();
    let now = Instant::now();
    self.prune(&mut state, now);
    Ok(match now.checked_sub(window) {
      // The log is sorted, so the admissions inside the window form its tail.
      Some(cutoff) => state.log.len() - state.log.partition_point(|&t| t <= cutoff),
      // The window starts before the earliest representable instant, so it holds the
      // whole log.
      None => state.log.len(),
    })
  }

  fn lock(&self) -> MutexGuard<'_, State> {
    // A panic cannot leave the state half-updated: every change is one push, one pop or
    // one assignment. A poisoned lock therefore still holds a consistent state.
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// Drops the admissions that are `history` old or older.
  fn prune(&self, state: &mut State, now: Instant) {
    let Some(cutoff) = now.checked_sub(self.history) else {
      return;
    };
    while state.log.front().is_some_and(|&t| t <= cutoff) {
      state.log.pop_front();
    }
  }

  /// Computes when the next admission becomes possible, as of `now`.
  fn earliest(&self, state: &mut State, now: Instant) -> Earliest {
    self.prune(state, now);
    let mut earliest = now;
    if let Some(blocked_until) = state.blocked_until {
      earliest = earliest.max(blocked_until);
    }
    for limit in &self.limits {
      let requests = usize::try_from(limit.requests.get()).unwrap_or(usize::MAX);
      // With fewer than `requests` admissions in the log, the limit has room.
      let Some(index) = state.log.len().checked_sub(requests) else {
        continue;
      };
      // The `requests`-th most recent admission holds the oldest slot that a new
      // admission would need. That slot becomes free exactly `per` after it.
      match state.log[index].checked_add(limit.per) {
        Some(frees_at) => earliest = earliest.max(frees_at),
        None => return Earliest::Never,
      }
    }
    if earliest <= now {
      Earliest::Now
    } else {
      Earliest::At(earliest)
    }
  }
}

fn validate(limits: impl IntoIterator<Item = Limit>) -> Result<Box<[Limit]>, ConfigError> {
  let limits: Box<[Limit]> = limits.into_iter().collect();
  if limits.is_empty() {
    return Err(ConfigError::NoLimits);
  }
  if limits.iter().any(|limit| limit.per.is_zero()) {
    return Err(ConfigError::ZeroDuration);
  }
  Ok(limits)
}

fn longest_window(limits: &[Limit]) -> Duration {
  limits
    .iter()
    .map(|limit| limit.per)
    .max()
    .unwrap_or(Duration::ZERO)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn limit(requests: u32, per: Duration) -> Limit {
    Limit {
      requests: NonZeroU32::new(requests).unwrap(),
      per,
    }
  }

  fn log_len(limiter: &RateLimiter) -> usize {
    limiter.lock().log.len()
  }

  /// The log never exceeds the documented bound: the smallest `requests * ceil(history / per)`.
  #[tokio::test(start_paused = true)]
  async fn the_log_stays_within_the_documented_bound() {
    let limits = [
      limit(5, Duration::from_secs(1)),
      limit(12, Duration::from_secs(5)),
    ];
    for (history_secs, bound) in [(5, 12), (10, 24)] {
      let history = Duration::from_secs(history_secs);
      let limiter = RateLimiter::with_history(limits, history).unwrap();
      // A small linear congruential generator keeps the schedule reproducible.
      let mut seed: u64 = 0x0056_0056;
      let mut longest = 0;
      for _ in 0..2000 {
        seed = seed
          .wrapping_mul(6_364_136_223_846_793_005)
          .wrapping_add(1_442_695_040_888_963_407);
        tokio::time::advance(Duration::from_millis((seed >> 33) % 400)).await;
        let _ = limiter.try_acquire();
        longest = longest.max(log_len(&limiter));
        assert!(log_len(&limiter) <= bound, "history {history:?}");
      }
      assert_eq!(
        longest, bound,
        "the schedule must fill the log, history {history:?}"
      );

      // Once every admission is `history` old, a call empties the log.
      tokio::time::advance(history).await;
      assert_eq!(limiter.admitted_within(history), Ok(0));
      assert_eq!(log_len(&limiter), 0);
    }
  }
}
