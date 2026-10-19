//! Behaviour tests for `RateLimiter`. Every test runs with paused Tokio time.
//!
//! Tests that sleep keep every instant on a whole millisecond after the runtime start,
//! because the paused Tokio clock advances to timer deadlines in whole milliseconds.

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sliding_log_limiter::{ConfigError, Limit, RateLimiter, WindowTooLong};
use tokio::time::Instant;

fn limit(requests: u32, per: Duration) -> Limit {
  Limit {
    requests: NonZeroU32::new(requests).expect("test limits have at least one request"),
    per,
  }
}

const fn ms(millis: u64) -> Duration {
  Duration::from_millis(millis)
}

const fn secs(seconds: u64) -> Duration {
  Duration::from_secs(seconds)
}

/// A small seeded pseudo-random generator (SplitMix64), so that schedules are reproducible.
struct SplitMix64(u64);

impl SplitMix64 {
  fn next(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }

  /// Returns a value in `0..bound`.
  fn below(&mut self, bound: u64) -> u64 {
    self.next() % bound
  }
}

/// An independent reference model. It decides by brute force: it counts every recorded
/// admission for every candidate instant, with no pruning and no index arithmetic.
struct Model {
  limits: Vec<Limit>,
  admissions: Vec<Instant>,
  blocked_until: Option<Instant>,
}

impl Model {
  fn new(limits: &[Limit]) -> Self {
    Self {
      limits: limits.to_vec(),
      admissions: Vec::new(),
      blocked_until: None,
    }
  }

  fn block_until(&mut self, instant: Instant) {
    self.blocked_until = Some(self.blocked_until.map_or(instant, |b| b.max(instant)));
  }

  fn admit(&mut self, instant: Instant) {
    self.admissions.push(instant);
  }

  /// Whether an admission at `t` respects the block and every limit, given the admissions
  /// recorded so far (all of them at or before `t`).
  fn allows(&self, t: Instant) -> bool {
    if self.blocked_until.is_some_and(|b| t < b) {
      return false;
    }
    self.limits.iter().all(|limit| {
      // Admissions in the half-open interval (t - per, t].
      let in_window = self
        .admissions
        .iter()
        .filter(|&&a| a <= t && t.duration_since(a) < limit.per)
        .count();
      in_window < limit.requests.get() as usize
    })
  }

  /// The earliest instant at or after `arrival` at which an admission is allowed.
  ///
  /// Without new admissions, an instant that is allowed stays allowed later. The permission
  /// can change only when the block ends or when an admission leaves a window, so the
  /// earliest allowed instant is one of these candidates.
  fn earliest(&self, arrival: Instant) -> Instant {
    let mut candidates = vec![arrival];
    candidates.extend(self.blocked_until);
    for limit in &self.limits {
      candidates.extend(self.admissions.iter().map(|&a| a + limit.per));
    }
    candidates.retain(|&c| c >= arrival);
    candidates.sort();
    candidates
      .into_iter()
      .find(|&c| self.allows(c))
      .expect("the latest candidate frees every slot")
  }
}

/// Asserts that no half-open interval `[t, t + per)` holds more than `requests` admissions.
///
/// The interval with the most admissions can always start at an admission, so checking those
/// intervals covers every interval.
fn assert_sliding_bound(admissions: &[Instant], limits: &[Limit]) {
  let mut sorted = admissions.to_vec();
  sorted.sort();
  for limit in limits {
    for &start in &sorted {
      let in_interval = sorted
        .iter()
        .filter(|&&a| a >= start && a < start + limit.per)
        .count();
      assert!(
        in_interval <= limit.requests.get() as usize,
        "{in_interval} admissions in [{start:?}, +{:?}) exceed {limit:?}",
        limit.per,
      );
    }
  }
}

#[tokio::test(start_paused = true)]
async fn ten_per_second_admits_ten_at_once_and_the_eleventh_one_second_later() {
  let limiter = RateLimiter::new([limit(10, secs(1))]).unwrap();
  let t0 = Instant::now();

  for _ in 0..10 {
    limiter.acquire().await;
    assert_eq!(Instant::now(), t0, "the first ten admissions must not wait");
  }
  assert_eq!(limiter.try_acquire().unwrap_err().wait(), secs(1));

  limiter.acquire().await;
  assert_eq!(Instant::now(), t0 + secs(1));
  assert_eq!(limiter.admitted_within(secs(1)), Ok(1));
}

#[tokio::test(start_paused = true)]
async fn seeded_schedule_matches_the_reference_model() {
  let limits = [limit(5, secs(1)), limit(12, secs(5))];
  let limiter = RateLimiter::new(limits).unwrap();
  let mut model = Model::new(&limits);
  let mut rng = SplitMix64(0x5EED_0000_0000_0056);
  let mut observed = Vec::new();
  let (mut waited, mut throttled, mut blocks) = (0_u32, 0_u32, 0_u32);

  let mut scheduled = Instant::now();
  for attempt in 0..1500 {
    // A mix of bursts, short gaps and idle periods.
    scheduled += match rng.below(4) {
      0 => Duration::ZERO,
      1 | 2 => ms(1 + rng.below(500)),
      _ => ms(500 + rng.below(5500)),
    };
    tokio::time::sleep_until(scheduled).await;
    let arrival = Instant::now();

    if rng.below(25) == 0 {
      // Sometimes earlier than an active block, which must not shorten it.
      let until = arrival + ms(rng.below(3000));
      limiter.block_until(until);
      model.block_until(until);
      blocks += 1;
    }

    let expected = model.earliest(arrival);
    if rng.below(3) == 0 {
      match limiter.try_acquire() {
        Ok(()) => {
          assert_eq!(expected, arrival, "attempt {attempt}: admitted too early");
          model.admit(arrival);
          observed.push(arrival);
        }
        Err(throttled_error) => {
          throttled += 1;
          assert!(expected > arrival, "attempt {attempt}: rejected with room");
          assert_eq!(
            throttled_error.wait(),
            expected - arrival,
            "attempt {attempt}"
          );
        }
      }
    } else {
      limiter.acquire().await;
      let admitted = Instant::now();
      assert_eq!(
        admitted, expected,
        "attempt {attempt}: not the earliest instant"
      );
      if admitted > arrival {
        waited += 1;
      }
      model.admit(admitted);
      observed.push(admitted);
    }

    for window in [secs(1), secs(5)] {
      let now = Instant::now();
      let in_model = model
        .admissions
        .iter()
        .filter(|&&a| now.duration_since(a) < window)
        .count();
      assert_eq!(limiter.admitted_within(window), Ok(in_model));
    }
  }

  // The schedule must exercise every path, or the assertions above prove little.
  assert!(waited > 100, "only {waited} admissions waited");
  assert!(throttled > 50, "only {throttled} attempts were throttled");
  assert!(blocks > 20, "only {blocks} blocks were set");
  assert_sliding_bound(&observed, &limits);
}

#[tokio::test(start_paused = true)]
async fn fifty_concurrent_tasks_respect_both_limits_at_the_earliest_instants() {
  let limits = [limit(5, secs(1)), limit(12, secs(5))];
  let limiter = Arc::new(RateLimiter::new(limits).unwrap());
  let admissions = Arc::new(Mutex::new(Vec::new()));
  let t0 = Instant::now();

  let tasks: Vec<_> = (0..50)
    .map(|_| {
      let limiter = Arc::clone(&limiter);
      let admissions = Arc::clone(&admissions);
      tokio::spawn(async move {
        for _ in 0..4 {
          limiter.acquire().await;
          admissions.lock().unwrap().push(Instant::now());
        }
      })
    })
    .collect();
  for task in tasks {
    task.await.unwrap();
  }

  let mut admissions = admissions.lock().unwrap().clone();
  admissions.sort();
  assert_eq!(admissions.len(), 200);
  assert_sliding_bound(&admissions, &limits);

  // A task re-arrives as soon as it is admitted, so a waiter exists until the last
  // admission. Each admission must then happen at the earliest instant after the previous.
  let mut model = Model::new(&limits);
  let mut previous = t0;
  for &admitted in &admissions {
    let expected = model.earliest(previous);
    assert_eq!(admitted, expected, "an admission came later than permitted");
    model.admit(expected);
    previous = expected;
  }
}

#[tokio::test(start_paused = true)]
async fn fifty_concurrent_tasks_with_random_pauses_respect_both_limits() {
  let limits = [limit(5, secs(1)), limit(12, secs(5))];
  let limiter = Arc::new(RateLimiter::new(limits).unwrap());
  let admissions = Arc::new(Mutex::new(Vec::new()));

  let tasks: Vec<_> = (0..50_u64)
    .map(|task| {
      let limiter = Arc::clone(&limiter);
      let admissions = Arc::clone(&admissions);
      let mut rng = SplitMix64(0xC0FF_EE00 + task);
      tokio::spawn(async move {
        for _ in 0..4 {
          tokio::time::sleep(ms(rng.below(3000))).await;
          limiter.acquire().await;
          admissions.lock().unwrap().push(Instant::now());
        }
      })
    })
    .collect();
  for task in tasks {
    task.await.unwrap();
  }

  let admissions = admissions.lock().unwrap().clone();
  assert_eq!(admissions.len(), 200);
  assert_sliding_bound(&admissions, &limits);
}

#[tokio::test(start_paused = true)]
async fn block_until_prevents_admissions_and_never_shortens() {
  let limiter = RateLimiter::new([limit(10, secs(1))]).unwrap();
  let t0 = Instant::now();

  limiter.block_until(t0 + secs(2));
  limiter.block_until(t0 + secs(1));
  assert_eq!(limiter.try_acquire().unwrap_err().wait(), secs(2));
  assert_eq!(
    limiter.admitted_within(secs(1)),
    Ok(0),
    "a block is not an admission"
  );

  tokio::time::sleep_until(t0 + secs(2) - ms(1)).await;
  assert_eq!(limiter.try_acquire().unwrap_err().wait(), ms(1));

  limiter.acquire().await;
  assert_eq!(Instant::now(), t0 + secs(2));

  // A block that has already ended has no effect.
  limiter.block_until(t0);
  limiter.acquire().await;
  assert_eq!(Instant::now(), t0 + secs(2));
}

#[tokio::test(start_paused = true)]
async fn waiting_acquire_wakes_when_a_block_ends() {
  let limiter = RateLimiter::new([limit(10, secs(1))]).unwrap();
  let t0 = Instant::now();

  limiter.block_until(t0 + ms(1500));
  limiter.acquire().await;
  assert_eq!(Instant::now(), t0 + ms(1500));
}

#[tokio::test(start_paused = true)]
async fn dropping_a_waiting_acquire_changes_nothing() {
  let limiter = RateLimiter::new([limit(1, secs(1))]).unwrap();
  let t0 = Instant::now();
  limiter.acquire().await;

  // The acquire future waits for t0 + 1s and is dropped at t0 + 500ms.
  let dropped = tokio::time::timeout(ms(500), limiter.acquire()).await;
  assert!(dropped.is_err(), "the acquire must still be waiting");
  assert_eq!(Instant::now(), t0 + ms(500));
  assert_eq!(limiter.admitted_within(secs(1)), Ok(1));

  limiter.acquire().await;
  assert_eq!(
    Instant::now(),
    t0 + secs(1),
    "the dropped future delayed the next caller"
  );
  assert_eq!(limiter.admitted_within(secs(1)), Ok(1));
}

#[tokio::test(start_paused = true)]
async fn admitted_within_excludes_exactly_window_old_admissions() {
  let window = secs(1);
  let limiter = RateLimiter::new([limit(10, window)]).unwrap();
  limiter.try_acquire().unwrap();

  tokio::time::advance(window - Duration::from_nanos(1)).await;
  assert_eq!(
    limiter.admitted_within(window),
    Ok(1),
    "1 ns younger than window"
  );

  tokio::time::advance(Duration::from_nanos(1)).await;
  assert_eq!(limiter.admitted_within(window), Ok(0), "exactly window old");
}

#[tokio::test(start_paused = true)]
async fn history_longer_than_the_windows_keeps_older_admissions() {
  let limiter = RateLimiter::with_history([limit(1, secs(1))], secs(10)).unwrap();
  let t0 = Instant::now();
  for _ in 0..3 {
    limiter.acquire().await;
  }
  assert_eq!(Instant::now(), t0 + secs(2));
  assert_eq!(limiter.admitted_within(secs(10)), Ok(3));
  assert_eq!(limiter.admitted_within(secs(1)), Ok(1));

  tokio::time::sleep_until(t0 + secs(10)).await;
  assert_eq!(
    limiter.admitted_within(secs(10)),
    Ok(2),
    "the admission at t0 is 10 s old"
  );
}

#[tokio::test(start_paused = true)]
async fn admitted_within_rejects_a_window_longer_than_the_history() {
  let limiter = RateLimiter::new([limit(1, secs(1)), limit(3, secs(5))]).unwrap();
  assert_eq!(limiter.history(), secs(5));
  assert_eq!(limiter.admitted_within(secs(5)), Ok(0));
  assert_eq!(
    limiter.admitted_within(secs(5) + Duration::from_nanos(1)),
    Err(WindowTooLong {
      window: secs(5) + Duration::from_nanos(1),
      history: secs(5),
    })
  );
}

#[tokio::test(start_paused = true)]
async fn construction_rejects_invalid_configurations() {
  assert_eq!(
    RateLimiter::new([]).unwrap_err(),
    ConfigError::NoLimits,
    "empty list"
  );
  assert_eq!(
    RateLimiter::new([limit(1, secs(1)), limit(1, Duration::ZERO)]).unwrap_err(),
    ConfigError::ZeroDuration,
  );
  assert_eq!(
    RateLimiter::with_history([limit(1, secs(1)), limit(1, secs(5))], ms(4999)).unwrap_err(),
    ConfigError::HistoryTooShort {
      history: ms(4999),
      longest_window: secs(5),
    },
  );
  assert_eq!(
    RateLimiter::with_history([], secs(1)).unwrap_err(),
    ConfigError::NoLimits,
  );

  let limits = [limit(1, secs(1)), limit(1, secs(5))];
  let limiter = RateLimiter::with_history(limits, secs(5)).unwrap();
  assert_eq!(limiter.history(), secs(5));
  assert_eq!(limiter.limits(), &limits);
}

/// A waiter whose long-window slot frees must check the short window again at that instant.
///
/// This catches an implementation that waits for each limit in turn and then charges all of
/// them without a final check of every limit under one lock.
#[tokio::test(start_paused = true)]
async fn waiters_check_every_limit_again_when_a_long_window_slot_frees() {
  let limiter = RateLimiter::new([limit(2, secs(1)), limit(3, secs(10))]).unwrap();
  let t0 = Instant::now();
  limiter.try_acquire().unwrap();
  limiter.try_acquire().unwrap();
  tokio::time::sleep_until(t0 + ms(9500)).await;
  // The 10 s limit is now full until t0 + 10s; the 1 s limit has one free slot.
  limiter.try_acquire().unwrap();

  tokio::time::sleep_until(t0 + ms(9600)).await;
  let admit = || async {
    limiter.acquire().await;
    Instant::now()
  };
  let (first, second) = tokio::join!(admit(), admit());
  let mut admitted = [first, second];
  admitted.sort();
  // At t0 + 10s the admission at t0 + 9.5s still holds a slot of the 1 s limit, so only one
  // waiter fits. The second waits until that slot frees at t0 + 10.5s.
  assert_eq!(admitted, [t0 + secs(10), t0 + ms(10500)]);
}

#[tokio::test(start_paused = true)]
async fn an_unrepresentable_free_instant_reports_the_maximum_wait() {
  let limiter = RateLimiter::new([limit(1, Duration::MAX)]).unwrap();
  limiter.try_acquire().unwrap();
  assert_eq!(limiter.try_acquire().unwrap_err().wait(), Duration::MAX);

  let waiting = tokio::time::timeout(secs(3600), limiter.acquire()).await;
  assert!(
    waiting.is_err(),
    "acquire must keep waiting without a panic"
  );
  assert_eq!(limiter.admitted_within(Duration::MAX), Ok(1));
}
