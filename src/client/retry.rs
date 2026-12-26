//! The one retry policy of the client.
//!
//! Only requests that are safe to repeat are retried: a chunk `PUT`, a session
//! or attempt status read, a session `complete`, and a single-shot upload made
//! by a helper. The gateway stores content under its hash, so sending the same
//! bytes twice stores and charges them once. A quote, a publish and a session
//! create are never retried here: the caller decides what a second one means.
//!
//! A failure is worth another try when nothing about it says the next one will
//! end the same way: a network fault, a reached time limit, HTTP 408, 429 or
//! 5xx, or a per-file `service-unavailable`. Everything else is final.

use std::time::Duration;

use crate::client::http::ClientError;
use crate::client::transport::MAX_RETRY_AFTER_SECONDS;

/// Sleeps for the wait before a retry. Injected so that a retry never touches
/// the system timer directly; a test substitutes a recorder that captures the
/// waits it was asked for.
pub trait Clock: Send + Sync {
    /// Block for `duration`.
    fn sleep(&self, duration: Duration);
}

/// The default clock: blocks the current thread.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThreadSleepClock;

impl Clock for ThreadSleepClock {
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// How many times a repeatable request is sent again after a transient failure
/// when the caller sets no limit of its own.
pub const DEFAULT_MAX_RETRIES: u32 = 4;

/// The wait before each retry. A request retried more often than the schedule
/// is long keeps waiting the last entry.
const RETRY_WAITS: [Duration; 4] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
];

/// How often a wait looks at the caller's cancel predicate. The wait is taken
/// in slices of this size so a cancel is honoured promptly rather than after a
/// whole `Retry-After`, without spinning.
const CANCEL_POLL_SLICE: Duration = Duration::from_millis(50);

/// What one try of a request came to.
pub(crate) enum Attempt<T, E> {
    /// The request did its job.
    Done(T),
    /// A transient failure: worth sending again. `retry_after` is the wait the
    /// gateway asked for, when it named one.
    Again {
        error: E,
        retry_after: Option<Duration>,
    },
    /// A final failure: sending the same request again changes nothing.
    Stop(E),
}

impl<T, E> Attempt<T, E> {
    /// The same outcome with its failure, if any, turned into another type.
    pub(crate) fn map_error<F>(self, convert: impl FnOnce(E) -> F) -> Attempt<T, F> {
        match self {
            Attempt::Done(value) => Attempt::Done(value),
            Attempt::Again { error, retry_after } => Attempt::Again {
                error: convert(error),
                retry_after,
            },
            Attempt::Stop(error) => Attempt::Stop(convert(error)),
        }
    }
}

impl<T> From<Result<T, ClientError>> for Attempt<T, ClientError> {
    fn from(result: Result<T, ClientError>) -> Self {
        match result {
            Ok(value) => Attempt::Done(value),
            Err(error) if error.is_transient() => Attempt::Again {
                retry_after: error.retry_after(),
                error,
            },
            Err(error) => Attempt::Stop(error),
        }
    }
}

/// Why a retried request ended without success.
#[derive(Debug)]
pub(crate) enum Stopped<E> {
    /// A final failure.
    Refused(E),
    /// Every try failed transiently; this is the last failure.
    Exhausted(E),
    /// The caller asked to stop.
    Cancelled,
}

/// The retry budget, the clock the waits run on, and the caller's cancel
/// predicate. The clock is injected so that no test waits for real.
pub(crate) struct Retry<'a> {
    pub max_retries: u32,
    pub clock: &'a dyn Clock,
    pub cancel: Option<&'a (dyn Fn() -> bool + Send + Sync)>,
}

impl Retry<'_> {
    /// Whether the caller has asked to stop.
    pub(crate) fn cancelled(&self) -> bool {
        self.cancel.is_some_and(|cancel| cancel())
    }

    /// Wait for `duration`, or until the caller cancels. Returns `false` when
    /// the wait ended because of a cancel.
    pub(crate) fn pause(&self, duration: Duration) -> bool {
        // Without a cancel predicate there is nothing to look at in between.
        if self.cancel.is_none() {
            self.clock.sleep(duration);
            return true;
        }
        let mut remaining = duration;
        while !remaining.is_zero() {
            if self.cancelled() {
                return false;
            }
            let slice = remaining.min(CANCEL_POLL_SLICE);
            self.clock.sleep(slice);
            remaining -= slice;
        }
        !self.cancelled()
    }

    /// Send a repeatable request until it succeeds, fails for good, runs out
    /// of retries, or the caller cancels. Every request has its own budget.
    pub(crate) fn run<T, E>(
        &self,
        mut attempt: impl FnMut() -> Attempt<T, E>,
    ) -> Result<T, Stopped<E>> {
        let mut retries: u32 = 0;
        loop {
            if self.cancelled() {
                return Err(Stopped::Cancelled);
            }
            match attempt() {
                Attempt::Done(value) => return Ok(value),
                Attempt::Stop(error) => return Err(Stopped::Refused(error)),
                Attempt::Again { error, retry_after } => {
                    if retries >= self.max_retries {
                        return Err(Stopped::Exhausted(error));
                    }
                    if !self.pause(retry_wait(retries, retry_after)) {
                        return Err(Stopped::Cancelled);
                    }
                    retries += 1;
                }
            }
        }
    }
}

/// The wait before retry number `retries` (zero-based): the schedule's entry,
/// or the gateway's `Retry-After` when that is longer. The hint is capped here
/// as well as where the header is parsed, so a transport that fills the header
/// field by other means cannot park the caller either.
fn retry_wait(retries: u32, retry_after: Option<Duration>) -> Duration {
    let index = usize::try_from(retries)
        .unwrap_or(usize::MAX)
        .min(RETRY_WAITS.len() - 1);
    let scheduled = RETRY_WAITS[index];
    let hinted = retry_after.map_or(Duration::ZERO, |hint| {
        hint.min(Duration::from_secs(MAX_RETRY_AFTER_SECONDS))
    });
    scheduled.max(hinted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingClock(Mutex<Vec<Duration>>);

    impl Clock for RecordingClock {
        fn sleep(&self, duration: Duration) {
            self.0.lock().unwrap().push(duration);
        }
    }

    fn millis(clock: &RecordingClock) -> Vec<u128> {
        clock
            .0
            .lock()
            .unwrap()
            .iter()
            .map(Duration::as_millis)
            .collect()
    }

    #[test]
    fn a_request_is_retried_four_times_on_the_schedule_and_then_gives_up() {
        let clock = RecordingClock::default();
        let retry = Retry {
            max_retries: DEFAULT_MAX_RETRIES,
            clock: &clock,
            cancel: None,
        };
        let mut tries = 0;
        let outcome: Result<(), Stopped<&str>> = retry.run(|| {
            tries += 1;
            Attempt::Again {
                error: "busy",
                retry_after: None,
            }
        });
        assert!(matches!(outcome, Err(Stopped::Exhausted("busy"))));
        assert_eq!(tries, 5);
        assert_eq!(millis(&clock), vec![250, 500, 1000, 2000]);
    }

    #[test]
    fn a_retry_after_hint_lengthens_a_wait_but_never_shortens_it_and_is_capped() {
        let clock = RecordingClock::default();
        let retry = Retry {
            max_retries: 3,
            clock: &clock,
            cancel: None,
        };
        let hints = [
            Some(Duration::from_secs(7)),
            Some(Duration::ZERO),
            Some(Duration::from_secs(100_000)),
        ];
        let mut tries = 0;
        let outcome: Result<u8, Stopped<()>> = retry.run(|| {
            let hint = hints.get(tries).copied();
            tries += 1;
            match hint {
                Some(retry_after) => Attempt::Again {
                    error: (),
                    retry_after,
                },
                None => Attempt::Done(9),
            }
        });
        assert!(matches!(outcome, Ok(9)));
        assert_eq!(millis(&clock), vec![7000, 500, 300_000]);
    }

    #[test]
    fn a_final_failure_is_not_retried() {
        let clock = RecordingClock::default();
        let retry = Retry {
            max_retries: DEFAULT_MAX_RETRIES,
            clock: &clock,
            cancel: None,
        };
        let mut tries = 0;
        let outcome: Result<(), Stopped<&str>> = retry.run(|| {
            tries += 1;
            Attempt::Stop("no")
        });
        assert!(matches!(outcome, Err(Stopped::Refused("no"))));
        assert_eq!(tries, 1);
        assert!(millis(&clock).is_empty());
    }

    #[test]
    fn a_cancel_during_a_wait_stops_before_the_next_try() {
        let clock = RecordingClock::default();
        let checks = std::sync::atomic::AtomicU32::new(0);
        // The predicate turns true on its fourth look: once before the first
        // try, then during the first wait.
        let cancel = || checks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 3;
        let retry = Retry {
            max_retries: DEFAULT_MAX_RETRIES,
            clock: &clock,
            cancel: Some(&cancel),
        };
        let mut tries = 0;
        let outcome: Result<(), Stopped<()>> = retry.run(|| {
            tries += 1;
            Attempt::Again {
                error: (),
                retry_after: None,
            }
        });
        assert!(matches!(outcome, Err(Stopped::Cancelled)));
        assert_eq!(tries, 1);
        // The wait was cut short: fewer slices than the 250 ms would take.
        assert!(millis(&clock).iter().sum::<u128>() < 250);
    }
}
