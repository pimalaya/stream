//! Blocking std answers to the io-free time requests.
//!
//! A coroutine has no clock: it asks [`TimeNow`] and [`TimeSleep`], and
//! the application answers them. [`TimeHost`] is that answer for a
//! blocking std application: a monotonic clock counted from the host's
//! creation, and sleeps an application may interrupt from another thread
//! by raising a shared flag.
//!
//! [`TimeNow`]: io_free::time::TimeNow
//! [`TimeSleep`]: io_free::time::TimeSleep

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use io_free::{
    buffer::HostBuffers,
    pump::Answer,
    time::{TimeInterrupted, TimeNow, TimeSleep},
    vocab::Yields,
};
use log::trace;

/// The shortest step between two looks at the interruption flag: a zero
/// step would never sleep.
const TIME_MIN_POLL: Duration = Duration::from_millis(1);

/// The clock and the sleeps of an application's coroutines.
#[derive(Clone, Debug)]
pub struct TimeHost {
    origin: Instant,
    interrupt: Option<(Arc<AtomicBool>, Duration)>,
}

impl Default for TimeHost {
    fn default() -> Self {
        Self::new()
    }
}

impl TimeHost {
    /// Creates a host whose clock starts now and whose sleeps run to their
    /// end.
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            interrupt: None,
        }
    }

    /// Creates a host whose clock starts now and whose sleeps stop at
    /// [`TimeInterrupted`] once `flag` is raised.
    ///
    /// A sleep looks at the flag before it starts, then every `poll` (1 ms
    /// at least), which bounds how late it sees the flag raised.
    pub fn interruptible(flag: Arc<AtomicBool>, poll: Duration) -> Self {
        Self {
            origin: Instant::now(),
            interrupt: Some((flag, poll.max(TIME_MIN_POLL))),
        }
    }

    /// The time since this host was created, on a monotonic clock: only
    /// the difference between two answers means something.
    pub fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    /// Sleeps `duration`, unless the interruption flag is raised before or
    /// during it.
    ///
    /// Any duration is taken, [`Duration::MAX`] included: a plain sleep
    /// hands the whole duration to [`thread::sleep`]; an interruptible one
    /// sleeps in steps to a deadline on the monotonic clock, so the little
    /// each step oversleeps never adds up, and counts its steps down
    /// instead when the deadline is past what the clock holds.
    pub fn sleep(&self, duration: Duration) -> Result<(), TimeInterrupted> {
        trace!("sleep {duration:?}");

        let Some((flag, poll)) = &self.interrupt else {
            thread::sleep(duration);
            return Ok(());
        };

        let deadline = Instant::now().checked_add(duration);
        let mut left = duration;

        loop {
            if flag.load(Ordering::SeqCst) {
                trace!("sleep interrupted");
                return Err(TimeInterrupted);
            }

            if let Some(deadline) = deadline {
                left = deadline.saturating_duration_since(Instant::now());
            }

            if left.is_zero() {
                return Ok(());
            }

            let step = left.min(*poll);
            thread::sleep(step);

            if deadline.is_none() {
                left -= step;
            }
        }
    }

    /// Answers a [`TimeNow`] with [`Self::now`].
    ///
    /// For a vocabulary entry `Now(TimeNow)`, its arm is `Yield::Now(()) =>
    /// host.answer_now(answer)`.
    pub fn answer_now<V: Yields<TimeNow>, B: HostBuffers>(&self, answer: Answer<'_, V, B>) {
        answer.reply(V::reply(self.now()));
    }

    /// Answers a [`TimeSleep`] of `duration` with [`Self::sleep`].
    ///
    /// For a vocabulary entry `Sleep(TimeSleep)`, its arm is
    /// `Yield::Sleep(duration) => host.answer_sleep(duration, answer)`.
    pub fn answer_sleep<V: Yields<TimeSleep>, B: HostBuffers>(
        &self,
        duration: Duration,
        answer: Answer<'_, V, B>,
    ) {
        answer.reply(V::reply(self.sleep(duration)));
    }
}
