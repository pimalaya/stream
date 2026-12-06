//! `TimeHost`: a monotonic clock from the host's creation, sleeps run to
//! their end or interrupted by a flag raised from another thread, and a
//! coroutine answered through `answer_now` and `answer_sleep`.

#![cfg(feature = "time")]

use std::{
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use io_free::{
    buffer::ReadBuffer,
    io::Io,
    pump::{Pump, PumpState},
    time::{TimeInterrupted, TimeNow, TimeSleep},
    vocab,
};
use pimalaya_stream::time::TimeHost;

vocab! {
    App, AppYield, AppOutput {
        Now(TimeNow),
        Sleep(TimeSleep),
    }
}

#[test]
fn the_clock_starts_with_the_host_and_never_goes_back() {
    let host = TimeHost::new();
    let first = host.now();
    assert!(first < Duration::from_secs(1));

    host.sleep(Duration::from_millis(20)).unwrap();
    let second = host.now();
    assert!(second >= first + Duration::from_millis(20));
}

#[test]
fn a_plain_sleep_runs_to_its_end() {
    let host = TimeHost::default();
    let start = Instant::now();

    host.sleep(Duration::from_millis(30)).unwrap();
    host.sleep(Duration::ZERO).unwrap();

    assert!(start.elapsed() >= Duration::from_millis(30));
}

#[test]
fn a_sleep_is_interrupted_by_its_flag() {
    let flag = Arc::new(AtomicBool::new(false));
    let host = TimeHost::interruptible(flag.clone(), Duration::from_millis(5));

    host.sleep(Duration::from_millis(10)).unwrap();

    let raiser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        flag.store(true, Ordering::SeqCst);
    });

    let start = Instant::now();
    assert_eq!(host.sleep(Duration::MAX), Err(TimeInterrupted));
    assert!(start.elapsed() < Duration::from_secs(5));
    raiser.join().unwrap();

    let start = Instant::now();
    assert_eq!(host.sleep(Duration::from_secs(60)), Err(TimeInterrupted));
    assert_eq!(host.sleep(Duration::ZERO), Err(TimeInterrupted));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_zero_poll_still_sleeps_in_steps() {
    let flag = Arc::new(AtomicBool::new(false));
    let host = TimeHost::interruptible(flag, Duration::ZERO);
    let start = Instant::now();

    host.sleep(Duration::from_millis(15)).unwrap();

    assert!(start.elapsed() >= Duration::from_millis(15));
}

/// Each step of an interruptible sleep oversleeps a little (about 50 µs
/// on Linux); a sleep counting its steps down added them up, 2 s in steps
/// of 1 ms lasting about 2.1 s. One sleeping to a deadline oversleeps
/// once.
#[test]
fn an_interruptible_sleep_keeps_to_its_deadline() {
    let flag = Arc::new(AtomicBool::new(false));
    let host = TimeHost::interruptible(flag, Duration::from_millis(1));
    let start = Instant::now();

    host.sleep(Duration::from_secs(2)).unwrap();

    let took = start.elapsed();
    assert!(took >= Duration::from_secs(2), "{took:?}");
    assert!(took < Duration::from_millis(2050), "{took:?}");
}

#[test]
fn a_coroutine_is_answered_by_the_host() {
    let host = TimeHost::new();

    let coroutine = async {
        let io = Io::<App>::new();
        let before = io.now().await;
        io.sleep(Duration::from_millis(10)).await?;
        let after = io.now().await;
        Ok::<_, TimeInterrupted>(after - before)
    };

    let coroutine = pin!(coroutine);
    let mut pump = Pump::<App, _, _>::new(coroutine, ReadBuffer::new(4, 64));

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: AppYield::Now(()),
                answer,
            } => host.answer_now(answer),
            PumpState::Yielded {
                request: AppYield::Sleep(duration),
                answer,
            } => host.answer_sleep(duration, answer),
            PumpState::Complete(output) => break output,
        }
    };

    assert!(output.unwrap() >= Duration::from_millis(10));
}
