//! `RandomHost`: exactly the bytes asked, drawn from the operating
//! system's secure source, and a coroutine answered through
//! `answer_bytes`.

#![cfg(feature = "random")]

use std::pin::pin;

use io_free::{
    buffer::ReadBufferNone,
    io::Io,
    pump::{Pump, PumpState},
    random::{RandomBytes, RandomError},
    vocab,
};
use pimalaya_stream::random::RandomHost;

vocab! {
    App, AppYield, AppOutput {
        Random(RandomBytes),
    }
}

#[test]
fn the_count_asked_is_the_count_given() {
    let host = RandomHost;

    for len in [1, 16, 255, 256, 257, 65_537] {
        assert_eq!(host.bytes(len).unwrap().len(), len);
    }
}

#[test]
fn two_draws_differ() {
    let host = RandomHost;

    let first = host.bytes(32).unwrap();
    let second = host.bytes(32).unwrap();

    assert_ne!(first, second);
    assert_ne!(first, [0; 32]);
}

#[test]
fn zero_bytes_is_answered_empty() {
    let host = RandomHost;

    assert_eq!(host.bytes(0).unwrap(), b"");
}

#[test]
fn a_coroutine_is_answered_by_the_host() {
    let host = RandomHost;

    let coroutine = async {
        let io = Io::<App>::new();
        let nonce = io.random_bytes(18).await?;
        let none = io.random_bytes(0).await?;
        let other = io.random_bytes(18).await?;
        Ok::<_, RandomError>((nonce, none, other))
    };

    let coroutine = pin!(coroutine);
    let mut pump = Pump::<App, _, _>::new(coroutine, ReadBufferNone::default());

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: AppYield::Random(len),
                answer,
            } => host.answer_bytes(len, answer),
            PumpState::Complete(output) => break output,
        }
    };

    let (nonce, none, other) = output.unwrap();
    assert_eq!(nonce.len(), 18);
    assert!(none.is_empty());
    assert_ne!(nonce, other);
}
