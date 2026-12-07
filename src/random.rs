//! Blocking std answer to io-free's random bytes.
//!
//! A coroutine has no source of random bytes: one needing a nonce, a
//! boundary or a unique name asks [`RandomBytes`], and the application
//! answers it. [`RandomHost`] is that answer for a std application: the
//! operating system's cryptographically secure source.

use getrandom::fill;
use io_free::{
    buffer::HostBuffers,
    pump::Answer,
    random::{RandomBytes, RandomError},
    vocab::Yields,
};
use log::trace;

/// Draws the random bytes an application's coroutines ask for from the
/// operating system's secure source.
#[derive(Clone, Copy, Debug, Default)]
pub struct RandomHost;

impl RandomHost {
    /// Draws exactly `len` bytes, none for a zero `len`.
    ///
    /// A source failing is [`RandomError::Failed`], its error kept as the
    /// source: no weaker source is tried.
    pub fn bytes(&self, len: usize) -> Result<Vec<u8>, RandomError> {
        trace!("draw {len} random bytes");

        let mut bytes = vec![0; len];
        fill(&mut bytes).map_err(RandomError::failed)?;

        Ok(bytes)
    }

    /// Answers a [`RandomBytes`] of `len` bytes with [`Self::bytes`].
    ///
    /// For a vocabulary entry `Random(RandomBytes)`, its arm is
    /// `Yield::Random(len) => host.answer_bytes(len, answer)`.
    pub fn answer_bytes<V: Yields<RandomBytes>, B: HostBuffers>(
        &self,
        len: usize,
        answer: Answer<'_, V, B>,
    ) {
        answer.reply(V::reply(self.bytes(len)));
    }
}
