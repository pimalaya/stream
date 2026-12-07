---
cairn: change
id: replaced-path-and-random-host
status: landed
created: 2026-12-07
---

# A replaced path said by its variant, and a host for random bytes

## Why

io-free, pushed on 2026-12-06 at 840cad1, moved two things this crate answers. It added `FsError::Replaced` ("the path no longer leads to the file the host holds open at it"), which `FsHost` said until now with `FsError::Failed` wrapping an `io::Error` of kind `StaleNetworkFileHandle`: a coroutine had to downcast to a std error to tell it, so a crate built without std could not. And it added the `RandomBytes` request, by the owner's ruling of the same day that a coroutine needing random bytes asks its host, with no std host to answer it. It also marked `FsError` and `NetError` `#[non_exhaustive]`.

## What

- Cargo.lock takes io-free at 840cad1.
- `FsHost` answers `FsError::Replaced` to every request on the path a file was held at once that path no longer leads to it, a new `hold` included. The variant carries nothing, so the path is no longer in the error: the coroutine knows which path it asked.
- A new `random` feature adds `random::RandomHost`: `bytes(len)` draws exactly `len` bytes from the operating system's secure source, a failure of that source answered as `RandomError::Failed` keeping its error as the source, and `answer_bytes` answers a `RandomBytes` with it. The source is the `getrandom` crate (0.4, as io-oauth and io-vdir take it; 0.4.3 is already in Cargo.lock through tempfile and jobserver), an optional dependency behind the feature. The feature pulls neither `std` nor a TLS provider.
- Nothing in this crate matches `FsError` or `NetError` variant by variant without a wildcard, so the `#[non_exhaustive]` marking moves no code.

## Consumers

- io-mbox: its `replaced` (src/coroutine.rs) matches `FsError::Replaced` instead of downcasting, and loses its `cfg(feature = "std")`. It must move with this crate: against this `FsHost`, the downcast no longer sees a replaced mbox.
- io-imap and io-smtp (SCRAM nonce), and the applications running them: a `Random(RandomBytes)` vocabulary entry answered by `RandomHost::answer_bytes`, with the `random` feature.
- No other crate of the family reads the `StaleNetworkFileHandle` kind.
