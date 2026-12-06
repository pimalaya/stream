---
cairn: log
change: connect-and-write-deadlines
landed: 2026-12-06
---

# Connect and write deadlines

A read timeout covered reads only, so a server accepting a connection and never answering the ClientHello, or a peer that stops reading during a large write, blocked a std client past the read timeout it documents (proved by reviews of io-http, io-managesieve and io-oauth on 2026-12-06). `NetHost` gains three host-wide timeouts, all `None` by default: `set_connect_timeout` bounds each socket operation of opening a stream (the TCP connect to each resolved address, a proxy's connect and handshake, the TLS handshake of a TLS endpoint and of `tls_upgrade`, under both providers); `set_write_timeout` bounds each socket write, a write timing out dropping its stream; `set_read_timeout` is the deadline of a read asking none, so a host sets it once instead of rewriting each read. A timeout passing answers `NetError::TimedOut`, and the socket loses the timeouts after, under the restore rule of a read. Fixed on the way: a Rustls write over 64 KiB failed with `WriteZero`.

Capabilities moved: net ("Connect and write deadlines", "Read deadline" and "A write of any size", appended). Two sentences of its proposal, true of src/net.rs, were added to "Connect and write deadlines": a zero timeout stands for the shortest a socket takes (`socket_timeout`), and the name resolution and a Unix-domain connect are not bounded. The read bullet of io-free-host's "io-free network answers" was written to name the host's read deadline.

Verified by its tasks, each test failing on setters that only stored: a silent TLS server fails the connect within the deadline (Rustls, Native TLS), a STARTTLS upgrade against a silent peer, a silent SOCKS5 proxy, a peer not reading fails a large write (plain, TLS) and drops the stream, a 1 MiB write reaches a TLS peer whole. Also: without deadlines a peer reading 300 ms late takes a 16 MiB write whole, and the deadlines leave no timeout on a plain or TLS stream; `a_read_asking_none_times_out_under_the_read_deadline` and `a_read_asking_none_is_answered_under_the_read_deadline`, seen failing on a setter that only stored, with guards checked by mutating the default over the asked timeout. io-free's `NetError::TimedOut` doc was fixed by its wave0-review.

Open, left unticked in its tasks: the owner's per-profile connect timeout, which io-pim-discovery needs (its DNS-over-TCP connect waits the host-wide 60 s where its master waited 10 s).
