---
cairn: change
id: connect-and-write-deadlines
status: landed
created: 2026-12-06
---

# Connect and write deadlines

## Why

A read timeout covers reads only. `NetHost::connect` ran the TCP connect (directly or through `Proxy`), the proxy handshake and the TLS handshake with no deadline, and `NetHost::write` waited for ever too: a server accepting the connection and never answering the ClientHello, or a peer that stops reading during a large write, blocked a std client past the read timeout it documents. Three reviews of 2026-12-06 proved it against the std clients (io-http review B's `review_read_timeout_misses_the_tls_handshake`, io-managesieve's `review_a_silent_tls_peer_blocks_connect_past_the_read_deadline` and `review_a_peer_not_reading_blocks_a_write_past_the_read_deadline`, io-oauth's `review_a_silent_tls_endpoint_fails_after_the_read_timeout`). This change closes the "Found, not fixed here" line of zero-timeout-read.

## What

- `NetHost::set_connect_timeout` and `NetHost::set_write_timeout`, host-wide (not per profile), both `None` by default, so a host not asking keeps today's behaviour.
- The connect timeout bounds each socket operation of opening a stream: the TCP connect to each address the name resolves to (`TcpStream::connect_timeout`), the connect and the handshake of a SOCKS5 or HTTP proxy (the socket's read and write timeouts), and the TLS handshake of an implicit TLS endpoint and of `tls_upgrade`, Rustls and Native TLS alike. The socket loses these timeouts once the stream is open or secured, under the restore rule of `read`: a failed restore never hides the answer, the stream is dropped and its next request fails.
- The write timeout bounds each socket write of `NetHost::write`, set before and removed after, under the same restore rule. A write timing out has sent an unknown part of its bytes, so its stream is dropped, its next request failing.
- A timeout passing answers `NetError::TimedOut`; a zero timeout stands for the shortest a socket takes (1 µs).
- `NetHost::set_read_timeout` (added 2026-12-06, after the Himalaya review), host-wide, `None` by default: the deadline of a read asking none, in `read` and so in `answer`. The family's protocol coroutines read with no timeout and leave the deadline to their host, so each std client and each application host rewrote every `NetRead` asking none into one with its own deadline (`timeout.or(read_timeout)`), and a host that forgot, as io-smtp's `SmtpClientStd` and Himalaya's `PimHost::new` did, waited for ever on a silent server. A read asking its own timeout keeps it, a zero one still reading without blocking; a zero host deadline stands for the shortest a socket takes, as the two others do.
- Fixed on the way: `NetHost::write` over Rustls handed the whole buffer to the session before sending any record, and the session buffers 64 KiB at most, so any write over 64 KiB failed with `WriteZero`. It now feeds the session what it takes and sends its records in turn.

## Limits

- The name resolution, and the connect of a Unix-domain socket, are not bounded: std offers no timeout for either.
- Each timeout bounds one socket operation, as the read timeout does, not the whole connect: a peer answering a byte just under the timeout each time keeps the handshake going.

## Consumers

No caller moves unless it sets a timeout. These std clients set the connect and write timeouts from their read timeout when they build their `NetHost`: io-imap's `ImapClientStd`, io-managesieve's `ManagesieveClientStd`, io-http's `HttpClientStd` (so io-jmap through it), io-oauth's `Oauth20ClientStd`, and Himalaya's IMAP and Sieve hosts. io-smtp's `SmtpClientStd` set none of the three and had no read timeout at all, a regression of its port against v0.10.0 (60 s through stream 0.4's `Retry`): it gains a `read_timeout` of 60 s set as the host's read, connect and write timeouts (io-smtp change deadlines-and-lost-connection), and Himalaya's hosts take their read deadline from `set_read_timeout` instead of rewriting each read. The other std clients may drop their own rewrite the same way when next touched. Every Rustls writer gains the large write fix.

## Found, not fixed here

- io-free's `NetError::TimedOut` documented "The read's timeout passed before any byte came", though it also answers a connect, an upgrade and a write. Fixed by io-free's wave0-review (its src/net.rs names every request).
