---
cairn: log
change: net-profiles
landed: 2026-12-06
---

# Network settings per profile

io-free's `NetConnect` names a `NetProfile` beside its endpoint, and `NetHost` holds one `Tls` and one `Proxy` per profile: `new(tls, proxy)` sets profile 0, `set_profile` adds or replaces one, a connection goes through its profile's proxy and, over implicit TLS, its TLS, a STARTTLS upgrade uses the TLS of the profile its stream opened with, and an unknown profile fails before any socket opens. Breaking for every caller of `NetHost::connect`; io-smtp, io-imap and Himalaya followed on their `coroutine-v2` branches.

Capabilities moved: net ("Network settings per profile", appended). The `connect` bullet of io-free-host's "io-free network answers" was written to name the profile's proxy and TLS, the combined truth of the two.

Verified by its tasks: implicit TLS and STARTTLS each with its own profile's trust, and an unknown profile refused.
