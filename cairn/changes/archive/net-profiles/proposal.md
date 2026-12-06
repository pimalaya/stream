---
cairn: change
id: net-profiles
status: landed
created: 2026-12-05
---

# Network settings per profile

## Why

io-free's `NetConnect` now names a `NetProfile` beside its endpoint (io-free cairn/changes/archive/connect-profiles): an application host serving several backends gives each the TLS and proxy of its own configuration block. `NetHost` held one `Tls` and one `Proxy`.

## What

- `NetHost::new(tls, proxy)` holds them as profile 0, so an application with one set of settings is unchanged; `NetHost::set_profile(profile, tls, proxy)` adds or replaces the settings of a profile.
- `connect(endpoint, profile)` opens the stream through the proxy of that profile and, for implicit TLS, secures it with its TLS; an unknown profile fails the request. A stream keeps its profile, and `tls_upgrade` secures it with that profile's TLS.

## Consumers

Breaking for every caller of `NetHost::connect` and of `answer` through io-free's new `NetConnect` params: io-smtp, io-imap and Himalaya follow on their `coroutine-v2` branches.
