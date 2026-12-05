---
cairn: delta
change: net-profiles
---

## ADDED Requirements

### Requirement: Network settings per profile

`NetHost` SHALL hold one TLS configuration and one proxy per `NetProfile`, those given to `new` as profile 0. A connection SHALL go through the proxy of its profile and, over implicit TLS, be secured with that profile's TLS; a STARTTLS upgrade SHALL use the TLS of the profile its stream was opened with. A connection naming a profile the host does not hold SHALL fail.

#### Scenario: Two trusts on one host
- GIVEN a host whose profile 0 trusts the system roots and whose profile 1 trusts a private CA
- WHEN it connects to a server holding a certificate of that CA, once with each profile
- THEN the connection of profile 1 succeeds and the one of profile 0 fails

#### Scenario: Unknown profile
- WHEN a connection names a profile the host was never given
- THEN it fails before opening any socket

## MODIFIED Requirements

## REMOVED Requirements
