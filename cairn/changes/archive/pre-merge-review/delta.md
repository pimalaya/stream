---
cairn: delta
change: pre-merge-review
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: Proxy URLs (proxy)

"The URL parser drops a port equal to its scheme's default, so `http://proxy:80` reads as naming no port and reaches port 8080, not 80: a defect, open." becomes "A port the URL names SHALL be the port reached, the scheme's own default included: `http://proxy:80` reaches port 80, though the URL parser drops a port equal to its scheme's default." With the scenario:

#### Scenario: An explicit default port
- GIVEN `http://proxy.corp:80`
- WHEN it is parsed
- THEN it names an HTTP proxy on port 80, where `http://proxy.corp` names port 8080

### Requirement: Connect and write deadlines (net)

Adds: "Under rustls, the records a session sends while `read` reads (an alert refusing a TLS 1.2 renegotiation) SHALL wait the write timeout too, a write failing there dropping the stream; rustls holds a key update back for the next write, and native-tls writes as its platform library decides." And: "The connect timeout bounds each address apart, so a name resolving to several addresses may take it once per address. [...] only the system resolver's own timeouts end a resolution." With the scenario:

#### Scenario: A TLS read writing to a peer that reads nothing
- GIVEN a host with a write timeout of 100 ms and a rustls stream whose peer reads nothing, its socket buffers full
- WHEN a read processes a record the session must answer
- THEN the read answers `TimedOut` within seconds and the stream is dropped, its next request failing

## REMOVED Requirements
