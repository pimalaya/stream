---
cairn: spec
capability: tls
status: current
---

# TLS

The provider-agnostic vocabulary a consumer fills in to say how a session should be secured, and the two backends that read it. The backend types (`rustls`, `native-tls`) SHALL NOT escape this crate: a consumer names what it wants, never the library that will do it.

### Requirement: Provider selection

The provider SHALL be selectable, and an unset provider SHALL fall back to the first enabled feature, rustls with ring first, then rustls with aws-lc-rs, then native-tls.

Asking for a provider whose feature is off SHALL fail with a message naming the missing feature rather than silently using the other one.

#### Scenario: A build without native-tls
- GIVEN a consumer selecting the native-tls provider
- WHEN the crate was built without that feature
- THEN the connect fails, saying which cargo feature is missing

### Requirement: Trust

Server certificates SHALL be verified against the platform trust store by default.

A consumer MAY name one extra certificate to trust in the server, as a PEM path held apart from the client's own certificate so neither can be mistaken for the other. Under rustls it SHALL be pinned to the server's leaf and also offered as an extra trust anchor, which is what a self-signed CA-marked leaf (Proton Bridge) needs, a normal chain build rejecting it. Under native-tls it SHALL be added as a root certificate.

#### Scenario: A pinned self-signed leaf
- GIVEN a PEM holding the certificate a local bridge presents as its leaf
- WHEN the session is opened against that bridge
- THEN the certificate is accepted verbatim, where a chain build would have refused it

### Requirement: ALPN

`Stream` SHALL offer the ALPN identifiers of the rustls options during a rustls handshake when the consumer lists any, and an empty list SHALL skip ALPN negotiation. Under native-tls, `Stream` offers none.

`NetHost` SHALL NOT read that list: each of its handshakes offers the identifiers its request names, under rustls and native-tls alike (see net), the `net` feature turning on the ALPN support of native-tls. Protocol crates ship their own default identifiers.

### Requirement: Client certificate

A consumer MAY name a client certificate and its private key as two PEM paths, presented when the server asks for one during the handshake. The certificate file MAY carry the intermediates after the leaf. Without one, nothing SHALL be presented, which is the default.

Both backends SHALL present it. Under native-tls the key SHALL be PKCS#8; under rustls PKCS#1 and SEC1 keys SHALL be read too.

#### Scenario: A server requiring a client certificate
- GIVEN a server that refuses any handshake without a client certificate its CA signed
- WHEN the session is opened with such a certificate and its key
- THEN the handshake completes, where without them the server refuses it

### Requirement: One rustls configuration per profile

Under rustls, `NetHost` SHALL build the client configuration of a profile (crypto provider, trust, client certificate) at its first handshake offering a given ALPN list, and SHALL share it with the next handshakes of that profile offering the same list, so the TLS sessions it remembers are resumed between the connections of one host and the platform verifier is built once. `NetHost::set_profile` SHALL drop the configurations of the profile it sets: a server or client certificate file changed on disk is read again only after it. A configuration failing to build is not kept, the next handshake building it again.

Under native-tls the connector is built, and the files read, at each handshake, as `Stream` does under both providers.

#### Scenario: Two handshakes of one profile
- GIVEN a host and one of its profiles
- WHEN two handshakes of that profile offer the same ALPN list
- THEN both run on the same configuration, where a third offering another list, or one following `set_profile`, runs on its own
