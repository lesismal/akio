---
id: D119
title: 'ADR-123: Root certificates outside a handshake, and ALPN protocols for the handshake only'
status: accepted
owner: lesismal
refs:
    - docs/adr/123-root-store-and-handshake-only-alpn.md
    - ADR-010
    - ADR-059
created_at: "2026-11-25T00:57:22+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

akit (the gateway built on akio) asked for two things of akio-tls (akit/docs/akio-api-requests.md):

## Decision

- **RootCerts::store(&self) -> &akio_x509::RootStore** and **From<RootCerts> for RootStore**: the roots for a Verifier of the caller's own, the system's included. - **ServerConfigBuilder::handshake_only_alpn(protocols)**: a connection of Tls::server that negotiates one of these protocols is closed once its handshake completes. The transport checks the negotiated protocol after every recv (it is chosen with the ClientHello): the application bytes it decoded are dropped, so nothing reaches the handler (TLS 1.3 early data included), and once the handshake is done it appends a close_notify to its…

## Consequences

- akit's OCSP stapler verifies a certificate from files against RootCerts::system()'s store, on its own thread, as fit does; akit's listeners with TLS-ALPN-01 or on-demand TLS list acme-tls/1 as handshake-only. - Tests: config_tests::roots_verify_a_chain_outside_a_handshake (a chain verified against a store of one root, owned and borrowed, and not against the system's); akio-http/tests/tls_handshake_only.rs (a client negotiating acme-tls/1 is closed after its handshake, whether it sends a request or nothing, and the request is never served; one negotiating http/1.1 on the same listener is…
