---
id: D113
title: 'ADR-117: The HTTP/1 client''s TLS server name, and a client certificate''s key checked when built'
status: accepted
owner: lesismal
refs:
    - docs/adr/117-client-tls-server-name-and-client-key-check.md
created_at: "2026-11-24T20:13:02+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit's iteration I54 brings fit's upstream TLS fields: tls_server_name (the name the upstream's certificates are checked against, and sent in SNI, in place of each address's host), tls_ca_file and a client certificate (tls_cert_file, tls_key_file). An h2 upstream is dialled by akio-http's H2Client, which already takes the TLS name apart from the host it connects to; but a server that chooses HTTP/1.1 in ALPN, and the health probes of such an address, go through akio-http's Client, and akit asked for two things (A108, A109), checked against akio main c5cf4353:

## Decision

- **A108: Client::with_tls_server_name(name).** Every https:// connection the client makes sends name in SNI and verifies the server's certificate against it, in place of the URL's host. Connections are still pooled by the URL's host and port (the name is the client's, the same for all of them). An empty name restores the URL's host. TLS to an https:// proxy keeps the proxy's own name. - **A109: the client certificate's key is checked.** ClientConfigBuilder::build checks the client chain with the server side's certified_key: a non-empty chain whose leaf parses and carries the key's public…

## Consequences

- akit's I54 verifies an upstream by tls_server_name over HTTP/2 (H2Client) and HTTP/1.1 (Client) alike, its probes included, and reports a client certificate whose key does not match when the config is compiled. - Costs: Settings gains an Option<String>, read once per TLS dial. A client chain whose leaf akio-x509 cannot parse is now refused when built; before, it failed in the handshake. - Tests: akio-http/tests/client.rs https_with_a_tls_server_name (verified under the name, not without it or under another, reused by host and port, an empty name restoring the URL's host), on epoll and…
