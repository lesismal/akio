---
id: D094
title: 'ADR-098: Server certificates chosen per handshake by a resolver that may answer later'
status: accepted
owner: lesismal
refs:
    - docs/adr/098-tls-cert-resolver.md
    - ADR-062
created_at: "2026-11-23T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ServerConfigBuilder fixes the server's certificates when the configuration is built: a default chain and the chains of sni_cert. akit (the gateway built on akio, akit docs/akio-api-requests.md item A2) needs two more things, as fit gets them from Go's tls.Config.GetCertificate:

## Decision

1. **A resolver on the server configuration.**

## Consequences

- ServerConfig without a default certificate exists (builder_with_resolver). The DTLS configuration of akio-turn, which takes the default chain, refuses such a configuration with an error. - A resolver sees the ClientHello before any authentication: it must not do unbounded work per name (on-demand issuance needs an allow-list or rate limit, which is akit's job). - Not done: choosing the certificate from the client's certificate_authorities or signature_algorithms_cert (the information is there, the matching is the resolver's), and certificates for client authentication chosen per handshake…
