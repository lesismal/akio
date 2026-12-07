---
id: D109
title: 'ADR-113: The HTTP/1 client hands a connection over on 101, and a streamed 2xx to an HTTP/2 extended CONNECT is a tunnel'
status: accepted
owner: lesismal
refs:
    - docs/adr/113-client-upgrade-handover-h2-tunnels.md
created_at: "2026-11-24T18:50:25+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit proxies WebSockets (its iteration I49) as fit does: the client's handshake goes to the upstream as an HTTP/1.1 upgrade, and once the upstream switches the client is switched with the upstream's answer and the two byte streams are joined, each side's reads held while the other is behind. An HTTP/1.1 client asks with Upgrade; an HTTP/2 or HTTP/3 one with an extended CONNECT (RFC 8441, RFC 9220). akit asked for two things (A93, A94), checked against akio main f6750e93:

## Decision

**A93: ResponseHandler::on_upgrade.**

## Consequences

- akit's I49 proxies WebSockets from HTTP/1.1, HTTP/2 and HTTP/3 clients to HTTP/1.1 (and TLS) upstreams through its pools, with backpressure both ways. - Costs: Pending and Active gain a bool; RState a boxed variant; an HTTP/2 Stream a bool. Nothing on the hot path changes: a request that does not upgrade reads the flag once. Not measured (rule 20). - Tests: akio-http/tests/tunnels.rs (a 101 handing the connection over with the bytes after the head, outliving the request's timeout and token; a refusal, a handler that declines, a 101 not asked for, a whole response; a header timeout before…
