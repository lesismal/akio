---
id: D161
title: 'ADR-201: A TLS client over the caller''s blocking transport'
status: accepted
owner: lesismal
refs:
    - docs/adr/201-blocking-tls-client.md
created_at: "2026-11-30T06:23:59+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

akit's Sync connectors speak database wires on threads of their own (never an akio I/O thread), reading an akio connection through a blocking adapter. Several of those wires start TLS inside their own exchange: PostgreSQL after SSLRequest, MySQL after the server's handshake packet, SQL Server (TDS 7.4) with the handshake carried inside its pre-login packets and plain records after it. Tls::client wraps an acceptor and starts TLS as the connection opens, so it serves none of them. akio-tls had a blocking stream over any Read + Write (stream::Stream), hidden, for tests and interop tools.

## Decision

akio_tls::BlockingTls<S: Read + Write>, public: client(&ClientConfig, server_name, transport), handshake(), info() -> TlsInfo (version, ALPN, the server's chain), close(), get_ref(), get_mut() (to change how the transport carries the bytes, as TDS stops framing once the handshake is done), Read and Write. It wraps the hidden stream, which stays hidden (its server side and kernel TLS are for tests); the stream gains get_mut. ClientConfigBuilder's tls12_only and alpn already give what those protocols ask (TDS 7.4 inside pre-login keeps to 1.2; TDS 8 offers tds/8.0).

## Consequences

- akit's database clients run TLS on their own threads, over akio connections, with no TLS library of their own. - No new protocol code: the handshake and records are the same as Tls's.
