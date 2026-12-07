---
id: D021
title: 'ADR-021: DTLS 1.3, connection IDs, PSKs and session resumption in akio-dtls'
status: accepted
owner: lesismal
refs:
    - docs/adr/021-dtls13-cid-resumption.md
created_at: "2026-11-18T03:47:26+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-dtls (wave C) implemented DTLS 1.2 only: full ECDHE handshakes with certificates, no connection IDs, no resumption, no pre-shared keys. DEV-PLAN wave D listed as not done: DTLS 1.3 (RFC 9147) with its ACKs, connection IDs (RFC 9146 for DTLS 1.2 and the DTLS 1.3 CID), resumption (DTLS 1.2 session IDs and tickets, DTLS 1.3 PSK tickets) and PSKs. akio-dtls is an Internal-tier crate (docs/api-stability.md), so its API may change with an ADR; akio-webrtc is its only user in the workspace.

## Decision

1. **Two state machines behind one Connection.** The DTLS 1.2 machine stays as it was (internal Conn12); DTLS 1.3 is a second sans-io machine (Conn13). Connection holds one of them. With Config::with_versions containing DTLS 1.3 a connection starts as DTLS 1.3: a client's ClientHello is a DTLS 1.3 one that also carries everything a DTLS 1.2 server needs (1.2 suites, extended master secret, ec_point_formats, renegotiation SCSV) when 1.2 is enabled too; a server answers a ClientHello that offers 1.3 with 1.3. A peer that only speaks DTLS 1.2 (a DTLS 1.2 ServerHello or a HelloVerifyRequest for a…

## Consequences

- Interop (tools/interop/dtls/run.sh): OpenSSL 4.1 (built in tools/interop/dtls/Dockerfile; Debian's OpenSSL 3.5 has no DTLS 1.3) and wolfSSL 5.8.4 for DTLS 1.3 both ways, version negotiation and downgrade, HRR (cookie and group), small MTUs, KeyUpdate, resumption, PSKs, CIDs (wolfSSL, both versions); pion/dtls v3 for DTLS 1.2 CIDs and PSK suites both ways. - The DTLS 1.2 path is unchanged for configurations that do not use the new options; WebRTC keeps its handshake byte for byte. Record path, same-run A/B on gpu51 against ab65d376 (dtls-bench, three interleaved rounds, branch/base): 64-byte…
