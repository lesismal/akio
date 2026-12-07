---
id: D048
title: 'ADR-048: DTLS 1.3, cryptex, encrypted header extensions, Opus RED and FEC on simulcast lines in akio-webrtc'
status: accepted
owner: lesismal
refs:
    - docs/adr/048-webrtc-dtls13-cryptex-opus-red-simulcast-fec.md
    - ADR-021
    - ADR-036
    - ADR-039
    - ADR-040
    - ADR-045
created_at: "2026-11-19T16:30:22+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

The libraries had the pieces but akio-webrtc's peers did not use them: akio-dtls speaks DTLS 1.3 (ADR-021, ADR-045) yet peers ran DTLS 1.2 only; akio-srtp has cryptex (RFC 9335), RFC 6904 header extension encryption and MKIs (ADR-040) but nothing negotiated them; akio-rtp has RED (RFC 2198) and ULPFEC (ADR-036), wired for video on plain lines only (ADR-039), so audio had no redundancy and simulcast lines no FEC.

## Decision

1. **DTLS 1.3** (RtcConfig::enable_dtls13(bool)): peers offer DTLS 1.3 with DTLS 1.2 as the fallback (akio_dtls::Config::with_versions([Dtls13, Dtls12]) on the WebRTC profile): a client sends a DTLS 1.3 ClientHello that DTLS 1.2 servers answer with DTLS 1.2, a server takes DTLS 1.3 when offered. SRTP keys come from the DTLS 1.3 exporter as before; the RFC 7983 demultiplexer already took DTLS 1.3's unified headers (first byte 32-63). **Default on**: it was opt-in until Chrome 157 (both DTLS roles, data channels, audio, video, AES-GCM SRTP), Firefox 158 and pion (DTLS 1.2: falls back in both…

## Consequences

- Additive public API: four RtcConfig methods. Behaviour change: peers offer DTLS 1.3 by default (SDP unchanged; DTLS 1.2 peers unaffected). Every other option is off by default, so a default peer's SDP is as before. - Interop (tools/interop/webrtc): Chrome 157 DTLS 1.3 in both roles; cryptex both ways with Chrome's "require" policy, with DTLS 1.3 and AEAD-AES-128-GCM SRTP; Opus RED under 10 % loss each way: Chrome conceals 2-3 % of its samples instead of 20 % and the server takes 300-400 packets from Chrome's RED; Chrome's three simulcast layers with its ULPFEC through 5 % loss (the server…
