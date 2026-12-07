---
id: D044
title: 'ADR-044: mDNS ICE candidates, renomination and aggressive nomination, simultaneous-open ICE-TCP'
status: accepted
owner: lesismal
refs:
    - docs/adr/044-ice-mdns-renomination-tcp-so.md
    - ADR-054
    - ADR-078
created_at: "2026-11-19T10:05:38+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

Browsers hide their host addresses: Chrome (and Firefox, Safari) write each host candidate as a random <uuid>.local name (draft-ietf-mmusic-mdns-ice-candidates) and answer multicast DNS queries (RFC 6762) for it on the local network. akio-ice parsed such lines into ParseError::Mdns and akio-webrtc skipped them, so an Endpoint could reach a browser on the same LAN only through the peer-reflexive candidates the browser's own checks created: never when the browser could not reach us first, and never when both sides conceal. Nor could an Endpoint conceal its own host addresses.

## Decision

1. **mDNS codec** (akio_ice::mdns, sans-io): Message::parse (questions and A / AAAA records of the answer and additional sections, compression pointers followed backwards only and at most 16 per name, names lowercased, at most 32 questions and 64 records, other record types skipped, opcodes and rcodes other than 0 refused), Message::query(name, qtype, unicast) (one question per message: Chromium's responder ignores a message with several, which is how our first two-question queries went unanswered), Message::response(id, questions, records), random_name() (a v4 UUID .local name as browsers…

## Consequences

- Public API: akio-ice (Internal tier) mdns module, Candidate::{parse_resolved, with_hostname, hostname, with_related}, IceConfig::{aggressive_nomination, renomination}, IceAgent::set_remote_renomination; akio-webrtc Endpoint::{resolve_mdns, conceal_host_candidates, listen_tcp_so}, RtcConfig::{enable_ice_renomination, enable_ice_aggressive_nomination}; akio Engine::{bind_udp_multicast, dial_from}; akio-sys connect_nonblocking_from; akio-core (hidden) Group::dial_stream. All additive; with none of it called, SDP and behaviour are unchanged, except that the controlled side ignores a later…
