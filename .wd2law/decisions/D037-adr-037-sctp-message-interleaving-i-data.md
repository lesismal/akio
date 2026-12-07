---
id: D037
title: 'ADR-037: SCTP message interleaving (I-DATA) and stream schedulers'
status: accepted
owner: lesismal
refs:
    - docs/adr/037-sctp-idata-schedulers.md
created_at: "2026-11-18T23:11:31+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

akio-sctp, the data channel layer of the in-house WebRTC stack, sent messages first come, first served in DATA chunks. A DATA message's fragments need consecutive TSNs, so once a large message started, every other channel waited for its last fragment: a 256 KiB file transfer on one channel held up a chat message on another for as long as the transfer took to leave the congestion window. The channel priority sent in DATA_CHANNEL_OPEN was recorded and never used.

## Decision

1. **Negotiation.** Config::message_interleaving (default true) lists I-DATA and I-FORWARD-TSN in our INIT / INIT ACK. I-DATA is used when both sides list I-DATA (Association::message_interleaving tells which); the peer's offer is carried in the state cookie (a bit next to the FORWARD TSN flag, so older cookies still decode). Otherwise DATA and FORWARD TSN as before. A DATA chunk on an I-DATA association, or I-DATA on a DATA one, aborts with "protocol violation" (RFC 8260 §2.2.3); a FORWARD TSN of the kind not in use is ignored. 2. **Sending.** Messages queue per stream and are fragmented…

## Consequences

- Public API (akio-sctp, Internal tier, additive): Config::{message_interleaving, scheduler} with builders, Scheduler (#[non_exhaustive]), ChannelOptions::with_priority, Association::{set_channel_priority, message_interleaving}. akio-webrtc is unchanged and gets the new defaults. - Head-of-line blocking: a 200 kB message queued before a 4-byte one on another channel, on a 20 ms simulated link: with I-DATA and any interleaving scheduler the small one arrives in the first round trip, well before the large one; with first come first served, or without I-DATA, after it (head_of_line_blocking). -…
