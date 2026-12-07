---
id: D017
title: 'ADR-017: TURN over TCP and TLS, a TURN client, ICE-TCP and simulcast sending'
status: accepted
owner: lesismal
refs:
    - docs/adr/017-webrtc-turn-gaps.md
created_at: "2026-11-17T23:41:53+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

docs/DEV-PLAN.md left four WebRTC items open (M7 and wave D): TURN over TCP/TLS, a TURN client so that akio-webrtc's Endpoint gathers relayed candidates, ICE over TCP, and simulcast sending. Each of them is a reason a deployment cannot use akio alone: networks that block UDP reach a TURN server only over TCP or TLS on 443; a client behind a symmetric NAT needs a relay; a server behind a UDP-hostile firewall needs ICE-TCP; an SFU feeding viewers of different bandwidths needs simulcast from its publishers.

## Decision

### 1. TURN over TCP and TLS (akio-turn)

## Consequences

- Public API (additive): akio_turn::{framing, client} modules, TurnServer::stream, TurnServer::stream_relay_of, TurnStream, TurnConfig::{stream_allocate_timeout, max_stream_queue}, TurnCore::remove_client, TurnEnv::pads_channel_data (provided); Endpoint::{gather_relay, listen_tcp}, Error::Turn (the enum is #[non_exhaustive]), SdpChanges::add_simulcast_media, Peer::write_simulcast. Snapshots refreshed. The UDP datapath of TurnServer gains one branch per message sent to a client (the connection kind) and the shard table doubles (half for streams). Same-run A/B against main ab65d376 on gpu51…
