---
id: D078
title: 'ADR-080: The RTSP server''s REDIRECT, the client following it; RTMP lookups on reconnect'
status: accepted
owner: lesismal
refs:
    - docs/adr/080-rtsp-server-redirect-rtmp-lookups.md
    - ADR-084
created_at: "2026-11-22T17:52:33+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-084 left two things in akio-media's RTSP and RTMP clients undone:

## Decision

1. **The server sends REDIRECT.** RtspServer keeps a list of its sessions: a connection joins it when its stream is set up (the first SETUP of a player, ANNOUNCE of a publisher) and leaves it at TEARDOWN or close. New public API: - RtspServer::sessions() -> Vec<RtspSessionInfo>: id (the Session header's), hub path, peer address, whether it records, whether it was redirected. - RtspServer::redirect_session(id, &Redirect) -> bool and RtspServer::redirect_path(path, &Redirect) -> usize (every session of the path, players and its publisher). - Redirect { location, at: Option<SystemTime>, grace }…

## Consequences

- Public API (additive, api/akio-media.txt): rtsp::Redirect, rtsp::RtspSessionInfo, RtspServer::{sessions, redirect_session, redirect_path}, ClientError::Redirected (RTSP; ClientError is #[non_exhaustive]). - Behaviour changes: the RTSP client follows a server's REDIRECT (or ends with Redirected) instead of answering 501; both clients dial a name's other addresses when the first does not connect; the RTMP client finds a server that moved, and a name that stops resolving no longer ends a reconnecting RTMP client; RtmpClient::addr can change across reconnects. - Tests: Range times (clock= both…
