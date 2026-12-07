---
id: D172
title: 'ADR-212: WebDAV server (akio-webdav)'
status: accepted
owner: lesismal
refs:
    - docs/adr/212-webdav.md
    - ADR-213
created_at: "2026-12-01T03:06:29+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

WebDAV (RFC 4918) lets file managers (Finder, Windows Explorer, GNOME Files), sync clients (rclone, Cyberduck) and office suites read and write a remote tree over HTTP. It adds methods (PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK), headers (Depth, Destination, Overwrite, If, Lock-Token, Timeout) and XML bodies to HTTP. akio-http serves any Service and keeps extension methods as Method::Other, but nothing in akio spoke the protocol.

## Decision

**akio-http.** The sniff takes any request line that starts with a method token (RFC 9110's tchar) followed by a space within the first 24 bytes as HTTP/1. Bytes that are not a request line still get the GOAWAY. A server of HTTP/2 alone (http1: false) is unchanged.

## Consequences

- akio serves WebDAV with no dependency beyond akio-http and akio-crypto (random tokens). - Request bodies are buffered, so HttpConfig::max_body_bytes (1 MiB by default) bounds a PUT. The example raises it to 256 MiB. Streaming large uploads into the file system is a follow-up. - Locks and dead properties last as long as the WebDav value. A restart loses them, and LocalFs keeps no property sidecars. - Changes are serialized across the whole tree, which is simple and correct but limits concurrent writers. - Not supported: - multiple byte ranges (answered in full); - PROPFIND include, which is…
