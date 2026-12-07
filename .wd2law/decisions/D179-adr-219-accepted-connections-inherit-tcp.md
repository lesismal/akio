---
id: D179
title: 'ADR-219: Accepted connections inherit TCP_NODELAY and come non-blocking from accept4'
status: accepted
owner: lesismal
refs:
    - docs/adr/219-accept-path.md
    - ADR-210
    - ADR-215
    - ADR-217
created_at: "2026-12-01T15:32:09+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

ADR-215 had already cut the user-space work per HTTP/1.1 request. Profiling what was left on gpu51 (HttpArena baseline and limited-conn, 4,096 connections, perf under load):

## Decision

1. **Listening TCP sockets get TCP_NODELAY** (akio_sys::set_listener_nodelay). On Linux an accepted connection inherits it from the listener, so it needs no setsockopt of its own. This covers the sockets an I/O group creates later as it grows (SO_REUSEPORT), and the listening socket of work stealing. When a listener refuses the option, its connections set it themselves, as before. 2. **Connections are accepted non-blocking and close-on-exec**: accept4(SOCK_NONBLOCK | SOCK_CLOEXEC) through akio_sys::accept_tcp on epoll (event loops and work stealing), and the same flags in the multishot accept…
