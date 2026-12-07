---
id: D116
title: 'ADR-120: Dialing a Unix-domain socket, and the HTTP client over one'
status: accepted
owner: lesismal
refs:
    - docs/adr/120-unix-socket-dial.md
created_at: "2026-11-24T23:04:21+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:28+08:00"
updated_by: lesismal
---

## Context

The engine dials TCP only: Engine::dial and dial_from take a SocketAddr, and the backends hold a connecting socket as a TcpStream whose peer and local addresses they read when it connects. akio-http's Client resolves the URL's host and dials it.

## Decision

- **akio_sys::connect_unix_nonblocking(path) -> io::Result<OwnedFd>** starts a non-blocking connect of an AF_UNIX stream socket (close-on-exec), with ffi::AF_UNIX and ffi::sockaddr_un (checked against libc in the layout tests). An empty path, one with a NUL byte, or one too long for sun_path (107 bytes on Linux, 103 on macOS) is InvalidInput; abstract sockets are not supported. - **Engine::dial_unix(path, acceptor, on_error)** serves the connection like a dialed TCP one, on the same group (client_threads, else the last TCP listener's), through the new Group::dial_unix (unsupported by default;…

## Consequences

- akit's Docker provider lists containers and follows /events on akio's client, its callbacks on akio's I/O threads, with nothing blocking. - A Unix-domain connection has no IP address; code that logs or keys by peer_addr sees 0.0.0.0:0. - Six new unsafe blocks in akio-sys/src/net.rs (the zeroed sockaddr_un, socket, owning the fd and connect), with the invariants of the other sockets there (the fd owned before any fallible step, the length within the structure). - Tests (crates/akio-http/tests/unix_socket.rs): requests over one kept-alive connection; a chunked stream read as it is written and…
