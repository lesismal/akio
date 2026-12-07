---
id: D092
title: 'ADR-096: TUN devices on I/O threads, in a crate of their own'
status: accepted
owner: lesismal
refs:
    - docs/adr/096-tun-devices.md
    - ADR-094
created_at: "2026-11-23T18:39:15+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

fit's VPN track ([fit decision 026](https://github.com/lesismal/fit/blob/main/docs/decisions/026-vpn.md), fib request A51) and akit, its Rust counterpart (akit request A8), run a TUN interface on each node: every IP packet of the overlay is read from the device and written to it. A TUN device is a descriptor that is neither a socket the engine accepted nor one it dialed: /dev/net/tun on Linux (a character device), a PF_SYSTEM kernel-control socket on macOS (utun). Each read returns one packet and each write takes one, and both can be non-blocking, so the device fits on a readiness poller.…

## Decision

1. **The system calls live in akio-sys (tun module)**, the only crate where raw syscalls may be: tun_open(name, multi_queue) (open("/dev/net/tun"), TUNSETIFF with IFF_TUN | IFF_NO_PI, plus IFF_MULTI_QUEUE for one descriptor per queue; non-blocking, close-on-exec), tun_is_multi_queue (TUNGETIFF), utun_open(unit) / utun_name (macOS: CTLIOCGINFO for com.apple.net.utun_control, connect with a sockaddr_ctl, UTUN_OPT_IFNAME), read_packet / write_packet (one packet per call; on macOS the family header is skipped on reads and prepended with a two-iovec writev, so the packet is never copied), tun_gone…

## Consequences

- A VPN node reads and writes its TUN on akio threads, with the same Handler, Conn, backpressure, telemetry and pool as its sockets; a relay between the device and a UDP or QUIC connection is Conn::send across threads plus hold_reads / on_drain. - Nothing in akio-core, the backends or akio's listener code changed; akio gains a module line, a re-export and Engine::serve_tun in its own file. - A packet written from another thread takes a wake-up hop (queue, wake, written by the loop) rather than a direct write from the sender, as for any virtual connection. A Sock variant for packet descriptors…
