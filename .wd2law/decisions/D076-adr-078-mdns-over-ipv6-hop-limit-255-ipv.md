---
id: D076
title: 'ADR-078: mDNS over IPv6: hop limit 255, IPv6-only links, interop with Chrome, avahi and mDNSResponder'
status: accepted
owner: lesismal
refs:
    - docs/adr/078-mdns-ipv6-hop-limit-ipv6-only.md
    - ADR-044
    - ADR-054
    - ADR-093
created_at: "2026-11-22T00:21:46+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:26+08:00"
updated_by: lesismal
---

## Context

ADR-044 resolved and concealed <uuid>.local ICE candidates over IPv4 (224.0.0.251) and left "mDNS over IPv6 multicast" open. ADR-054 (2026-11-20) added it: a second socket on [::]:5353 joined to ff02::fb on every interface with a link-local address (Engine::bind_udp_multicast_on), queries on each link, answers on the link of the query, AAAA records, scope ids kept for remote link-local addresses. ADR-044's "not done" line was never updated, and a review of what ADR-054 left found three gaps:

## Decision

1. **akio-sys: set_multicast_hops_v6(&UdpSocket, u32) and multicast_hops_v6(&UdpSocket)** (IPV6_MULTICAST_HOPS, Linux and macOS; values above 255 are refused with InvalidInput before the system call). Additive public API. 2. **akio: Engine::bind_udp_multicast_on with an IPv6 group** sets the hop limit to 255 and multicast loopback on, as the IPv4 path sets TTL 255 (loopback is now set explicitly there too). Interface choice stays per datagram: the scope id of the destination (ff02::fb%<index>) picks the link, which is what IPV6_MULTICAST_IF would do per socket. UDP client threads are epoll /…

## Consequences

- New public API in akio-sys (two functions); akio and akio-webrtc signatures unchanged. - An mDNS responder on an IPv6-only network can conceal; before, conceal_host_candidates returned an error there. - bind_udp_multicast_on with an IPv6 group sends with hop limit 255 for any protocol, as the IPv4 path always did with TTL 255.
