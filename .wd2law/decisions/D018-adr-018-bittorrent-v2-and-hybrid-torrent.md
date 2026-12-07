---
id: D018
title: 'ADR-018: BitTorrent v2 and hybrid torrents, web seeds, LSD, IPv6 DHT, rate and seed limits'
status: accepted
owner: lesismal
refs:
    - docs/adr/018-bittorrent-v2-webseeds-lsd-ipv6-limits.md
created_at: "2026-11-17T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-bittorrent shipped v1 torrents only. docs/DEV-PLAN.md (M7) listed what was left: BEP 52 (v2 and hybrid torrents), web seeds (BEP 19), Local Service Discovery (BEP 14), BEP 44, the IPv6 DHT (BEP 32), and rate and seed limits. v2-only torrents were refused with MetaError::Unsupported; hybrid torrents were read as their v1 part. The client had one InfoHash per torrent, listened on one address family, and moved data as fast as peers let it.

## Decision

1. **v2 hashes and trees (BEP 52).** - New module merkle: SHA-256 trees over 16 KiB blocks, padded to a power of two with zero leaves (pad_hash, subtree_root, piece_root, file_root, root_from_piece_layer), MerkleTree (a file's tree from its piece layer up, answering hash requests: hashes, uncles), verify_hashes and uncle_count. The uncle hashes follow libtorrent: one per layer from log2(length) to proof layers, leaf to root (BEP 52's "omitted layers still count"). - metainfo: InfoHashV2 (32 bytes, truncated()), TorrentVersion { V1, V2, Hybrid } (Info::version), FileEntry::pieces_root,…

## Consequences

- v2-only torrents and magnets now load instead of failing with Unsupported; hybrid torrents are checked as both. A torrent whose piece layers are missing or wrong is refused, as BEP 52 says. - Handshake::new is unchanged (no v2 bit); PeerInfo::v2 reports the peer's bit. - A v2-only torrent's last file is padded to a whole piece too (libtorrent asks for whole blocks of the last piece), and FileStorage creates empty files. - ClientConfig::lsd and web_seeds default to on, as in libtorrent; tests that run many clients on one host turn LSD off. - Interop (tools/interop/bittorrent/run.sh, suites…
