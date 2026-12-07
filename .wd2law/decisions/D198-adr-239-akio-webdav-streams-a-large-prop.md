---
id: D198
title: 'ADR-239: akio-webdav streams a large PROPFIND multistatus'
status: accepted
owner: lesismal
refs:
    - docs/adr/239-webdav-streamed-multistatus.md
created_at: "2026-12-04T01:44:53+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

akit's benchmark of its webdav handler against fit put akit's peak RSS at 595 MB against fit's 269 MB. Running akit alone and reading VmHWM after each case showed where the memory went: PROPFIND Depth: 1 on a collection of 10,000 files, 8 at a time, took the process from 175 MB to 570 MB, and the memory was not given back.

## Decision

Past 256 resources (STREAM_MIN), a PROPFIND answered through the server (Service) is streamed. Inner::answer returns Answer::List for it, with the walk's resources (path and metadata), instead of a Response; the request's file system work up to the walk is unchanged. The dispatcher starts a streamed response (Detached::stream_response, 207, application/xml; charset=utf-8; chunked on HTTP/1.1 kept alive, up to the close otherwise) and writes the multistatus in pieces of about 64 KiB from the pool:

## Consequences

- A request's memory for a PROPFIND is its resources' list (about 100 bytes a resource) and a piece, not the multistatus; the multistatus's allocations are small enough to come from mmap or be reused. - A large multistatus has no Content-Length. Clients read chunked bodies (litmus, rclone, cadaver, Finder, Explorer all do); fit's answer, from Go, is chunked too. - The properties of a large answer are read piece by piece, not under one hold of the regions: a PROPPATCH or LOCK that lands while it is written can show in the later pieces. The resources and their metadata are still those of one…
