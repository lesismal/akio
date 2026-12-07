---
id: D008
title: 'ADR-008: TLS record_size_limit, certificate compression and OCSP stapling'
status: accepted
owner: lesismal
refs:
    - docs/adr/008-tls-extensions.md
    - ADR-005
created_at: "2026-11-16T22:51:08+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:23+08:00"
updated_by: lesismal
---

## Context

akio-tls runs its own TLS 1.2/1.3. Three extensions common in browsers and servers were missing: record_size_limit (RFC 8449, constrained peers bound the records they receive), certificate compression (RFC 8879, smaller TLS 1.3 handshakes) and OCSP stapling (RFC 6066 status_request; RFC 8446 section 4.4.2.1 in TLS 1.3). Each needs a configuration knob, and the stapled response has to reach the application, so the public API grows.

## Decision

1. **Additive builder options, no new types.** - ServerConfigBuilder::record_size_limit(u16) and ClientConfigBuilder::record_size_limit(u16): the value as RFC 8449 counts it, 64 to 16385 (TLS 1.3 includes the content type; TLS 1.2 caps it at 16384), default 16385, out-of-range values fail build. - ServerConfigBuilder::certificate_compression(bool) and ClientConfigBuilder::certificate_compression(bool): on by default on the server, off on the client. - ServerConfigBuilder::ocsp_response(der) for the default chain and sni_ocsp_response(name, der) for an sni_cert chain;…

## Consequences

- ClientHellos grow by the record_size_limit extension (6 bytes; 7 more for compress_certificate when enabled); servers that do not know them ignore them (OpenSSL, Go, curl and tlsfuzzer runs). - A peer advertising a small limit makes us write more, smaller records; kernel TLS offload (experimental) is refused then, since the kernel writes full records. - OCSP validation, brotli/zstd, the client's status_request in TLS 1.3 CertificateRequests and status_request_v2 are not done; adding them later is additive.
