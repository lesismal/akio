# ADR-193: A client response's peer certificate chain, and the certificate a client refused

English | [简体中文](193-client-peer-certificates.zh-CN.md)

Status: accepted (2026-11-29). akit's A277.

## Context

fit's cluster manager checks a member's certificate itself on every handshake (Go's
`VerifyConnection`), against a pin, the member's CAs or the system's, and keeps the certificate
whatever comes of it: a refused one is shown to a person with its fingerprint so it can be pinned,
and the overview shows each member's certificate. akio's HTTP client gave a response without the
chain its connection's handshake verified, and akio-tls's client failed the handshake on a
certificate it refused and dropped the chain: the request failed with `Io` or `Closed`, so a
certificate refused could not be told from a connection refused. akit worked around it with a
second TLS connection that verifies nothing, to read the chain.

## Decision

1. **akio-tls keeps the chain it refuses.** When the server's certificate fails verification (no
   pin matches, the chain does not verify against the roots, the stapled OCSP response does not
   satisfy the `ocsp_policy`), the client keeps the chain as the server sent it, why
   (`Refusal::{PinMismatch, Untrusted, Revocation}`), the alert it sent and the message, as a
   `RefusedCertificate`. `akio_tls::refused_certificate(&ConnInner)` returns it once the handshake
   failed (from `on_close`); `None` on a server, before the handshake fails and when it failed for
   another reason. `RefusedCertificate` is an `Error`, so it can travel as an `io::Error`'s source.
   The chain is what the server sent: the handshake stopped there, so the server did not prove it
   holds the key. It is for showing and pinning, not for trusting.
2. **akio-http's client.** `ClientResponse::peer_certificates` and `ResponseHead::peer_certificates`
   (`Option<Arc<[Vec<u8>]>>`, leaf first) carry the chain the answering connection's handshake
   verified, read once per connection (as the server's `Request::peer_certificates`, ADR-109) and
   shared by its responses: HTTP/1.1 and HTTP/2. A request whose connection's handshake refused the
   certificate fails with the new `ClientError::Tls(Box<RefusedCertificate>)`, not `Io`/`Closed`;
   `H2Client::dial`/`connect` fail with an `io::Error` (`InvalidData`) whose source is the
   `RefusedCertificate`.

Not taken: a callback on `ClientConfigBuilder` (the configuration is shared by every connection, so
the caller could not tell which request it was about), and carrying the chain in the existing
`Io` error (callers match on the variant).

## Consequences

- akit's cluster transport reads each call's certificate from its response, and a refused one from
  the error, and drops its probe connection.
- Cost: on a TLS connection, one `Arc` clone per response (none in the clear after the first);
  `ClientResponse` and `ResponseHead` grow by 16 bytes; the refusal check runs only on a request
  that failed on a connection that received nothing. The TLS client keeps a `None` word more until
  something is refused. No change on the server side.

## Verification

`crates/akio-http/tests/peer_certificates.rs`
`client_responses_carry_the_servers_chain_and_refused_certificates`: HTTP/1.1 responses carry the
server's leaf (twice on one connection), none in the clear; an untrusted chain and a pin mismatch
fail with `ClientError::Tls` carrying the refused leaf and the reason; a connection refused is
still `Io`; HTTP/2 responses carry the chain and a refused `H2Client` dial carries the
`RefusedCertificate` as its error's source. `crates/akio/tests/tls.rs`
`a_pinned_certificate_replaces_roots_and_name` reads `refused_certificate` from a plain TLS
connection's `on_close`.
