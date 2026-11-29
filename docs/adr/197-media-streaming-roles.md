# ADR-197: akio-media for akit's streaming roles

English | [简体中文](197-media-streaming-roles.zh-CN.md)

Status: accepted (2026-11-29). akit's A263, A264, A265, A266, A267, A295, A297 and A298.

## Context

akit ports fit's streaming gateway (fib's `media` packages) onto akio-media. Eight things that
fit does had no counterpart in akio-media, and akit had a stopgap for each:

- the RTMP server had a fixed 16 MiB message bound and its own refusal codes, and a client only
  had to finish its handshake in time, not publish or play (A263);
- the RTSP server had no hook per request, so fit's authentication (Digest with its own nonces,
  Basic, a token in the query; 401, 403, 503) had nowhere to run (A264);
- an SRT stream ID's access control resource kept its query in the hub path (A265);
- HTTP-FLV and HLS took the stream from the whole path, and an `Hls` served one segment format
  (A266);
- a WHEP offer for a stream without a publisher was answered 404 at once, and a viewer whose
  publisher left was closed (A267);
- probing an MP4 file read and parsed its whole `moov`, indexes included (A295);
- the RTMP client could not dial `rtmps://` (A297);
- the RTMP and SRT clients said nothing to their owner as a session started or ended (A298).

Each change is additive and keeps today's behaviour unless it is set, except where a section says
otherwise (A263's refusal codes, A263's start deadline).

## Decision

### 1. RTMP server: a message bound, fit's refusals, a deadline to start (A263)

- `RtmpConfig::max_message_bytes` (default `DEFAULT_MAX_MESSAGE_BYTES`, 16 MiB, the bound it had;
  at least 1 KiB is used) bounds a client's messages; what the chunk reader holds of messages not
  yet whole is bounded by twice it. A message claiming more closes the connection as soon as its
  header is in.
- A refusal of the hub's hooks (`HubError::Denied`) is answered `NetStream.Publish.Unauthorized`
  for a publish and `NetStream.Play.Failed` for a play, with the hook's reason as the description
  (it was `NetStream.Publish.Denied` with "denied: …" and `NetStream.Play.StreamNotFound`). Other
  errors keep their codes. The reason is the hook's own text: fit's "a password still being
  checked, try again" travels in it. The RTMP client treats `.Unauthorized` as it treats
  `.Denied`: not retried.
- A play's StreamBegin, `Play.Reset`, `Play.Start` and `|RtmpSampleAccess` go out once its
  subscription is made, so a refused play hears its error alone (it used to hear `Play.Start`
  first). The GOP a subscription delivers may come from `subscribe` itself or from the
  publisher's thread right after it; the preamble is sent once, under a lock, by whichever of the
  session and the egress comes first, so no media precedes it.
- `RtmpConfig::start_timeout` (default 30 s, `Duration::ZERO` disables it): from accept to the
  first accepted publish or play (a play waiting for its publisher counts). A client that connects
  and never does either is closed however much else it sends; before, only `idle_timeout` bounded
  it, and a client that kept talking was never closed. The media deadline watcher gained a start
  deadline for it.

### 2. RTSP server: a hook on each request (A264)

See [Update 1](#update-1-the-rtsp-request-hook-a264).

### 3. SRT: the access control resource's query (A265)

`StreamId::parse` splits `r=`'s value at its first `?` into `resource` and `query`, as it does a
plain stream ID's, so `#!::r=live/cam?token=T,m=publish` publishes `live/cam` and the hooks see
`token=T` in `PeerInfo::query` (fit's `parseStreamID`). `params` keeps `r=` as it came. An `r=` that
is only a query names no resource and is refused.

### 4. HTTP-FLV and HLS under a prefix, and one HLS of both formats (A266)

- `HttpFlvConfig::prefix` and `HlsConfig::prefix` (default empty): the part of the request path
  before the stream's. It is normalised (a trailing `/` dropped, a leading one added; `""` and `/`
  mean none). A path is under `/hls` when it is `/hls` or starts with `/hls/`; anything else is
  404. Multivariant playlists are served under the prefix too. Playlists hold relative URIs only,
  so they are unchanged.
- `HlsConfig::formats` (default empty): segment formats served by the same `Hls` besides `format`.
  A playlist (`index.m3u8`, `iframes.m3u8`, a multivariant one) and a key pick theirs with
  `?format=ts|fmp4` (none: `format`); a segment, part or I-frame by its extension (`.ts`, `.m4s`;
  `init-<n>.mp4` is fMP4). A format not served, or an unknown name or extension, is 404. Segment
  URIs stay relative and query-less: they resolve against `index.m3u8?format=fmp4` into the same
  directory and their extension names the format. Rendition reports and multivariant URIs carry the
  request's query (as before), so a blocking reload or a rendition switch stays in its format. Key
  URIs are the one name the extension cannot tell apart; they carry `?format=<name>` when the
  muxer's format is not the default.
- One `Hls`, one muxer table keyed by path and format, one idle timer. Each format a stream is
  played in runs a muxer of its own, as fib's handler does, each with its own segments, keys and
  `max_bytes`: a stream played in both formats may hold twice `max_bytes`. A shared budget was not
  taken, since one format's growth would evict the other's segments. A muxer starts only when a
  playlist in its format is asked for. `SegmentFormat::name` / `from_name` name the formats.

### 5. WHEP waiting for a publisher (A267)

- `WhipConfig::play_wait` (default zero, today's immediate 404) and `max_play_waiters` (default
  `DEFAULT_MAX_PLAY_WAITERS`, 1,024, fib's; 0 lets no offer wait). An offer for a stream without a
  publisher detaches its request (the I/O thread goes on) and subscribes to the stream with
  `start_wait = play_wait`. The subscription's first event (tracks, or the end of the wait) runs
  under the stream's mutex, so it hands the answer to the media timer thread, as `webrtc.rs`
  already does; there the waiting subscription is closed, `max_sessions` checked again and the
  engine asked to play. Answers: 201 once the stream has tracks; 404 when none comes in time; 503
  past `max_play_waiters`, when `max_sessions` is reached on waking, or when the hub is closed; the
  hub's own refusal otherwise (403, 503). Exactly one of the event, the client going away (which
  frees its place) and `close_all` (503) answers. Waiting offers do not count against
  `max_sessions`. The hub's `on_subscribe` is asked twice for a waited offer (the waiting
  subscription, then the viewer's). `WhipServer::play_waiters` counts them.
- `RtcMediaConfig::republish_wait` (default zero, today's close): the viewer's subscription waits
  that long for the next publisher. The next publisher plays on the same peer, with the codecs the
  answer negotiated (a track in another codec is not sent; nothing is renegotiated); the timeline
  restarts so timestamps keep rising. akit sets fit's 10 s.

### 6. MP4: a probe that skips the sample tables (A295)

- `mp4::Prober`, sans-io as `Locator` is (`new(file_size, &limits)` or `at(&MoovLocation,
  &limits)`; `next_read() -> (offset, len)`; `feed(&[u8])`), reads the box headers to the `moov`
  and the `moov` but for its sample tables, of which it reads the entry counts. It gives a
  `ProbedMovie` (brand, timescale, duration, location, `ProbedTrack`s with handler, language, name,
  codec `Track`, edits, shift and `TableCounts`), not a `Movie` without an index, which a planner
  would cut wrongly. A caller that serves the file reads `location()` whole and calls
  `Movie::parse`.
- What it reads: each box header; fixed prefixes of `mvhd`, `tkhd`, `mdhd`, `hdlr`; `elst` up to
  `max_edits` entries; `stsd` whole; 8 to 12 bytes of each table. Reads move forward only, and the
  bytes do not grow with the samples: the fixtures take 52 to 55 reads and 1.1 to 3.6 KiB. No new
  limit: what `Movie::parse` takes, the probe takes (the box, track, sample and edit limits are
  counted the same way). It checks what the reads can tell (layout, limits, duplicates,
  fragmented files, the tables a track needs, each count fitting its box); that the tables agree
  only the entries tell, so a probed file may still fail `Movie::parse`.
- `SampleIndex::estimate_bytes(&TableCounts)` and `ProbedTrack` / `ProbedMovie::
  index_bytes_estimate()`: the heap bytes the index will take, never below what it takes; above it
  only where the counts cannot tell (sizes of `stsz` taken at 4 bytes a sample where the index may
  keep 1 or 2).

### 7. The RTMP client over TLS (A297)

`RtmpUrl::parse` takes `rtmps://` (`RtmpUrl::tls`; port `DEFAULT_TLS_PORT`, 443, when none is
named). `push` and `pull` dial it through akio-tls's client acceptor around their own, the URL's
host the server name verified and sent in SNI; reconnects do the same. `RtmpClientConfig::tls`
gives the TLS configuration; `None` verifies against the system's roots, read once per process on
the first `rtmps://` client without one (on the calling thread, which already resolves the host).
`ClientError::Tls` reports roots that cannot be read or a host that is no server name; a failed
handshake ends the connection as any other (`Disconnected`). No dependency is added: akio
re-exports akio-tls.

### 8. Clients that tell their owner (A298)

- `RtmpClientConfig::on_state(ClientState, Option<&ClientError>)`: every state entered, in order,
  with the error that ended a session for `Reconnecting` and `Closed` (`None` for a close). State
  changes are queued under the client's lock and told once it is released, by one thread at a time
  (a hook that closes its client hears `Closed` after it returns). `RtmpClient::stats` gives the
  bytes sent and received and the connections made over every session. A refusal for credentials
  ends the client even with a `Reconnect`, told as `Closed`, and the owner retries on its own
  backoff, as fit does.
- `srt::push_with(.., SrtPushConfig { on_connect, on_close, source_wait })` (`push` is it with the
  defaults): the handshake completing, and the session ending once, connected or not
  (`SrtError::Rejected` for a refused handshake, `None` for a close of its own), told outside the
  session's lock in the same way; sessions without hooks pay an `Option` check per event.
  `SrtSession::stats` counts the bytes as before. akio-media gives the SRT push no reconnect: the
  owner dials again from `on_close` on its own schedule, which is what akit's gateway does.

## Consequences

- akit drops its stopgaps: the RTMP listener sets `max_message_bytes` and `start_timeout`, RTSP
  runs fit's authentication in the request hook, SRT stream IDs with a resource query are taken,
  `httpflv` and `hls` stop rewriting the path and serve both formats from one `Hls`, WHEP waits
  (`streaming.webrtc.play_wait`, a 10 s republish wait), the media library probes kilobytes a file
  and admits a movie by its estimate, push targets take `rtmps://` and read their state from the
  hooks.
- Behaviour that changed without a setting: RTMP hook refusals are `Unauthorized` /
  `Play.Failed` with the bare reason; a refused RTMP play hears no `Play.Start` first; an RTMP
  client that never publishes or plays is closed after 30 s.
- A stream played over HLS in both formats holds a muxer, and up to `max_bytes`, per format.
- Per packet, the RTMP egress checks one `Option` (the preamble) and the RTMP client adds to a
  counter; SRT sessions check one `Option` per event. DEV-PLAN section 4 lists what to measure.

## Update 1: the RTSP request hook (A264)

- `RtspConfig::on_request: Option<RequestHook>`, `RequestHook = Arc<dyn Fn(&RequestInfo<'_>) ->
  Option<Response>>`, called on the connection's I/O thread before each request is handled, every
  method included. `RequestInfo` carries the method, the URI, the header fields (`header(name)`),
  the connection's session path while it has a session (from ANNOUNCE or a successful SETUP to
  TEARDOWN), whether that session records, the user `credentials` verified, and the peer;
  `path_and_query()` splits the URI as the server does. A `Response` returned is sent as it is
  (with `CSeq`) and nothing else happens: a PLAY answered by the hook does not play. A hook that
  authorizes PLAY or RECORD reads the session path, as fib's `OnRequest` does.
- Order: `credentials` first (a request that fails them is answered 401 with both challenges and
  never reaches the hook), then the hook, as fib's `OnRequest` runs "once authenticated". OPTIONS
  is still never refused by `credentials`; the hook sees it.
- DESCRIBE asks the hub's `on_subscribe` (protocol `rtsp`, the peer, the URL's query) before the
  stream is looked up, so a refused client cannot tell which streams exist; a refusal is answered
  as a play's (`Denied` 403). PLAY's subscription asks again.
- `Content-Base` keeps the query: the URL without it, a `/`, then `?query`
  (`rtsp://h/live/cam/?token=T`), which works both for clients that append the control
  (`…/cam/?token=T/trackID=0`, ffmpeg) and for those that resolve it (`…/cam/trackID=0?token=T`).
  Without a query it is as before (fib appends `/` to the whole URL).
- A track control after the query (`?token=T/streamid=0`, as ffmpeg writes a recording's SETUP
  after an ANNOUNCE with a query): `url_path` moves a last query segment `trackID=N`,
  `streamid=N` or `track=N` into the path (fib's `rtspPath`), and a recording's SETUP also finds
  any announced control there. The hooks get the query without it.
- `RtspConfig::idle_timeout: Option<Duration>`: `None` (the default) keeps `session_timeout`
  throughout; `Some(d)` bounds a connection without a session (from accept, and again after
  TEARDOWN), `session_timeout` applying while it has one; `Some(Duration::ZERO)` disables it. The
  `Session` header's `timeout=` is unchanged. The deadline watcher can change its idle deadline at
  run time; a shorter one starts a new check timer at once (an epoch stops the old one, so the
  25 % late bound holds), and the check timer now stops while no deadline is active instead of
  ticking every 10 ms.
- Digest with fit's stateless nonces, its realm and `auth_methods` stay in akit, on the hook; the
  built-in `credentials` keeps its per-connection nonce.
