# ADR-192: What akit's BitTorrent roles need of akio-bittorrent

English | [简体中文](192-bittorrent-for-akit.zh-CN.md)

Status: accepted (2026-11-29; akit A283–A288)

## Context

akit runs BitTorrent roles (a client, a tracker, streaming of a torrent's files, an admin API and
pages) that fit runs on fib's client and tracker. Its requests A283–A288 list what
akio-bittorrent lacks for them: the client on the caller's engine, peers refused by address and
connections bounded, limits changed at run time, the tracker store's bounds, a magnet link's own
directory, a reader of a torrent's bytes, file priorities, the trackers' and web seeds' state and a
recheck. Each part below is one request, landed as its own change.

## A284: a peer filter, connections and dials bounded, limits changed in place

### Decision

- `ClientConfig::filter: Option<PeerFilter>` (`Arc<dyn Fn(&SocketAddr) -> bool>`, `true` allows),
  replaced by `Client::set_filter` and asked again by `Client::refilter`. A refused peer is closed
  as its TCP connection opens (before the handshake), its incoming uTP connection is ignored
  (`on_accept` returns `None`, so no answer goes out), it is never dialed nor remembered from a
  tracker, PEX, LSD or the DHT, and its DHT queries get no answer. `refilter` closes the connected
  peers the filter now refuses and forgets the refused addresses. The filter is called with the
  canonical address (IPv4-mapped as IPv4); one that panics refuses.
- `ClientConfig::max_conns` (200), `max_half_open` (32), `disk_queue_bytes` (64 MiB), fib's
  defaults. A shared `Gate` holds the bounds (atomics) and three counters, each kept by a guard
  whose `Drop` gives the place back, so no path can leak one:
  - a handshaken peer holds a `ConnSlot` (in `Peer`), given back when the torrent drops it;
  - a dial holds a `DialSlot` from `connect_more` (reserved by a compare-and-swap within both
    `max_half_open` and `max_conns - conns`) to the end of its handshake or its failure (the TCP
    dial's acceptor or the session holds it);
  - a downloaded piece holds `DiskBytes` from `verify_and_write` until its job has run.
  An incoming connection past `max_conns` is closed as it opens; `add_peer` refuses one past it.
- `disk_queue_bytes`: past it no block is requested of peers nor web seeds (`fill_requests` and
  `web_seed_work` return), and a torrent asks again as its pieces are written (and at the next
  tick for the others). fib holds the peers' reads instead; akio's peers are TCP connections and
  uTP streams, and uTP has no read hold, while not asking bounds the bytes as well: at most the
  bound plus the blocks already asked for (a pipeline of 64 blocks a peer).
- `Limits` (`max_conns`, `max_half_open`, `max_peers_per_torrent`, `upload_slots`,
  `disk_queue_bytes`, `rate_limits`) with `Client::limits`/`set_limits`, and `TorrentLimits`
  (`max_peers`, `upload_slots`: `None` follows the client; `rate_limits`) with
  `Torrent::limits`/`set_limits`. Changes keep the peers: past a lowered bound the peers that moved
  the fewest bytes go (each torrent to its own bound, then across the client to `max_conns`), the
  upload slots are chosen again at once and dials start for a raised bound.
- `Client::connections`, `half_open`, `disk_queued` report the counters.

### Consequences

- A client with more than 200 connections in all (four torrents of 50) now stops at 200 unless
  `max_conns` is raised: fib's default, and what akit asks for.
- Tests: `tests/limits.rs` (never dialed until allowed, an incoming refused peer closed,
  `refilter`, the bounds raised and lowered in place, the disk queue bounded behind a storage
  that holds its writes).

## A287: a reader of a torrent's bytes, and file priorities

### Decision

- `Torrent::set_file_priorities(&[FilePriority])` (`Skip`, `Normal`, `High`) and
  `file_priorities`. Set before a magnet link's info dictionary, they apply once it comes. Each
  piece takes the highest priority of the files in it (a piece shared with a wanted file is
  downloaded); `Skip` pieces are neither requested of peers nor of web seeds, nor make the client
  interested. `Torrent::is_wanted_complete` says the wanted pieces are had; such a torrent stays
  `Downloading` (it is not complete).
- `Torrent::reader(file) -> Reader`, `Reader::read_at(offset, len, done)`: `done` gets the bytes
  on a disk-pool thread (`Pool::resume`, as a downloaded piece, so a read admitted is not refused
  for a full queue), at once when the pieces are had, else once they are downloaded and checked.
  A waiting read's pieces are urgent (rank 4); the pieces after it up to `Reader::readahead`
  (4 MiB by default, `set_readahead`) are the reader's window (rank 3); then `High` (2),
  `Normal` (1). The picker takes new pieces of the highest rank a peer has, urgent and window
  pieces in order (a player reads on from there), others rarest first as before; a partial piece
  of a lower rank waits while a reader's piece is not started; web seeds take urgent and window
  pieces first too. Reads are bounded (1,024 waiting per torrent, then `WouldBlock`); a removed
  torrent or a closed client fails its waiting reads with `Interrupted`. Dropping the reader ends
  its window.
- Callbacks never run under the torrent's lock: `Cx::later` holds them until the lock is
  released.

### Consequences

- akit's `bt_stream` answers a range from `read_at` without waiting on an I/O thread, and a
  temporary torrent streams one file with the others skipped.
- Tests: `tests/reader.rs` (skipped files not downloaded, then wanted again; a read with every
  file skipped gets its piece and the two read ahead and nothing else, on a pool thread; reads at
  the end; a waiting read failed by removal).

## A286: a magnet link's own storage directory

### Decision

`AddOptions::dir` (the directory a torrent's `FileStorage` is made below once its info
dictionary is known, instead of `ClientConfig::data_dir`) and `AddOptions::storage_opener`
(`StorageOpener`, `Arc<dyn Fn(&Info) -> Arc<dyn Storage>>`, fib's `StorageOpener`, for storage
other than files). Both feed the torrent's storage factory, which already ran when a magnet
link's info arrived; `storage` still wins over both, and the opener over `dir`. The opener is
called once, under the torrent's lock: it must not block nor call the torrent.

### Consequences

akit's stopgap (remove a magnet torrent once its info comes and add it again into its category)
goes. Tests: `tests/storage_dir.rs`.

## A288: trackers, peer sources and web seeds as the caller sees them, a recheck, a build of chosen files

### Decision

- `Torrent::trackers() -> Vec<TrackerState>`: per tracker (a hybrid torrent's per hash) its last
  announce (answered or failed), the next, the interval, whether one is in flight, announces
  answered, failures in a row and the last error, peers, seeders and leechers of its last answer.
  `Torrent::reannounce` announces now.
- `PeerInfo::source: PeerSource` (`Tracker`, `Dht`, `Pex`, `Lsd`, `Incoming`, `Manual`): where
  the address came from, recorded with it; a connection a peer made is `Incoming`.
- `Torrent::web_seeds() -> Vec<WebSeedState>`: the piece being fetched, bytes given, failures in a
  row, the last error and how long until the next try while it backs off.
- `Torrent::recheck()`: in place, on the disk pool. The peers go (they were told what was had;
  their addresses are dialed again at once after), pieces in progress are dropped, every piece is
  read back and hash-checked whatever the storage claims (`start_check_with(full)`), and the
  torrent goes on paused or not as it was; waiting reads are woken by the pieces it finds.
  `false` before the info dictionary or while a check runs.
- For akit's I156 (publishing a directory): `Builder::build_path_files(root, files)` builds a
  torrent of the listed files below `root` (sorted, each a regular file at a safe path), so the
  caller leaves out what it excludes; `Builder::stop_flag(Arc<AtomicBool>)` stops a build at its
  next 64 KiB read with `MetaError::Stopped`.

### Consequences

Tests: `tests/state.rs` (a live tracker and a dead one, peer sources on both sides, a dead web
seed backing off, a damaged piece found by a recheck and downloaded again, the file-list build
and a stopped one).

## A285: the tracker store's bound of all its peers, settings in place, its torrents listed

### Decision

- `TrackerConfig::max_total_peers` (500,000, fib's `max_peers`; about 80 MiB): every swarm's
  peers together, counted by an atomic the store moves as peers come, leave and expire; a new
  peer past it still gets peers, as one past `max_peers_per_swarm`. akio's `max_peers` already
  meant the peers an answer gives (fib's `MaxNumWant`), so the bound takes another name;
  akit maps its `max_peers` to it.
- The settings sit behind `RwLock<Arc<TrackerConfig>>`, read once per request:
  `TrackerServer::set_config` swaps them keeping the swarms (lowered bounds refuse newcomers
  until enough leave; nothing recorded is dropped for them; a new TTL applies at the next
  expiry), `config()` reads them. `peers()` counts the peers; `range(f)` walks the swarms a shard
  at a time, the shard's lock not held while `f` runs.
- So that akit can serve `http()` and `udp()` as they are, the answers follow fib's tracker:
  `compact` unless `compact=0`, a missing `left` a leecher, `default_num_want` (50) peers when
  `numwant` is missing or -1, `min interval` (`TrackerConfig::min_interval`) and `external ip` in
  HTTP answers, `tracker is full` and `unregistered torrent`, fib's reasons for a bad query
  (`invalid info_hash`, `invalid peer_id`, `invalid port`, `invalid number`, `invalid event`,
  `invalid query string`), an HTTP scrape bounded by `max_scrape` (64), a UDP answer within
  1,400 bytes (230 IPv4 or 76 IPv6 peers), and a UDP request whose connection ID is not the
  client's dropped instead of answered (its address may be forged).
- Hooks: `TrackerConfig::allow_fn` (with the `allow` list: both must allow) and `authorize`
  (`TrackerAuth`: remote, UDP or not, scrape or announce, the hashes, the peer ID, the URL and
  its passkey, the `passkey` parameter or the path segment before the last), whose error is the
  failure reason. `TrackerServer::announce`, the in-process call, checks the allow hooks but not
  `authorize`, which needs a request's URL. UDP requests carry no URL here (BEP 41's URL data
  is not read): `authorize` sees an empty one.

### Consequences

- A behaviour change: a UDP request with a stale connection ID gets no answer (it got an error
  before); an HTTP announce without `compact` now gets compact peers, and one without `left` is
  a leecher (it was a seeder).
- `TrackerConfig` holds closures now and is no longer `UnwindSafe`, as `ClientConfig` (with
  `on_event`) already was; akio-bittorrent is in no covered tier of docs/api-stability.md.
- Tests: the tracker's unit tests (`total_peers_set_config_range`, `http_answers_like_fib`,
  `allow_fn_authorize_and_udp_size`).

## A283: the client on the caller's engine

### Decision

- `ClientConfig::engine: Option<Arc<Engine>>`, a started engine. The client adds its TCP
  listener with `Engine::add_listener` (`ClientConfig::threads` threads) and binds its UDP socket
  with `Engine::bind_udp` on the same port number (port 0: a port free for both, picked again if
  taken meanwhile); an engine with neither `udp_client_threads` nor a UDP listener is refused
  (`InvalidInput`) and the TCP listener is taken back. Dials, the tracker client and the web-seed
  HTTP client run on that engine.
- `UdpPort::attach_binding`: a listener added at run time is not one `dial_udp_from` can send
  from (the engine's UDP listeners are fixed at build), so a port on a bound socket sends a
  datagram to an address with no connection yet through `UdpBinding::send_to`; the answer opens
  the peer's connection on the binding, which uTP and the DHT then use as before.
- `Client::close` on the caller's engine pauses the torrents (their connections close), removes
  its listener (`shutdown_listener`, no drain) and closes its UDP socket, and leaves the engine
  running; a dial that connects afterwards is closed at once (`Session::start` checks the closed
  flag). It cannot wait for the engine's threads, so the client's handlers may still be called for
  connections closing, doing nothing.

### Consequences

akit's client role joins `Host::engine`, its port among the listeners'. Tests: `tests/engine.rs`
(two clients and a third on one engine over TCP and uTP, one closed while the engine's own
listener and the others go on, an engine without UDP threads refused).
