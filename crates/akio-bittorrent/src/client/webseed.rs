//! Web seeds (BEP 19, GetRight style): a piece is fetched from an HTTP(S) server with `Range`
//! requests on the files it covers (padding is zeros, never fetched), through the client's
//! akio-http client, then checked and written like a piece from peers.
//!
//! A single-file torrent's URL names the file (a URL ending in `/` gets the file name
//! appended); a multi-file torrent's URL is a directory holding `<name>/<path...>`.

use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use akio_http::client::{ClientRequest, ClientResponse};

use super::ClientInner;
use super::torrent::TorrentShared;
use crate::magnet::encode_component;
use crate::metainfo::Info;

/// Most bytes one range request asks for (bounds the HTTP client's body buffer).
pub(crate) const MAX_RANGE: u64 = 4 << 20;
/// A whole piece must arrive within this (each range request's timeout).
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Web seeds kept per torrent.
pub(crate) const MAX_WEB_SEEDS: usize = 16;
/// Largest piece fetched through a web seed. Larger pieces use peers; cap the assembly
/// buffer and its range requests instead of letting torrent metadata scale both without a
/// bound.
pub(crate) const MAX_PIECE: u32 = 16 << 20;
/// Most web-seed piece fetches a torrent starts at the same time.
pub(crate) const MAX_ACTIVE: usize = 2;
/// Most same-origin redirects followed for a single range request.
const MAX_REDIRECTS: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_origin(url: &str) -> Option<Origin> {
    let (scheme_raw, rest) = url.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    if authority.is_empty() || authority.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return None;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let p = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        (h.to_ascii_lowercase(), p)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), p.parse().ok()?),
            None => (authority.to_ascii_lowercase(), default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(Origin { scheme, host, port })
}

fn resolve_redirect(base: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() || loc.bytes().any(|b| b < b' ' || b == 0x7f) {
        return None;
    }
    let loc_no_frag = loc.split('#').next().unwrap_or(loc);
    if let Some((scheme, _)) = loc_no_frag.split_once("://") {
        let s = scheme.to_ascii_lowercase();
        return matches!(s.as_str(), "http" | "https").then(|| loc_no_frag.to_owned());
    }
    let (base_scheme, base_rest) = base.split_once("://")?;
    if loc_no_frag.starts_with("//") {
        return Some(format!(
            "{}:{loc_no_frag}",
            base_scheme.to_ascii_lowercase()
        ));
    }
    let base_no_frag = base_rest.split('#').next().unwrap_or(base_rest);
    let (authority, path_and_query) = match base_no_frag.find('/') {
        Some(i) => (&base_no_frag[..i], &base_no_frag[i..]),
        None => (base_no_frag, "/"),
    };
    let origin_prefix = format!("{}://{authority}", base_scheme.to_ascii_lowercase());
    if loc_no_frag.starts_with('/') {
        return Some(format!("{origin_prefix}{loc_no_frag}"));
    }
    let base_path = path_and_query.split('?').next().unwrap_or(path_and_query);
    if loc_no_frag.starts_with('?') {
        return Some(format!("{origin_prefix}{base_path}{loc_no_frag}"));
    }
    let dir = match base_path.rfind('/') {
        Some(i) => &base_path[..=i],
        None => "/",
    };
    Some(format!("{origin_prefix}{dir}{loc_no_frag}"))
}

fn check_same_origin_redirect(
    expected: &Origin,
    current_url: &str,
    location: &str,
) -> Result<String, String> {
    let target = resolve_redirect(current_url, location)
        .ok_or_else(|| format!("{current_url}: invalid redirect location"))?;
    let target_origin = parse_origin(&target)
        .ok_or_else(|| format!("{current_url}: invalid redirect target {target}"))?;
    if target_origin != *expected {
        return Err(format!(
            "{current_url}: cross-origin redirect to {target} refused"
        ));
    }
    Ok(target)
}

/// One HTTP range of a piece fetch.
#[derive(Debug, Clone)]
pub(crate) struct Range {
    pub(crate) url: String,
    /// Offset in the file.
    pub(crate) start: u64,
    pub(crate) len: u64,
    /// Offset in the piece buffer.
    pub(crate) pos: usize,
    /// The range is the whole file (a `200 OK` with the full body is then fine too).
    pub(crate) whole_file: bool,
}

/// A piece to fetch from a web seed (made under the torrent's lock, started after it).
#[derive(Debug, Clone)]
pub(crate) struct Fetch {
    pub(crate) seed: String,
    pub(crate) piece: u32,
    pub(crate) size: usize,
    pub(crate) ranges: Vec<Range>,
}

/// The URL of file `file` of `info` at web seed `base`.
pub(crate) fn file_url(base: &str, info: &Info, file: usize) -> String {
    let f = &info.files[file];
    if info.single_file {
        if base.ends_with('/') {
            let name = f.path.last().map_or(info.name.as_str(), String::as_str);
            return format!("{base}{}", encode_component(name));
        }
        return base.to_owned();
    }
    let mut u = base.to_owned();
    if !u.ends_with('/') {
        u.push('/');
    }
    u.push_str(&encode_component(&info.name));
    for c in &f.path {
        u.push('/');
        u.push_str(&encode_component(c));
    }
    u
}

/// The requests that fetch piece `piece` of `info` from `base`.
pub(crate) fn plan(base: &str, info: &Info, piece: u32) -> Fetch {
    let mut ranges = Vec::new();
    let mut pos = 0usize;
    for s in info.piece_segments(piece as usize) {
        let f = &info.files[s.file];
        if !f.padding {
            let url = file_url(base, info, s.file);
            let mut off = 0;
            while off < s.len {
                let len = (s.len - off).min(MAX_RANGE);
                ranges.push(Range {
                    url: url.clone(),
                    start: s.offset + off,
                    len,
                    pos: pos + off as usize,
                    whole_file: s.offset + off == 0 && len == f.length,
                });
                off += len;
            }
        }
        pos += s.len as usize;
    }
    Fetch {
        seed: base.to_owned(),
        piece,
        size: info.piece_size(piece as usize) as usize,
        ranges,
    }
}

/// Whether a piece is within the web-seed fetch bounds.
pub(crate) fn can_fetch(info: &Info, piece: u32) -> bool {
    piece < info.num_pieces() as u32 && info.piece_size(piece as usize) <= MAX_PIECE
}

struct Assembly {
    buf: Vec<u8>,
    left: usize,
    error: Option<String>,
}

fn check(r: &Range, resp: &ClientResponse) -> Result<(), String> {
    match resp.status {
        206 if resp.body.len() as u64 == r.len => Ok(()),
        200 if r.whole_file && resp.body.len() as u64 == r.len => Ok(()),
        206 | 200 => Err(format!(
            "{}: got {} bytes for a range of {}",
            r.url,
            resp.body.len(),
            r.len
        )),
        s => Err(format!("{}: HTTP {s}", r.url)),
    }
}

fn finish_range(
    asm: &Arc<Mutex<Assembly>>,
    weak: &Weak<TorrentShared>,
    seed: &str,
    piece: u32,
    r: &Range,
    outcome: Result<ClientResponse, String>,
) {
    let done = {
        let mut a = asm.lock().unwrap_or_else(|p| p.into_inner());
        match outcome {
            Ok(resp) => {
                if a.error.is_none() {
                    a.buf[r.pos..r.pos + r.len as usize].copy_from_slice(&resp.body);
                }
            }
            Err(e) => {
                a.error.get_or_insert(e);
            }
        }
        a.left -= 1;
        (a.left == 0).then(|| match a.error.take() {
            Some(e) => Err(e),
            None => Ok(std::mem::take(&mut a.buf)),
        })
    };
    if let (Some(result), Some(t)) = (done, weak.upgrade()) {
        t.with(|st, cx| st.web_seed_done(seed, piece, result, cx));
    }
}

#[allow(clippy::too_many_arguments)]
fn fetch_range(
    client: Arc<ClientInner>,
    asm: Arc<Mutex<Assembly>>,
    weak: Weak<TorrentShared>,
    seed: String,
    piece: u32,
    r: Range,
    url: String,
    origin: Origin,
    deadline: Instant,
    hops: usize,
) {
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        finish_range(
            &asm,
            &weak,
            &seed,
            piece,
            &r,
            Err(format!("{}: request timed out", r.url)),
        );
        return;
    };
    let host = origin.host.clone();
    let port = origin.port;
    akio::dns::resolve(&host, port, move |resolved| {
        let addrs = match resolved {
            Ok(a) if !a.is_empty() => a,
            Ok(_) => {
                finish_range(
                    &asm,
                    &weak,
                    &seed,
                    piece,
                    &r,
                    Err(format!("{url}: host resolved to no addresses")),
                );
                return;
            }
            Err(e) => {
                finish_range(&asm, &weak, &seed, piece, &r, Err(format!("{url}: {e}")));
                return;
            }
        };
        if !addrs.iter().all(|a| client.gate.allows_dial(a)) {
            finish_range(
                &asm,
                &weak,
                &seed,
                piece,
                &r,
                Err(format!("{url}: web-seed host is not allowed")),
            );
            return;
        }
        let req = ClientRequest::get(&url)
            .header(
                "Range",
                &format!("bytes={}-{}", r.start, r.start + r.len - 1),
            )
            .header(
                "User-Agent",
                concat!("akio-bittorrent/", env!("CARGO_PKG_VERSION")),
            )
            .timeout(rem);
        let client_next = client.clone();
        client.http.request(req, move |res| match res {
            Ok(resp) if matches!(resp.status, 301 | 302 | 303 | 307 | 308) => {
                let Some(loc) = resp.headers.get("location") else {
                    finish_range(
                        &asm,
                        &weak,
                        &seed,
                        piece,
                        &r,
                        Err(format!("{url}: HTTP {}", resp.status)),
                    );
                    return;
                };
                if hops >= MAX_REDIRECTS {
                    finish_range(
                        &asm,
                        &weak,
                        &seed,
                        piece,
                        &r,
                        Err(format!("{url}: too many redirects")),
                    );
                    return;
                }
                match check_same_origin_redirect(&origin, &url, loc) {
                    Ok(next_url) => {
                        fetch_range(
                            client_next,
                            asm,
                            weak,
                            seed,
                            piece,
                            r,
                            next_url,
                            origin,
                            deadline,
                            hops + 1,
                        );
                    }
                    Err(e) => finish_range(&asm, &weak, &seed, piece, &r, Err(e)),
                }
            }
            Ok(resp) => {
                let outcome = check(&r, &resp).map(|()| resp);
                finish_range(&asm, &weak, &seed, piece, &r, outcome);
            }
            Err(e) => finish_range(&asm, &weak, &seed, piece, &r, Err(format!("{url}: {e}"))),
        });
    });
}

/// Starts `f`; the outcome reaches the torrent's `web_seed_done`.
pub(crate) fn start(client: &Arc<ClientInner>, t: &Arc<TorrentShared>, f: Fetch) {
    let weak: Weak<TorrentShared> = Arc::downgrade(t);
    if f.ranges.is_empty() {
        // Padding only (cannot happen with valid layouts): zeros.
        t.with(|st, cx| st.web_seed_done(&f.seed, f.piece, Ok(vec![0; f.size]), cx));
        return;
    }
    let asm = Arc::new(Mutex::new(Assembly {
        buf: vec![0; f.size],
        left: f.ranges.len(),
        error: None,
    }));
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    for r in f.ranges.clone() {
        let Some(origin) = parse_origin(&r.url) else {
            finish_range(
                &asm,
                &weak,
                &f.seed,
                f.piece,
                &r,
                Err(format!("{}: invalid web-seed url", r.url)),
            );
            continue;
        };
        let url = r.url.clone();
        fetch_range(
            client.clone(),
            asm.clone(),
            weak.clone(),
            f.seed.clone(),
            f.piece,
            r,
            url,
            origin,
            deadline,
            0,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bencode::{self, Value};
    use crate::metainfo::{Builder, TorrentVersion};

    #[test]
    fn urls_and_ranges() {
        let single = Builder::new("a b.bin")
            .piece_length(16384)
            .build_bytes(&vec![1; 40000])
            .unwrap();
        assert_eq!(
            file_url("http://h/x.bin", &single.info, 0),
            "http://h/x.bin"
        );
        assert_eq!(
            file_url("http://h/d/", &single.info, 0),
            "http://h/d/a%20b.bin"
        );
        let files = vec![
            (vec!["d".to_owned(), "x".to_owned()], vec![1u8; 20000]),
            (vec!["y".to_owned()], vec![2u8; 5]),
        ];
        let multi = Builder::new("t")
            .piece_length(16384)
            .version(TorrentVersion::Hybrid)
            .build_files(&files)
            .unwrap();
        assert_eq!(file_url("http://h/s", &multi.info, 0), "http://h/s/t/d/x");
        // Piece 1: the end of x (3616 bytes) then padding; piece 2: y.
        let p1 = plan("http://h/s/", &multi.info, 1);
        assert_eq!(p1.ranges.len(), 1);
        assert_eq!(
            (p1.ranges[0].start, p1.ranges[0].len, p1.ranges[0].pos),
            (16384, 3616, 0)
        );
        let p2 = plan("http://h/s/", &multi.info, 2);
        assert_eq!(p2.ranges[0].url, "http://h/s/t/y");
        assert!(p2.ranges[0].whole_file);
    }

    #[test]
    fn oversized_piece_is_not_fetched_from_web_seed() {
        let info = |piece_length: u32, length: u32| {
            let v = Value::dict()
                .with("name", "big.bin")
                .with("piece length", i64::from(piece_length))
                .with("length", i64::from(length))
                .with("pieces", vec![0u8; 20]);
            Info::parse(&bencode::encode(&v)).unwrap()
        };
        assert!(!can_fetch(&info(MAX_PIECE * 2, MAX_PIECE * 2), 0));

        let small = Builder::new("small.bin")
            .piece_length(MAX_PIECE)
            .build_bytes(&[1])
            .unwrap();
        assert!(can_fetch(&small.info, 0));
        assert!(can_fetch(&info(MAX_PIECE, MAX_PIECE), 0));
    }

    #[test]
    fn redirects_must_stay_same_origin() {
        let origin = parse_origin("http://seed.example.com:8080/files/a.bin").unwrap();
        assert_eq!(
            check_same_origin_redirect(
                &origin,
                "http://seed.example.com:8080/files/a.bin",
                "/mirror/a.bin"
            )
            .unwrap(),
            "http://seed.example.com:8080/mirror/a.bin"
        );
        assert_eq!(
            check_same_origin_redirect(
                &origin,
                "http://seed.example.com:8080/files/a.bin",
                "b.bin"
            )
            .unwrap(),
            "http://seed.example.com:8080/files/b.bin"
        );
        assert_eq!(
            check_same_origin_redirect(
                &origin,
                "http://seed.example.com:8080/files/a.bin",
                "http://SEED.EXAMPLE.COM:8080/other"
            )
            .unwrap(),
            "http://SEED.EXAMPLE.COM:8080/other"
        );
        // Different host, different port, scheme change or protocol-relative other host are refused.
        assert!(
            check_same_origin_redirect(
                &origin,
                "http://seed.example.com:8080/files/a.bin",
                "http://127.0.0.1:8080/admin"
            )
            .is_err()
        );
        assert!(
            check_same_origin_redirect(
                &origin,
                "http://seed.example.com:8080/files/a.bin",
                "http://seed.example.com:9090/files/a.bin"
            )
            .is_err()
        );
        assert!(
            check_same_origin_redirect(
                &origin,
                "http://seed.example.com:8080/files/a.bin",
                "//169.254.169.254/latest/meta-data/"
            )
            .is_err()
        );
        assert!(
            check_same_origin_redirect(
                &origin,
                "http://seed.example.com:8080/files/a.bin",
                "https://seed.example.com:8080/files/a.bin"
            )
            .is_err()
        );
    }
}
