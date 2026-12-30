//! Sans-io request parsing: the head (via `akio_ws::http1`) and chunked bodies.

use akio_ws::http1::{self, Header, Resume};

use crate::message::{Headers, Method, Request, Version};

/// A parsed request head: this thread's spare request ([`crate::context::h1_request`]) with
/// its method, target (in origin form, `/a?b`; `*` for `OPTIONS`; a `CONNECT`'s authority: one
/// in absolute form is given by its path and query, see [`absolute_form`], and kept as sent in
/// `absolute`), version and fields filled in. The rest is the server's to fill.
pub(crate) type Head = Box<Request>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParseError {
    /// Malformed request (400).
    Bad,
    /// More header fields than allowed (431).
    TooManyHeaders,
    /// HTTP version other than 1.0/1.1 (505).
    Version,
}

/// Parses a head from `buf`. `Ok(None)`: incomplete. `Ok(Some((head, n)))`: `n` bytes consumed.
/// `resume` carries the progress over calls on the same growing buffer (see [`Resume`]).
///
/// Not inlined: its field storage (1 KiB) stays out of the caller's frame, so the handler the
/// caller runs next reuses that stack instead of going deeper (M13-T17).
#[inline(never)]
pub(crate) fn parse_head(
    buf: &[u8],
    resume: &mut Resume,
) -> Result<Option<(Head, usize)>, ParseError> {
    // Most heads have a handful of fields: try with room for 32 (filling the storage costs per
    // request), and only parse again with room for the limit when that is not enough. A failed
    // parse resets `resume`, so the second one starts from scratch. Once a head arriving in
    // pieces has shown more fields than 32, its next pieces go to the second parse at once:
    // the progress `resume` carries is that parse's, and checked against 32 it would refuse
    // with 431 and parse from scratch on every piece, or (before `fields` compared with `>=`)
    // never stop at the limit and answer 400 for a malformed line after it, where the head in
    // one piece is answered 431.
    const FEW_HEADERS: usize = 32;
    if resume.fields() < FEW_HEADERS {
        let mut few = [Header::EMPTY; FEW_HEADERS];
        match http1::parse_request_text(buf, &mut few, resume) {
            Ok(http1::Status::Complete((r, text))) => return head(buf, text, r),
            Ok(http1::Status::Partial) => return Ok(None),
            Err(http1::Error::TooManyHeaders) => {}
            Err(e) => return Err(parse_error(e)),
        }
    }
    parse_many(buf, resume)
}

/// [`parse_head`] with room for the limit of fields: out of line, so that its storage (3.2 KiB)
/// is not in the stack frame of every head's parse (M13-T16).
#[cold]
#[inline(never)]
fn parse_many(buf: &[u8], resume: &mut Resume) -> Result<Option<(Head, usize)>, ParseError> {
    const MAX_HEADERS: usize = 100;
    let mut storage = [Header::EMPTY; MAX_HEADERS];
    match http1::parse_request_text(buf, &mut storage, resume) {
        Ok(http1::Status::Complete((r, text))) => head(buf, text, r),
        Ok(http1::Status::Partial) => Ok(None),
        Err(e) => Err(parse_error(e)),
    }
}

#[cold]
#[inline(never)]
fn parse_error(e: http1::Error) -> ParseError {
    match e {
        http1::Error::TooManyHeaders => ParseError::TooManyHeaders,
        http1::Error::Version => ParseError::Version,
        _ => ParseError::Bad,
    }
}

/// `text`: the head as text, which the parser gives when it is UTF-8.
fn head(
    buf: &[u8],
    text: Option<&str>,
    req: http1::Request<'_, '_>,
) -> Result<Option<(Head, usize)>, ParseError> {
    // Header values must be text we can hand out as `&str`. The method, target and names are
    // ASCII, so the head is UTF-8 exactly when every value is: the parser's one check of the
    // whole head says (a check per value cost ~3% of pipelined throughput), and the values are
    // sliced from it.
    let text = text.ok_or(ParseError::Bad)?;
    // Written where it stays (ADR-242): the request moves on as a pointer.
    let mut r = crate::context::h1_request();
    r.version = if req.minor == 0 {
        Version::Http10
    } else {
        Version::Http11
    };
    let bytes = req
        .headers
        .iter()
        .map(|h| h.name.len() + h.value.len())
        .sum();
    r.headers.reserve(req.headers.len(), bytes);
    for h in req.headers {
        let at = h.value.as_ptr().addr() - buf.as_ptr().addr();
        let v = text.get(at..at + h.value.len()).ok_or(ParseError::Bad)?;
        r.headers.append(h.name, v);
    }
    r.method = Method::parse(req.method);
    r.absolute = target(&r.method, req.target, &mut r.target)?;
    Ok(Some((r, req.len)))
}

/// The request's target and, for one in absolute form, the target as sent (RFC 9112 §3.2): a
/// target in origin form (`/a?b`) is taken as it is, as is `*` for `OPTIONS` and any target of
/// a `CONNECT` (authority form, which the service checks). One in absolute form
/// (`http://a.example/b?c`) is taken as an origin server takes it (§3.2.2): by its path and query
/// (`/b?c`, `/` for an empty path), its authority becoming the request's `Host` (see
/// `Session::on_head`). Any other target, authority form included, is refused (400): routed by
/// a target that is not a path, a request would miss the routes of the path a proxy forwards it
/// to (akit A200).
///
/// The target in origin form is written into `out` (empty); the one sent, when it was in
/// absolute form, is returned.
fn target(method: &Method, target: &str, out: &mut String) -> Result<Option<Box<str>>, ParseError> {
    if target.starts_with('/')
        || *method == Method::Connect
        || (target == "*" && *method == Method::Options)
    {
        out.push_str(target);
        return Ok(None);
    }
    absolute_target(target, out)
}

/// [`target`] in absolute form, or refused.
#[cold]
#[inline(never)]
fn absolute_target(target: &str, out: &mut String) -> Result<Option<Box<str>>, ParseError> {
    let Some((_, rest)) = absolute_form(target) else {
        return Err(ParseError::Bad);
    };
    if !rest.starts_with('/') {
        out.push('/');
    }
    out.push_str(rest);
    Ok(Some(target.into()))
}

/// The host and the rest of a request target in absolute form, `scheme "://" authority
/// path-abempty [ "?" query ]` (RFC 9112 §3.2.2, RFC 3986 §3): the host is the authority without
/// its user information (`a.example:8080` of `http://u@a.example:8080/b`), the rest what follows
/// the authority (`/b?c`, `?c` or empty). `None` when `target` is not in absolute form, or its
/// host is empty (RFC 9110 §4.2.1) or has a byte RFC 3986 does not allow in a host and port.
pub(crate) fn absolute_form(target: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = target.split_once("://")?;
    let mut b = scheme.bytes();
    if !b.next()?.is_ascii_alphabetic()
        || !b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    // reg-name / IP-literal / IPv4address, then `:` port: unreserved, pct-encoded, sub-delims,
    // `:`, `[` and `]`.
    let host_byte = |c: u8| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'%'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'['
                    | b']'
            )
    };
    if host.is_empty() || !host.bytes().all(host_byte) || host.starts_with(':') {
        return None;
    }
    Some((host, rest))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChunkError {
    /// Malformed chunk framing.
    Bad,
    /// The decoded body would exceed the limit.
    TooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    /// Reading the hex size.
    Size,
    /// Skipping a chunk extension up to the line end.
    Ext,
    /// Expecting LF after the size line's CR.
    SizeLf,
    /// Chunk data, this many bytes left.
    Data(u64),
    /// Expecting CR after data.
    DataCr,
    /// Expecting LF after data.
    DataLf,
    /// After the zero chunk: trailer lines until an empty line.
    Trailer,
    Done,
}

/// Incremental decoder for `Transfer-Encoding: chunked` bodies.
#[derive(Debug)]
pub(crate) struct ChunkDecoder {
    st: St,
    size: u64,
    digits: u8,
    /// Bytes of the current chunk extension.
    ext: u16,
    trailer: Vec<u8>,
    /// The trailer section's last byte was CR, awaiting LF.
    trailer_cr: bool,
    /// Bytes in the trailer line being read (0 at the start of a line).
    trailer_line: usize,
    /// Tiny chunks (`0 < size < TINY_CHUNK_BYTES`) seen in this body.
    tiny_chunks: u32,
    /// Non-zero chunks seen in this body.
    chunks: usize,
    /// Maximum non-zero chunks allowed (0 = unlimited).
    max_chunks: usize,
}

const MAX_TRAILER_BYTES: usize = 8 << 10;
/// The longest chunk extension taken (`;name=value` after a chunk size).
const MAX_CHUNK_EXT_BYTES: u16 = 4 << 10;
/// Chunks strictly smaller than this count toward [`MAX_TINY_CHUNKS`].
const TINY_CHUNK_BYTES: u64 = 64;
/// Most tiny chunks accepted in one chunked body before rejecting a tiny-chunk flood.
const MAX_TINY_CHUNKS: u32 = 1024;

/// Whether `s` is a token (RFC 9110 §5.6.2): a method or a field name, safe to write into a
/// request line or head.
pub(crate) fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A `Content-Length` value (RFC 9110 §8.6: `1*DIGIT`): digits only, no sign, space or other
/// byte (`+5` or `5 ` would parse as 5 in Rust, which a front end may frame differently: a
/// request smuggling desync). `None` for anything else, or past `u64`.
pub(crate) fn content_length(v: &str) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

impl ChunkDecoder {
    pub(crate) fn new() -> ChunkDecoder {
        ChunkDecoder::with_max_chunks(0)
    }

    pub(crate) fn with_max_chunks(max_chunks: usize) -> ChunkDecoder {
        ChunkDecoder {
            st: St::Size,
            size: 0,
            digits: 0,
            ext: 0,
            trailer: Vec::new(),
            trailer_cr: false,
            trailer_line: 0,
            tiny_chunks: 0,
            chunks: 0,
            max_chunks,
        }
    }

    pub(crate) fn is_done(&self) -> bool {
        self.st == St::Done
    }

    /// Trailer fields received after the last chunk.
    pub(crate) fn trailers(&self) -> Headers {
        let mut h = Headers::new();
        let mut storage = [Header::EMPTY; 32];
        if let Ok(http1::Status::Complete((_, parsed))) =
            http1::parse_fields(&self.trailer, &mut storage)
        {
            for t in parsed {
                if let Ok(v) = std::str::from_utf8(t.value) {
                    h.append(t.name, v);
                }
            }
        }
        h
    }

    /// Consumes bytes from `input`, appending decoded data to `out` (which may grow to
    /// `max_total` bytes). Returns how many bytes were used; the decoder is [`done`](Self::is_done)
    /// once the terminating empty line has been seen, even if `input` has more (the next request).
    pub(crate) fn feed(
        &mut self,
        input: &[u8],
        out: &mut Vec<u8>,
        max_total: usize,
    ) -> Result<usize, ChunkError> {
        let mut i = 0;
        while i < input.len() && self.st != St::Done {
            let b = input[i];
            match self.st {
                St::Size => {
                    if let Some(d) = (b as char).to_digit(16) {
                        self.digits += 1;
                        if self.digits > 15 {
                            return Err(ChunkError::Bad);
                        }
                        self.size = self.size * 16 + u64::from(d);
                        i += 1;
                    } else if self.digits == 0 {
                        return Err(ChunkError::Bad);
                    } else if b == b';' || b == b' ' || b == b'\t' {
                        self.st = St::Ext;
                        self.ext = 0;
                        i += 1;
                    } else if b == b'\r' {
                        self.st = St::SizeLf;
                        i += 1;
                    } else {
                        return Err(ChunkError::Bad);
                    }
                }
                St::Ext => {
                    // Ignored, but bounded, and only bytes a chunk extension may hold (tokens,
                    // `=`, quoted strings, whitespace, obs-text): a bare LF or another control
                    // byte would let a front end end the line elsewhere.
                    if b == b'\r' {
                        self.st = St::SizeLf;
                    } else if (b < 0x20 && b != b'\t') || b == 0x7f {
                        return Err(ChunkError::Bad);
                    } else {
                        self.ext += 1;
                        if self.ext > MAX_CHUNK_EXT_BYTES {
                            return Err(ChunkError::Bad);
                        }
                    }
                    i += 1;
                }
                St::SizeLf => {
                    if b != b'\n' {
                        return Err(ChunkError::Bad);
                    }
                    i += 1;
                    self.digits = 0;
                    if self.size == 0 {
                        self.st = St::Trailer;
                    } else {
                        self.chunks = self.chunks.saturating_add(1);
                        if self.max_chunks > 0 && self.chunks > self.max_chunks {
                            return Err(ChunkError::TooLarge);
                        }
                        if self.size < TINY_CHUNK_BYTES {
                            self.tiny_chunks = self.tiny_chunks.saturating_add(1);
                            if self.tiny_chunks > MAX_TINY_CHUNKS {
                                return Err(ChunkError::Bad);
                            }
                        }
                        self.st = St::Data(self.size);
                    }
                    self.size = 0;
                }
                St::Data(left) => {
                    let n = (input.len() - i).min(left as usize);
                    if out.len() + n > max_total {
                        return Err(ChunkError::TooLarge);
                    }
                    out.extend_from_slice(&input[i..i + n]);
                    i += n;
                    let left = left - n as u64;
                    self.st = if left == 0 {
                        St::DataCr
                    } else {
                        St::Data(left)
                    };
                }
                St::DataCr => {
                    if b != b'\r' {
                        return Err(ChunkError::Bad);
                    }
                    self.st = St::DataLf;
                    i += 1;
                }
                St::DataLf => {
                    if b != b'\n' {
                        return Err(ChunkError::Bad);
                    }
                    self.st = St::Size;
                    i += 1;
                }
                St::Trailer => {
                    // Field-line framing as strict as St::Ext: CRLF only, no bare CR or LF,
                    // no control bytes except HTAB inside a line.
                    if self.trailer_cr {
                        if b != b'\n' {
                            return Err(ChunkError::Bad);
                        }
                        self.trailer_cr = false;
                        self.trailer.push(b);
                        let empty = self.trailer_line == 0;
                        self.trailer_line = 0;
                        if empty {
                            if self.trailer == b"\r\n" {
                                self.trailer.clear();
                            }
                            self.st = St::Done;
                        }
                    } else if b == b'\r' {
                        self.trailer_cr = true;
                        self.trailer.push(b);
                    } else {
                        if b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f {
                            return Err(ChunkError::Bad);
                        }
                        self.trailer_line += 1;
                        self.trailer.push(b);
                    }
                    i += 1;
                    if self.trailer.len() > MAX_TRAILER_BYTES {
                        return Err(ChunkError::Bad);
                    }
                }
                St::Done => unreachable!(),
            }
        }
        Ok(i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_all(wire: &[u8], split: usize) -> (Vec<u8>, Headers, usize) {
        let mut d = ChunkDecoder::new();
        let mut out = Vec::new();
        let mut used = 0;
        // Feed in pieces of `split` bytes to prove the decoder is incremental.
        for piece in wire.chunks(split.max(1)) {
            used += d.feed(piece, &mut out, 1 << 20).unwrap();
            if d.is_done() {
                break;
            }
        }
        assert!(d.is_done());
        (out, d.trailers(), used)
    }

    #[test]
    fn decodes_chunks_extensions_and_trailers_at_any_split() {
        let wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 42\r\nX-B: b\r\n\r\nGET /next";
        let body_end = wire.len() - b"GET /next".len();
        for split in 1..=wire.len() {
            let (out, trailers, used) = decode_all(wire, split);
            assert_eq!(out, b"hello world", "split {split}");
            assert_eq!(trailers.get("x-sum"), Some("42"));
            assert_eq!(trailers.get("x-b"), Some("b"));
            // Never reads into the next pipelined request.
            assert!(used <= body_end + (split - 1), "split {split} used {used}");
            if split >= wire.len() {
                assert_eq!(used, body_end);
            }
        }
    }

    #[test]
    fn no_trailers_ends_at_the_empty_line() {
        let (out, trailers, used) = decode_all(b"3\r\nabc\r\n0\r\n\r\nrest", 64);
        assert_eq!(out, b"abc");
        assert!(trailers.is_empty());
        assert_eq!(used, 13);
    }

    #[test]
    fn rejects_bad_framing_and_oversize() {
        let mut out = Vec::new();
        assert_eq!(
            ChunkDecoder::new().feed(b"zz\r\n", &mut out, 100),
            Err(ChunkError::Bad)
        );
        assert_eq!(
            ChunkDecoder::new().feed(b"3\r\nabcX\n", &mut out, 100),
            Err(ChunkError::Bad)
        );
        assert_eq!(
            ChunkDecoder::new().feed(b"10\r\n0123456789abcdef\r\n0\r\n\r\n", &mut Vec::new(), 8),
            Err(ChunkError::TooLarge)
        );
        assert_eq!(
            ChunkDecoder::new().feed(b"fffffffffffffffff\r\n", &mut out, 100),
            Err(ChunkError::Bad),
            "absurd size is refused before it can overflow"
        );
    }

    #[test]
    fn trailer_lines_require_crlf_and_no_controls() {
        for bad in [
            b"0\r\nX: 1\n\nGET /x HTTP/1.1\r\n\r\n".as_slice(),
            b"0\r\nX: 1\rX: 2\r\n\r\n",
            b"0\r\nX: a\x01b\r\n\r\n",
            b"0\r\nX: a\x7fb\r\n\r\n",
            b"0\r\nX: 1\r\n\nGET /x HTTP/1.1\r\n\r\n",
        ] {
            let mut out = Vec::new();
            assert_eq!(
                ChunkDecoder::new().feed(bad, &mut out, 100),
                Err(ChunkError::Bad),
                "{bad:?}"
            );
        }
        let mut d = ChunkDecoder::new();
        let mut out = Vec::new();
        assert_eq!(d.feed(b"0\r\nX: a\tb\r\n\r\nrest", &mut out, 100), Ok(13));
        assert!(d.is_done());
        assert_eq!(d.trailers().get("x"), Some("a\tb"));
    }

    #[test]
    fn content_length_and_tokens_are_strict() {
        assert_eq!(content_length("0"), Some(0));
        assert_eq!(content_length("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "+5",
            "-5",
            " 5",
            "5 ",
            "5,5",
            "0x5",
            "18446744073709551616",
            "５",
        ] {
            assert_eq!(content_length(bad), None, "{bad:?}");
        }
        assert!(is_token("GET") && is_token("X-Custom_1.~") && is_token("PROPFIND"));
        for bad in ["", "GET /", "A:B", "A\r\nB", "\u{e9}", "a\tb", "a(b)"] {
            assert!(!is_token(bad), "{bad:?}");
        }
    }

    fn parse_head_once(b: &[u8]) -> Result<Option<(Head, usize)>, ParseError> {
        parse_head(b, &mut Resume::default())
    }

    #[test]
    fn head_parsing() {
        let wire = b"POST /x?y=1 HTTP/1.1\r\nHost: a\r\nContent-Length:  3 \r\n\r\nabc";
        let (h, n) = parse_head(wire, &mut Resume::default()).unwrap().unwrap();
        assert_eq!(h.method, Method::Post);
        assert_eq!(h.target, "/x?y=1");
        assert_eq!(h.version, Version::Http11);
        assert_eq!(h.headers.get("content-length"), Some("3"));
        assert_eq!(&wire[n..], b"abc");
        assert!(parse_head_once(b"GET / HT").unwrap().is_none());
        assert_eq!(
            parse_head_once(b"GET / HTTP/2.0\r\n\r\n").unwrap_err(),
            ParseError::Version
        );
        assert_eq!(
            parse_head_once(b"GE\x01T / HTTP/1.1\r\n\r\n").unwrap_err(),
            ParseError::Bad
        );
        let mut many = String::from("GET / HTTP/1.1\r\n");
        for i in 0..120 {
            many.push_str(&format!("H{i}: v\r\n"));
        }
        many.push_str("\r\n");
        assert_eq!(
            parse_head_once(many.as_bytes()).unwrap_err(),
            ParseError::TooManyHeaders
        );
    }

    /// The parts of a target in absolute form (ADR-177): its host without user information,
    /// and what follows the authority; `None` for any other form, or an empty or invalid host.
    #[test]
    fn absolute_form_parts() {
        for (target, want) in [
            (
                "http://a.example/admin/x?q",
                Some(("a.example", "/admin/x?q")),
            ),
            ("https://u:p@a:8443?q", Some(("a:8443", "?q"))),
            ("HTTP://A", Some(("A", ""))),
            ("h2c+x.y-z://a", Some(("a", ""))),
            ("http://[::1]:80/", Some(("[::1]:80", "/"))),
            ("http://u@v@a/b", Some(("a", "/b"))),
            ("http:///x", None),
            ("http://u@/x", None),
            ("http://:80/x", None),
            ("http://a\"b/", None),
            ("http://a<b/", None),
            ("http:/a/b", None),
            ("/http://a/b", None),
            ("a:443", None),
            ("*", None),
            ("1http://a/b", None),
            ("ht_tp://a/b", None),
            ("://a/b", None),
        ] {
            assert_eq!(absolute_form(target), want, "{target}");
        }
    }

    /// Targets as RFC 9112 §3.2 asks of an origin server (ADR-177): origin form as sent,
    /// absolute form by its path and query with the target kept, `*` for `OPTIONS` alone, any
    /// target for `CONNECT`, and anything else refused.
    #[test]
    fn request_target_forms() {
        let parse = |line: &str| {
            parse_head_once(format!("{line} HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes())
                .map(|h| h.map(|(h, _)| (h.target, h.absolute.map(String::from))))
        };
        let ok = |t: &str, raw: Option<&str>| Ok(Some((t.to_owned(), raw.map(str::to_owned))));
        assert_eq!(parse("GET /a?b"), ok("/a?b", None));
        assert_eq!(
            parse("GET http://a.example/admin/x?q"),
            ok("/admin/x?q", Some("http://a.example/admin/x?q"))
        );
        assert_eq!(
            parse("GET http://a.example"),
            ok("/", Some("http://a.example"))
        );
        assert_eq!(
            parse("GET http://a.example?q"),
            ok("/?q", Some("http://a.example?q"))
        );
        assert_eq!(parse("OPTIONS *"), ok("*", None));
        assert_eq!(parse("CONNECT a.example:443"), ok("a.example:443", None));
        for bad in [
            "GET *",
            "GET a.example:443",
            "GET admin/x",
            "GET http:///admin/x",
            "GET http:/admin/x",
            "POST mailto:a@b",
        ] {
            assert_eq!(parse(bad), Err(ParseError::Bad), "{bad}");
        }
    }

    /// `head` fed in two pieces split at every offset, and one byte at a time: the outcome
    /// (fields parsed and length, or the error) is the one-shot parse's.
    fn same_in_pieces(head: &[u8]) {
        let summary = |r: Result<Option<(Head, usize)>, ParseError>| {
            r.map(|o| o.map(|(h, n)| (h.headers.len(), n)))
        };
        let once = summary(parse_head_once(head));
        let fed = |cuts: &mut dyn Iterator<Item = usize>| {
            let mut resume = Resume::default();
            for end in cuts {
                let r = summary(parse_head(&head[..end], &mut resume));
                if !matches!(r, Ok(None)) || end == head.len() {
                    return r;
                }
            }
            Ok(None)
        };
        let step = if cfg!(miri) {
            (head.len() / 16).max(1)
        } else {
            1
        };
        for at in (1..head.len()).step_by(step) {
            assert_eq!(
                fed(&mut [at, head.len()].into_iter()),
                once,
                "split at {at}"
            );
        }
        if !cfg!(miri) {
            assert_eq!(fed(&mut (1..=head.len())), once, "one byte at a time");
        }
    }

    /// A head of more fields than the 32 tried first is parsed, or refused past the limit,
    /// alike in one piece and in many: resumed parsing used to carry the count of the larger
    /// attempt into the 32-field one, which then never stopped at a limit and refused a later
    /// malformed line with 400 where the one-shot parse answered 431 (fuzzing, `http1_request`).
    #[test]
    fn heads_with_many_fields_parse_alike_in_pieces() {
        let head = |fields: usize, tail: &str| {
            let mut h = String::from("GET / HTTP/1.1\r\n");
            for i in 0..fields {
                h.push_str(&format!("H{i}: v\r\n"));
            }
            h.push_str(tail);
            h.into_bytes()
        };
        // Under, at and over 32, and up to the limit of 100: complete.
        for n in [31, 32, 33, 40, 99, 100] {
            let h = head(n, "\r\n");
            assert_eq!(parse_head_once(&h).unwrap().unwrap().0.headers.len(), n);
            same_in_pieces(&h);
        }
        // Over 100, whatever follows: 431, never the 400 of a later malformed line.
        for tail in ["\r\n", "H: v\r\n\x01bad\r\n\r\n", "bad\r\n\r\n"] {
            let h = head(101, tail);
            assert_eq!(
                parse_head_once(&h).unwrap_err(),
                ParseError::TooManyHeaders,
                "{tail:?}"
            );
            same_in_pieces(&h);
        }
        // The input fuzzing found (its first byte chose the read sizes), where the corpus is.
        let Ok(found) = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fuzz/corpus/http1_request/88384545389e3f1aa6173eedd6c6557a2ffd47c5"
        )) else {
            return;
        };
        assert_eq!(
            parse_head_once(&found[1..]).unwrap_err(),
            ParseError::TooManyHeaders
        );
        same_in_pieces(&found[1..]);
    }

    #[test]
    fn tiny_chunk_flood_is_rejected() {
        let mut dec = ChunkDecoder::new();
        let mut out = Vec::new();
        let mut flood = Vec::new();
        for _ in 0..=MAX_TINY_CHUNKS {
            flood.extend_from_slice(b"1\r\na\r\n");
        }
        flood.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(dec.feed(&flood, &mut out, 1 << 20), Err(ChunkError::Bad));

        // Normal >=64B chunks are not counted as tiny chunks.
        let mut dec = ChunkDecoder::new();
        let mut out = Vec::new();
        let chunk = format!("40\r\n{}\r\n", "a".repeat(64));
        for _ in 0..1500 {
            dec.feed(chunk.as_bytes(), &mut out, 1 << 20).unwrap();
        }
        dec.feed(b"0\r\n\r\n", &mut out, 1 << 20).unwrap();
        assert!(dec.is_done());
        assert_eq!(out.len(), 1500 * 64);
    }

    #[test]
    fn max_chunks_limit_returns_too_large() {
        let mut dec = ChunkDecoder::with_max_chunks(3);
        let mut out = Vec::new();
        dec.feed(b"1\r\na\r\n1\r\nb\r\n1\r\nc\r\n0\r\n\r\n", &mut out, 1024)
            .unwrap();
        assert!(dec.is_done());
        assert_eq!(out, b"abc");

        let mut dec = ChunkDecoder::with_max_chunks(3);
        let mut out = Vec::new();
        assert_eq!(
            dec.feed(
                b"1\r\na\r\n1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n",
                &mut out,
                1024
            ),
            Err(ChunkError::TooLarge)
        );
    }
}
