//! Differential test of `akio_ws::http1` against httparse, the crate it replaced (ADR-225): random
//! and edge-case request and response heads, whole and cut short.

use akio_ws::http1::{self, Header, Resume, Status};

/// A small deterministic generator (xorshift64*), so failures reproduce.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
    fn chance(&mut self, per_mille: usize) -> bool {
        self.below(1000) < per_mille
    }
}

const TCHAR: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~";

/// A byte that is usually in `class` and sometimes anything at all.
fn byte(r: &mut Rng, class: &[u8], wild: usize) -> u8 {
    if r.chance(wild) {
        r.below(256) as u8
    } else {
        *r.pick(class)
    }
}

fn run(r: &mut Rng, class: &[u8], min: usize, max: usize, wild: usize) -> Vec<u8> {
    let n = min + r.below(max - min + 1);
    (0..n).map(|_| byte(r, class, wild)).collect()
}

fn eol(r: &mut Rng) -> &'static [u8] {
    r.pick::<&[u8]>(&[&b"\r\n"[..], b"\r\n", b"\r\n", b"\n", b"\r"])
}

fn fields(r: &mut Rng, out: &mut Vec<u8>, wild: usize) {
    let mut value_class: Vec<u8> = (0x21..=0x7e).collect();
    value_class.extend_from_slice(b"  \t\x80\xc3\xa9\xff");
    for _ in 0..r.below(13) {
        out.extend(run(r, TCHAR, 1, 20, wild / 4));
        if r.chance(wild / 4) {
            out.push(b' ');
        }
        out.push(b':');
        out.extend(run(r, b" \t", 0, 2, 0));
        out.extend(run(r, &value_class, 0, 90, wild / 4));
        out.extend_from_slice(eol(r));
    }
    out.extend_from_slice(eol(r));
}

fn request(r: &mut Rng, wild: usize) -> Vec<u8> {
    let mut b = Vec::new();
    if r.chance(30) {
        b.extend_from_slice(b"\r\n");
    }
    b.extend(run(r, TCHAR, 1, 8, wild / 8));
    b.push(b' ');
    let target: Vec<u8> = (0x21..=0x7e).collect();
    b.extend(run(r, &target, 1, 80, wild / 8));
    b.push(b' ');
    b.extend_from_slice(r.pick::<&[u8]>(&[
        &b"HTTP/1.1"[..],
        b"HTTP/1.1",
        b"HTTP/1.0",
        b"HTTP/2.0",
        b"HTTP/1.x",
    ]));
    b.extend_from_slice(eol(r));
    fields(r, &mut b, wild);
    b
}

fn response(r: &mut Rng, wild: usize) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(r.pick::<&[u8]>(&[
        &b"HTTP/1.1"[..],
        b"HTTP/1.1",
        b"HTTP/1.0",
        b"HTTP/2.0",
    ]));
    b.push(b' ');
    b.extend(run(r, b"0123456789", 3, 3, wild / 8));
    if r.chance(900) {
        b.push(b' ');
        let reason: Vec<u8> = (0x20..=0x7e).collect();
        b.extend(run(r, &reason, 0, 20, wild / 8));
    }
    b.extend_from_slice(eol(r));
    fields(r, &mut b, wild);
    b
}

/// What a parser made of a head: `Ok(None)` partial, `Ok(Some(..))` complete, `Err(())` invalid.
type Outcome = Result<Option<(String, usize, Vec<(String, Vec<u8>)>)>, ()>;
type Parse = fn(&[u8]) -> Outcome;

fn ours_req(b: &[u8]) -> Outcome {
    let mut h = [Header::EMPTY; 32];
    match http1::parse_request(b, &mut h, &mut Resume::default()) {
        Ok(Status::Complete(q)) => Ok(Some((
            format!("{} {} 1.{}", q.method, q.target, q.minor),
            q.len,
            q.headers
                .iter()
                .map(|h| (h.name.to_owned(), h.value.to_vec()))
                .collect(),
        ))),
        Ok(Status::Partial) => Ok(None),
        Err(_) => Err(()),
    }
}

fn theirs_req(b: &[u8]) -> Outcome {
    let mut h = [httparse::EMPTY_HEADER; 32];
    let mut q = httparse::Request::new(&mut h);
    match q.parse(b) {
        Ok(httparse::Status::Complete(len)) => Ok(Some((
            format!(
                "{} {} 1.{}",
                q.method.unwrap(),
                q.path.unwrap(),
                q.version.unwrap()
            ),
            len,
            q.headers
                .iter()
                .map(|h| (h.name.to_owned(), h.value.to_vec()))
                .collect(),
        ))),
        Ok(httparse::Status::Partial) => Ok(None),
        Err(_) => Err(()),
    }
}

fn ours_resp(b: &[u8]) -> Outcome {
    let mut h = [Header::EMPTY; 32];
    match http1::parse_response(b, &mut h, &mut Resume::default()) {
        Ok(Status::Complete(q)) => Ok(Some((
            format!("1.{} {} {}", q.minor, q.code, q.reason),
            q.len,
            q.headers
                .iter()
                .map(|h| (h.name.to_owned(), h.value.to_vec()))
                .collect(),
        ))),
        Ok(Status::Partial) => Ok(None),
        Err(_) => Err(()),
    }
}

fn theirs_resp(b: &[u8]) -> Outcome {
    let mut h = [httparse::EMPTY_HEADER; 32];
    let mut q = httparse::Response::new(&mut h);
    match q.parse(b) {
        Ok(httparse::Status::Complete(len)) => Ok(Some((
            format!(
                "1.{} {} {}",
                q.version.unwrap(),
                q.code.unwrap(),
                q.reason.unwrap()
            ),
            len,
            q.headers
                .iter()
                .map(|h| (h.name.to_owned(), h.value.to_vec()))
                .collect(),
        ))),
        Ok(httparse::Status::Partial) => Ok(None),
        Err(_) => Err(()),
    }
}

fn kind(o: &Outcome) -> &'static str {
    match o {
        Ok(None) => "partial",
        Ok(Some(_)) => "complete",
        Err(()) => "error",
    }
}

/// 200,000 random heads (half requests, half responses; a third clean, the rest with stray
/// bytes; one in five cut short): every head both parsers finish gives the same start line,
/// fields and length, and they never disagree about a whole head. The one allowed difference is
/// when an invalid head cut short is refused: akio refuses a byte outside the request target's
/// class at once where httparse waits for more, and waits for the rest of `HTTP/x.y` where
/// httparse refuses `HTTP/2` at once (both refuse the whole head).
#[test]
fn random_heads() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut complete, mut early) = (0usize, 0usize);
    for n in 0..200_000 {
        let wild = [0, 5, 30][n % 3];
        let (b, ours, theirs): (Vec<u8>, Parse, Parse) = if n % 2 == 0 {
            (request(&mut r, wild), ours_req, theirs_req)
        } else {
            (response(&mut r, wild), ours_resp, theirs_resp)
        };
        let cut = if r.chance(200) {
            r.below(b.len() + 1)
        } else {
            b.len()
        };
        let head = &b[..cut];
        let (a, t) = (ours(head), theirs(head));
        if matches!(a, Ok(Some(_))) {
            complete += 1;
        }
        if a == t {
            continue;
        }
        let shown = String::from_utf8_lossy(head);
        assert!(
            cut < b.len() && matches!((&a, &t), (Ok(None), Err(())) | (Err(()), Ok(None))),
            "#{n}: akio {} vs httparse {} on {shown:?}\n{a:?}\n{t:?}",
            kind(&a),
            kind(&t)
        );
        // The rest of the head settles it: both refuse it whole.
        assert!(ours(&b).is_err() && theirs(&b).is_err(), "#{n}: {shown:?}");
        early += 1;
    }
    assert!(complete > 10_000, "{complete} complete heads compared");
    assert!(early < 1_000, "{early} early refusals");
}

/// Edge cases of RFC 9112 one by one: both parsers agree.
#[test]
fn edge_cases() {
    let reqs: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\n\n",
        b"\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.0\r\nHost: a\r\n\r\n",
        b"GET  / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1 \r\n\r\n",
        b"GET /\x7f HTTP/1.1\r\n\r\n",
        b"GET /\x80 HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\rX\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
        b"GET / HTTP/1.1\r\n Host: a\r\n\r\n",
        b"GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n",
        b"GET / HTTP/1.1\r\nA:\tb \t\r\n\r\n",
        b"GET / HTTP/1.1\r\nA:\r\n\r\n",
        b"GET / HTTP/1.1\r\nA: b\x7fc\r\n\r\n",
        b"GET / HTTP/1.1\r\nA: b\x01c\r\n\r\n",
        b"GET / HTTP/1.1\r\nA: caf\xc3\xa9 \xff\r\n\r\n",
        b"GET / HTTP/1.1\r\nA: b\rc\r\n\r\n",
        b"GET / HTTP/1.1\r\n:b\r\n\r\n",
        b"GET / HTTP/1.1\r\nA\x01: b\r\n\r\n",
        b"GET / HTTP/1.2\r\n\r\n",
        b"GET / HTTP/2.0\r\n\r\n",
        b"G@T / HTTP/1.1\r\n\r\n",
        b"GET /a?b=c&d=%20#f HTTP/1.1\r\nX-Long: 0123456789012345678901234567890123456789012345678901234567890123456789\r\n\r\n",
    ];
    for b in reqs {
        assert_eq!(
            ours_req(b),
            theirs_req(b),
            "{:?}",
            String::from_utf8_lossy(b)
        );
        for cut in 0..b.len() {
            let (a, t) = (ours_req(&b[..cut]), theirs_req(&b[..cut]));
            assert!(
                a == t || matches!((&a, &t), (Ok(None), Err(())) | (Err(()), Ok(None))),
                "{:?}",
                String::from_utf8_lossy(&b[..cut])
            );
        }
    }
    let resps: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 200\r\n\r\n",
        b"HTTP/1.1 200 \r\n\r\n",
        b"HTTP/1.1 404 Not Found\r\nA: b\r\n\r\n",
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.0 200 OK\nA: b\n\n",
        b"HTTP/1.1 200 \x80\r\n\r\n",
    ];
    for b in resps {
        assert_eq!(
            ours_resp(b),
            theirs_resp(b),
            "{:?}",
            String::from_utf8_lossy(b)
        );
    }
}
