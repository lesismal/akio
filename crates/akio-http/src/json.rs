//! JSON output without dependencies (ADR-221): a value writes itself into a `Vec<u8>`.
//!
//! Only writing: akio-http has no JSON parser. The writer aims at response bodies built per
//! request, where a general-purpose serializer spends most of its time on field names and on
//! checking every byte of every string (HttpArena `json-h2c`: 61% of the server's CPU in
//! `serde_json`).
//!
//! * Field names: [`json_key!`](crate::json_key) checks a name when the program is compiled and
//!   prepares its `"name":` there too, so writing it is one copy, never a scan for characters
//!   to escape.
//! * Strings are checked 8 bytes at a time; one without anything to escape is copied whole.
//!   Only `"`, `\` and the control characters below U+0020 are escaped (`\n`, `\t` and the like
//!   where JSON has a short form, `\u00XX` otherwise). Everything else, all of UTF-8 included,
//!   is copied unchanged.
//! * Integers are written four digits at a time, then two, from a table. Floats use the
//!   standard library's shortest round-trip form; NaN and the infinities, which JSON cannot
//!   express, are `null`.
//! * [`object()`] and [`array()`] put the commas in.
//!
//! ```
//! use akio_http::json::{self, ToJson};
//! use akio_http::json_key;
//!
//! struct User<'a> {
//!     id: u64,
//!     name: &'a str,
//!     tags: &'a [&'a str],
//! }
//!
//! impl ToJson for User<'_> {
//!     fn write_json(&self, out: &mut Vec<u8>) {
//!         json::object(out, |o| {
//!             o.field(json_key!("id"), &self.id);
//!             o.field(json_key!("name"), self.name);
//!             o.field(json_key!("tags"), self.tags);
//!         });
//!     }
//! }
//!
//! let u = User { id: 7, name: "Ann \"A\"", tags: &["x", "y"] };
//! assert_eq!(json::to_vec(&u), br#"{"id":7,"name":"Ann \"A\"","tags":["x","y"]}"#);
//! ```
//!
//! [`json_object!`](crate::json_object) writes the `ToJson` impl of a struct whose fields all
//! implement `ToJson`, one field after another under their own names.
//! [`Context::json`](crate::Context::json) sends a value as an `application/json` response.

use std::io::Write as _;

/// An object field name that needs no escaping: no `"`, `\` or character below U+0020.
///
/// [`json_key!`](crate::json_key) makes one from a string literal at compile time, with its
/// `"name":` prepared, and a name that would need escaping does not compile. [`Key::new`] takes
/// any `&'static str` (checked when called, or at compile time in a `const`) and writes the name
/// in pieces. [`Object::entry`] takes names that need escaping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    name: &'static str,
    // `"name":`, or empty when not prepared.
    head: &'static str,
}

const fn check_name(name: &str) {
    let b = name.as_bytes();
    let mut i = 0;
    while i < b.len() {
        assert!(
            b[i] >= 0x20 && b[i] != b'"' && b[i] != b'\\',
            "a json::Key must not need escaping"
        );
        i += 1;
    }
}

impl Key {
    /// A field name. Panics (a compile error in a `const`) if the name contains `"`, `\` or a
    /// character below U+0020.
    pub const fn new(name: &'static str) -> Key {
        check_name(name);
        Key { name, head: "" }
    }

    /// What [`json_key!`](crate::json_key) expands to: `name` and its `"name":`, checked to
    /// match. Not a public API.
    #[doc(hidden)]
    pub const fn __prepared(name: &'static str, head: &'static str) -> Key {
        check_name(name);
        let (n, h) = (name.as_bytes(), head.as_bytes());
        assert!(h.len() == n.len() + 3, "json::Key head mismatch");
        assert!(h[0] == b'"' && h[n.len() + 1] == b'"' && h[n.len() + 2] == b':');
        let mut i = 0;
        while i < n.len() {
            assert!(h[i + 1] == n[i], "json::Key head mismatch");
            i += 1;
        }
        Key { name, head }
    }

    /// The name.
    pub const fn as_str(&self) -> &'static str {
        self.name
    }
}

/// A `&'static` [`json::Key`](crate::json::Key) from a string literal, checked and prepared at
/// compile time: a name containing `"`, `\` or a character below U+0020 does not compile.
///
/// ```
/// use akio_http::{json, json_key};
///
/// let mut out = Vec::new();
/// json::object(&mut out, |o| {
///     o.field(json_key!("id"), &1u8);
///     o.field(json_key!("ok"), &true);
/// });
/// assert_eq!(out, br#"{"id":1,"ok":true}"#);
/// ```
#[macro_export]
macro_rules! json_key {
    ($name:literal) => {{
        const K: $crate::json::Key =
            $crate::json::Key::__prepared($name, ::core::concat!("\"", $name, "\":"));
        &K
    }};
}

/// A value that writes itself as JSON.
pub trait ToJson {
    /// Appends the value's JSON text to `out`.
    fn write_json(&self, out: &mut Vec<u8>);

    /// About how many bytes the JSON text takes: what [`to_vec`] and
    /// [`Context::json`](crate::Context::json) reserve before writing. Only a hint.
    fn size_hint(&self) -> usize {
        16
    }
}

/// The JSON text of `value`, in a buffer of [`ToJson::size_hint`] bytes to start with.
pub fn to_vec<T: ToJson + ?Sized>(value: &T) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.size_hint());
    value.write_json(&mut out);
    out
}

/// Writes an object: `f` adds its fields through [`Object`].
#[inline(always)]
pub fn object(out: &mut Vec<u8>, f: impl FnOnce(&mut Object<'_>)) {
    out.push(b'{');
    let mut o = Object { out, first: true };
    f(&mut o);
    o.out.push(b'}');
}

/// Writes an array: `f` adds its elements through [`Array`].
#[inline(always)]
pub fn array(out: &mut Vec<u8>, f: impl FnOnce(&mut Array<'_>)) {
    out.push(b'[');
    let mut a = Array { out, first: true };
    f(&mut a);
    a.out.push(b']');
}

/// The fields of an object being written ([`object()`]).
#[derive(Debug)]
pub struct Object<'a> {
    out: &'a mut Vec<u8>,
    first: bool,
}

impl Object<'_> {
    /// Adds a field.
    #[inline(always)]
    pub fn field<T: ToJson + ?Sized>(&mut self, key: &Key, value: &T) {
        self.name(key);
        value.write_json(self.out);
    }

    /// Adds a field whose name is only known at run time (a map's key, say): the name is
    /// escaped like any string.
    pub fn entry<T: ToJson + ?Sized>(&mut self, name: &str, value: &T) {
        self.sep();
        write_str(self.out, name);
        self.out.push(b':');
        value.write_json(self.out);
    }

    /// Adds a field and writes its value with `f`, for a value that is not a `ToJson`
    /// (an object or array built in place, a computed number).
    #[inline(always)]
    pub fn field_with(&mut self, key: &Key, f: impl FnOnce(&mut Vec<u8>)) {
        self.name(key);
        f(self.out);
    }

    #[inline(always)]
    fn sep(&mut self) {
        if self.first {
            self.first = false;
        } else {
            self.out.push(b',');
        }
    }

    #[inline(always)]
    fn name(&mut self, key: &Key) {
        self.sep();
        if key.head.is_empty() {
            self.out.push(b'"');
            self.out.extend_from_slice(key.name.as_bytes());
            self.out.extend_from_slice(b"\":");
        } else {
            self.out.extend_from_slice(key.head.as_bytes());
        }
    }
}

/// The elements of an array being written ([`array()`]).
#[derive(Debug)]
pub struct Array<'a> {
    out: &'a mut Vec<u8>,
    first: bool,
}

impl Array<'_> {
    /// Adds an element.
    #[inline(always)]
    pub fn push<T: ToJson + ?Sized>(&mut self, value: &T) {
        self.sep();
        value.write_json(self.out);
    }

    /// Adds an element written by `f`.
    #[inline(always)]
    pub fn push_with(&mut self, f: impl FnOnce(&mut Vec<u8>)) {
        self.sep();
        f(self.out);
    }

    #[inline(always)]
    fn sep(&mut self) {
        if self.first {
            self.first = false;
        } else {
            self.out.push(b',');
        }
    }
}

/// Writes the `ToJson` impl of a struct: an object of the listed fields, in that order, each
/// under its own name (or under the string after `=`). Every listed field must implement
/// `ToJson`. Names are checked at compile time like [`Key`]s.
///
/// ```
/// use akio_http::json_object;
///
/// struct Rating { score: i64, count: i64 }
/// json_object!(Rating { score, count = "n" });
///
/// let r = Rating { score: 4, count: 9 };
/// assert_eq!(akio_http::json::to_vec(&r), br#"{"score":4,"n":9}"#);
/// ```
#[macro_export]
macro_rules! json_object {
    ($ty:ident $(<$($lt:lifetime),+>)? { $($field:ident $(= $name:literal)?),* $(,)? }) => {
        impl $(<$($lt),+>)? $crate::json::ToJson for $ty $(<$($lt),+>)? {
            fn write_json(&self, out: &mut ::std::vec::Vec<u8>) {
                $crate::json::object(out, |o| {
                    $(
                        o.field(
                            {
                                const K: $crate::json::Key = $crate::json::Key::__prepared(
                                    $crate::json_object!(@name $field $($name)?),
                                    $crate::json_object!(@head $field $($name)?),
                                );
                                &K
                            },
                            &self.$field,
                        );
                    )*
                });
            }

            fn size_hint(&self) -> usize {
                2 $(+ 4 + $crate::json_object!(@name $field $($name)?).len()
                    + $crate::json::ToJson::size_hint(&self.$field))*
            }
        }
    };
    (@name $field:ident) => { ::core::stringify!($field) };
    (@name $field:ident $name:literal) => { $name };
    (@head $field:ident) => { ::core::concat!("\"", ::core::stringify!($field), "\":") };
    (@head $field:ident $name:literal) => { ::core::concat!("\"", $name, "\":") };
}

/// Writes `s` as a JSON string, quotes included.
#[inline(always)]
pub fn write_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    if clean(b) {
        // The common case: nothing to escape, one copy.
        out.reserve(b.len() + 2);
        out.push(b'"');
        out.extend_from_slice(b);
        out.push(b'"');
    } else {
        write_escaped(out, b);
    }
}

/// Whether no byte of `b` needs escaping: 8 bytes at a time, the rest one by one.
#[inline]
fn clean(b: &[u8]) -> bool {
    let mut chunks = b.chunks_exact(8);
    for c in &mut chunks {
        let mut w = [0u8; 8];
        w.copy_from_slice(c);
        if needs_escape(u64::from_le_bytes(w)) {
            return false;
        }
    }
    chunks
        .remainder()
        .iter()
        .all(|&c| c >= 0x20 && c != b'"' && c != b'\\')
}

#[cold]
#[inline(never)]
fn write_escaped(out: &mut Vec<u8>, b: &[u8]) {
    out.push(b'"');
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        // 8 bytes at a time while none needs escaping.
        if let Some(chunk) = b.get(i..i + 8) {
            let mut w = [0u8; 8];
            w.copy_from_slice(chunk);
            if !needs_escape(u64::from_le_bytes(w)) {
                i += 8;
                continue;
            }
        }
        let c = b[i];
        if c < 0x20 || c == b'"' || c == b'\\' {
            out.extend_from_slice(&b[start..i]);
            escape(out, c);
            start = i + 1;
        }
        i += 1;
    }
    out.extend_from_slice(&b[start..]);
    out.push(b'"');
}

/// Whether any of the 8 bytes of `w` is below 0x20, `"` or `\`. Bytes of 0x80 and above never
/// count: their top bit is set, which every test below clears.
#[inline]
fn needs_escape(w: u64) -> bool {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let below = w.wrapping_sub(ONES * 0x20);
    const QUOTES: u64 = 0x2222_2222_2222_2222;
    const BACKSLASHES: u64 = 0x5c5c_5c5c_5c5c_5c5c;
    let q = w ^ QUOTES;
    let quote = q.wrapping_sub(ONES) & !q;
    let k = w ^ BACKSLASHES;
    let back = k.wrapping_sub(ONES) & !k;
    ((below & !w) | quote | back) & HIGH != 0
}

#[cold]
fn escape(out: &mut Vec<u8>, c: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let short = match c {
        b'"' => b'"',
        b'\\' => b'\\',
        b'\n' => b'n',
        b'\r' => b'r',
        b'\t' => b't',
        0x08 => b'b',
        0x0c => b'f',
        _ => {
            out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(c >> 4) as usize],
                HEX[(c & 15) as usize],
            ]);
            return;
        }
    };
    out.extend_from_slice(&[b'\\', short]);
}

const PAIRS: &[u8; 200] = b"0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

/// Writes `n` in decimal, four digits at a time, then two, from a table of digit pairs.
#[inline(always)]
pub fn write_u64(out: &mut Vec<u8>, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while n >= 10_000 {
        let r = (n % 10_000) as usize;
        n /= 10_000;
        let (hi, lo) = (r / 100 * 2, r % 100 * 2);
        i -= 4;
        buf[i] = PAIRS[hi];
        buf[i + 1] = PAIRS[hi + 1];
        buf[i + 2] = PAIRS[lo];
        buf[i + 3] = PAIRS[lo + 1];
    }
    let mut n = n as usize;
    if n >= 100 {
        let lo = n % 100 * 2;
        n /= 100;
        i -= 2;
        buf[i] = PAIRS[lo];
        buf[i + 1] = PAIRS[lo + 1];
    }
    if n >= 10 {
        let d = n * 2;
        i -= 2;
        buf[i] = PAIRS[d];
        buf[i + 1] = PAIRS[d + 1];
    } else {
        i -= 1;
        buf[i] = b'0' + n as u8;
    }
    out.extend_from_slice(&buf[i..]);
}

/// Writes `n` in decimal.
#[inline]
pub fn write_i64(out: &mut Vec<u8>, n: i64) {
    if n < 0 {
        out.push(b'-');
    }
    write_u64(out, n.unsigned_abs());
}

/// Writes `v` in the standard library's shortest round-trip form, or `null` when it is NaN or
/// infinite (JSON has no such numbers).
pub fn write_f64(out: &mut Vec<u8>, v: f64) {
    if v.is_finite() {
        let _ = write!(out, "{v}");
    } else {
        out.extend_from_slice(b"null");
    }
}

impl ToJson for str {
    #[inline]
    fn write_json(&self, out: &mut Vec<u8>) {
        write_str(out, self);
    }
    fn size_hint(&self) -> usize {
        self.len() + 2
    }
}

impl ToJson for String {
    #[inline]
    fn write_json(&self, out: &mut Vec<u8>) {
        write_str(out, self);
    }
    fn size_hint(&self) -> usize {
        self.len() + 2
    }
}

impl ToJson for bool {
    #[inline]
    fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(if *self { b"true" } else { b"false" });
    }
    fn size_hint(&self) -> usize {
        5
    }
}

impl ToJson for () {
    fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"null");
    }
    fn size_hint(&self) -> usize {
        4
    }
}

macro_rules! unsigned {
    ($($t:ty),*) => {$(
        impl ToJson for $t {
            #[inline]
            fn write_json(&self, out: &mut Vec<u8>) {
                write_u64(out, u64::from(*self));
            }
            fn size_hint(&self) -> usize {
                8
            }
        }
    )*};
}
unsigned!(u8, u16, u32, u64);

impl ToJson for usize {
    #[inline]
    fn write_json(&self, out: &mut Vec<u8>) {
        write_u64(out, *self as u64);
    }
    fn size_hint(&self) -> usize {
        8
    }
}

macro_rules! signed {
    ($($t:ty),*) => {$(
        impl ToJson for $t {
            #[inline]
            fn write_json(&self, out: &mut Vec<u8>) {
                write_i64(out, i64::from(*self));
            }
            fn size_hint(&self) -> usize {
                8
            }
        }
    )*};
}
signed!(i8, i16, i32, i64);

impl ToJson for isize {
    #[inline]
    fn write_json(&self, out: &mut Vec<u8>) {
        write_i64(out, *self as i64);
    }
    fn size_hint(&self) -> usize {
        8
    }
}

impl ToJson for u128 {
    fn write_json(&self, out: &mut Vec<u8>) {
        let _ = write!(out, "{self}");
    }
}

impl ToJson for i128 {
    fn write_json(&self, out: &mut Vec<u8>) {
        let _ = write!(out, "{self}");
    }
}

impl ToJson for f64 {
    fn write_json(&self, out: &mut Vec<u8>) {
        write_f64(out, *self);
    }
}

impl ToJson for f32 {
    fn write_json(&self, out: &mut Vec<u8>) {
        if self.is_finite() {
            let _ = write!(out, "{self}");
        } else {
            out.extend_from_slice(b"null");
        }
    }
}

impl<T: ToJson + ?Sized> ToJson for &T {
    #[inline]
    fn write_json(&self, out: &mut Vec<u8>) {
        (**self).write_json(out);
    }
    fn size_hint(&self) -> usize {
        (**self).size_hint()
    }
}

impl<T: ToJson + ?Sized> ToJson for Box<T> {
    #[inline]
    fn write_json(&self, out: &mut Vec<u8>) {
        (**self).write_json(out);
    }
    fn size_hint(&self) -> usize {
        (**self).size_hint()
    }
}

impl<T: ToJson> ToJson for Option<T> {
    #[inline]
    fn write_json(&self, out: &mut Vec<u8>) {
        match self {
            Some(v) => v.write_json(out),
            None => out.extend_from_slice(b"null"),
        }
    }
    fn size_hint(&self) -> usize {
        self.as_ref().map_or(4, ToJson::size_hint)
    }
}

impl<T: ToJson> ToJson for [T] {
    fn write_json(&self, out: &mut Vec<u8>) {
        out.push(b'[');
        let mut it = self.iter();
        if let Some(v) = it.next() {
            v.write_json(out);
            for v in it {
                out.push(b',');
                v.write_json(out);
            }
        }
        out.push(b']');
    }
    fn size_hint(&self) -> usize {
        2 + self.first().map_or(0, |v| (v.size_hint() + 1) * self.len())
    }
}

impl<T: ToJson, const N: usize> ToJson for [T; N] {
    fn write_json(&self, out: &mut Vec<u8>) {
        self[..].write_json(out);
    }
    fn size_hint(&self) -> usize {
        self[..].size_hint()
    }
}

impl<T: ToJson> ToJson for Vec<T> {
    fn write_json(&self, out: &mut Vec<u8>) {
        self[..].write_json(out);
    }
    fn size_hint(&self) -> usize {
        self[..].size_hint()
    }
}

/// Reads back one JSON string at the start of `b` (quotes included): the decoded text and the
/// bytes it took. For the tests and the `json_write` fuzz target only.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn read_str(b: &[u8]) -> Option<(String, usize)> {
    if b.first() != Some(&b'"') {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 1;
    loop {
        let c = *b.get(i)?;
        i += 1;
        match c {
            b'"' => return Some((String::from_utf8(out).ok()?, i)),
            b'\\' => {
                let e = *b.get(i)?;
                i += 1;
                let d = match e {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'/' => b'/',
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'u' => {
                        let h = std::str::from_utf8(b.get(i..i + 4)?).ok()?;
                        i += 4;
                        let v = u32::from_str_radix(h, 16).ok()?;
                        let mut tmp = [0u8; 4];
                        out.extend_from_slice(char::from_u32(v)?.encode_utf8(&mut tmp).as_bytes());
                        continue;
                    }
                    _ => return None,
                };
                out.push(d);
            }
            // A raw control character is not valid JSON.
            0..=0x1f => return None,
            _ => out.push(c),
        }
    }
}

/// The `json_write` fuzz target: `data` as text (lossily) written as a string must read back
/// to the same text, take all of the output, and hold no raw control character; the leading
/// bytes as integers must print as the standard library prints them.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn fuzz(data: &[u8]) {
    let s = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    write_str(&mut out, &s);
    let (back, n) = read_str(&out).expect("the output reads back");
    assert_eq!(n, out.len());
    assert_eq!(back, s);
    let mut w = [0u8; 8];
    for (k, c) in data.chunks(8).take(4).enumerate() {
        w[..c.len()].copy_from_slice(c);
        let u = u64::from_le_bytes(w);
        let mut o = Vec::new();
        if k % 2 == 0 {
            write_u64(&mut o, u);
            assert_eq!(o, u.to_string().as_bytes());
        } else {
            write_i64(&mut o, u as i64);
            assert_eq!(o, (u as i64).to_string().as_bytes());
        }
        // The SWAR test against the byte-wise one.
        let slow = w.iter().any(|&c| c < 0x20 || c == b'"' || c == b'\\');
        assert_eq!(needs_escape(u), slow, "{w:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> String {
        let mut o = Vec::new();
        write_str(&mut o, v);
        String::from_utf8(o).expect("utf-8")
    }

    #[test]
    fn strings_escape_only_what_json_requires() {
        assert_eq!(s(""), r#""""#);
        assert_eq!(
            s("plain text, longer than eight"),
            r#""plain text, longer than eight""#
        );
        assert_eq!(s(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(s("\n\r\t\u{8}\u{c}"), r#""\n\r\t\b\f""#);
        assert_eq!(s("\u{0}\u{1f}\u{7f}"), "\"\\u0000\\u001f\u{7f}\"");
        assert_eq!(s("é😀/</"), "\"é😀/</\"");
        // An escape at every position of an 8-byte chunk, and right after one.
        for i in 0..20 {
            let mut t = "x".repeat(20);
            t.replace_range(i..=i, "\"");
            let o = s(&t);
            assert_eq!(o.matches("\\\"").count(), 1, "{o}");
            assert_eq!(read_str(o.as_bytes()).expect("reads").0, t);
        }
        for c in 0u8..0x20 {
            let t = format!("abcdefgh{}ijk", c as char);
            assert_eq!(read_str(s(&t).as_bytes()).expect("reads").0, t);
        }
    }

    #[test]
    fn swar_agrees_with_bytes() {
        for c in 0..=255u8 {
            for pos in 0..8 {
                let mut w = [b'a'; 8];
                w[pos] = c;
                let slow = c < 0x20 || c == b'"' || c == b'\\';
                assert_eq!(needs_escape(u64::from_le_bytes(w)), slow, "{c:#x} at {pos}");
                // Next to bytes with the top bit set (UTF-8).
                let mut w = [0xe9u8; 8];
                w[pos] = c;
                let slow = c < 0x20 || c == b'"' || c == b'\\';
                assert_eq!(needs_escape(u64::from_le_bytes(w)), slow, "{c:#x} at {pos}");
            }
        }
    }

    #[test]
    fn numbers() {
        for n in [
            0u64,
            9,
            10,
            99,
            100,
            101,
            999,
            1000,
            12345,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let mut o = Vec::new();
            write_u64(&mut o, n);
            assert_eq!(o, n.to_string().as_bytes());
        }
        for n in [0i64, -1, -10, -99, -100, i64::MIN, i64::MAX] {
            let mut o = Vec::new();
            write_i64(&mut o, n);
            assert_eq!(o, n.to_string().as_bytes());
        }
        assert_eq!(to_vec(&1.5f64), b"1.5");
        assert_eq!(to_vec(&-0.0f64), b"-0");
        assert_eq!(to_vec(&f64::NAN), b"null");
        assert_eq!(to_vec(&f64::INFINITY), b"null");
        assert_eq!(to_vec(&f32::NEG_INFINITY), b"null");
        assert_eq!(to_vec(&0.1f32), b"0.1");
        assert_eq!(to_vec(&u128::MAX), u128::MAX.to_string().as_bytes());
        assert_eq!(to_vec(&i128::MIN), i128::MIN.to_string().as_bytes());
        assert_eq!(to_vec(&-5i8), b"-5");
    }

    #[test]
    fn values_and_containers() {
        assert_eq!(to_vec(&true), b"true");
        assert_eq!(to_vec(&()), b"null");
        assert_eq!(to_vec(&None::<u8>), b"null");
        assert_eq!(to_vec(&Some("x")), br#""x""#);
        assert_eq!(to_vec(&Vec::<u8>::new()), b"[]");
        assert_eq!(to_vec(&[1u8, 2, 3]), b"[1,2,3]");
        assert_eq!(to_vec(&vec![vec!["a"], vec![]]), br#"[["a"],[]]"#);
        assert_eq!(to_vec(&Box::new(3u8)), b"3");
        let mut o = Vec::new();
        object(&mut o, |_| {});
        assert_eq!(o, b"{}");
        let mut o = Vec::new();
        object(&mut o, |o| {
            o.field(crate::json_key!("a"), &1u8);
            o.entry("b\"\n", "v");
            o.field_with(&Key::new("c"), |out| {
                array(out, |a| {
                    a.push(&1u8);
                    a.push_with(|out| object(out, |_| {}));
                    a.push("z");
                });
            });
        });
        assert_eq!(o, br#"{"a":1,"b\"\n":"v","c":[1,{},"z"]}"#);
    }

    #[test]
    fn prepared_and_plain_keys_write_the_same() {
        const PLAIN: Key = Key::new("name");
        let a = {
            let mut o = Vec::new();
            object(&mut o, |o| {
                o.field(&PLAIN, &1u8);
                o.field(&PLAIN, &2u8);
            });
            o
        };
        let b = {
            let mut o = Vec::new();
            object(&mut o, |o| {
                o.field(crate::json_key!("name"), &1u8);
                o.field(crate::json_key!("name"), &2u8);
            });
            o
        };
        assert_eq!(a, br#"{"name":1,"name":2}"#);
        assert_eq!(a, b);
        assert_eq!(crate::json_key!("name").as_str(), "name");
        assert_eq!(PLAIN.as_str(), "name");
    }

    #[test]
    #[should_panic(expected = "head mismatch")]
    fn a_prepared_head_must_match_its_name() {
        let _ = Key::__prepared("a", String::from("\"b\":").leak());
    }

    #[test]
    #[should_panic(expected = "must not need escaping")]
    fn a_key_that_needs_escaping_is_refused() {
        let name = String::from("a\"b").leak();
        let _ = Key::new(name);
    }

    #[test]
    fn json_object_macro() {
        struct Rating {
            score: i64,
            count: i64,
        }
        crate::json_object!(Rating { score, count });
        struct Item<'a> {
            id: u32,
            name: &'a str,
            tags: Vec<String>,
            rating: Rating,
            note: Option<f64>,
        }
        crate::json_object!(Item<'a> { id, name = "title", tags, rating, note, });
        let it = Item {
            id: 3,
            name: "W\tX",
            tags: vec!["a".into(), "b".into()],
            rating: Rating {
                score: -1,
                count: 2,
            },
            note: None,
        };
        let o = to_vec(&it);
        assert_eq!(
            o,
            br#"{"id":3,"title":"W\tX","tags":["a","b"],"rating":{"score":-1,"count":2},"note":null}"#
        );
        assert!(it.size_hint() >= o.len() / 2);
    }

    #[test]
    fn fuzz_entry_on_samples() {
        for d in [
            &b""[..],
            b"\0\x01\"\\abc\xff\xfe",
            b"0123456789abcdefghijklmnopqrstuvwxyz\n",
        ] {
            fuzz(d);
        }
    }
}
