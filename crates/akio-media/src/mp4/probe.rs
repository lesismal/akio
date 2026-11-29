//! The sans-io probe: the `moov`'s boxes read one at a time, the sample tables but for
//! their heads skipped.

use crate::av::{Time, Track, from_ticks};

use super::{
    Edit, Limits, Locator, MoovLocation, Mp4Error, canonical,
    index::{Head, Heads, SampleIndex, TableCounts, counts},
    parse::{be16, be32, be64, codec, elst, language, shift, text, times, version},
};

/// Bytes of a full box's version, flags and entry count: the head of `stts`, `ctts`,
/// `stss`, `stsc`, `stco` and `co64`.
const TABLE_HEAD: usize = 8;
/// The head of `stsz` and `stz2`: version and flags, a constant size (field size), the
/// count.
const SIZES_HEAD: usize = 12;
/// Bytes read of an `mvhd` (version 1 ends its duration at 32).
const MVHD_BYTES: usize = 32;
/// Bytes read of a `tkhd` (version 1 ends its track ID at 24).
const TKHD_BYTES: usize = 24;
/// Bytes read of an `mdhd` (version 1 ends its language at 34).
const MDHD_BYTES: usize = 34;
/// Bytes read of an `hdlr`: its handler type and the 256 bytes of its name that are kept.
const HDLR_BYTES: usize = 24 + 256;
/// Bytes read of a `udta`'s `name`: the 256 that are kept.
const NAME_BYTES: usize = 256;
/// Deepest box the walk enters: `moov` / `trak` / `mdia` / `minf` / `stbl`.
const DEPTH: usize = 5;

/// One track of a [`ProbedMovie`]: a [`Mp4Track`](super::Mp4Track) without its sample
/// index, which it has the entry counts of instead.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProbedTrack {
    /// `track_ID` of the `tkhd`.
    pub id: u32,
    /// The `hdlr`'s handler type: `vide`, `soun`, `subt`, `text`, `hint`, ...
    pub handler: [u8; 4],
    /// The ISO 639-2/T language code of the `mdhd`, `und` when unset.
    pub language: String,
    /// The track's name: the `udta`'s `name` box when it has one, else the `hdlr`'s name;
    /// empty if neither.
    pub name: String,
    /// The media clock.
    pub timescale: u32,
    /// The media duration from `mdhd` in ticks of [`timescale`](Self::timescale); 0 if
    /// unknown.
    pub duration: u64,
    /// The four-character code of the first sample entry; zeros without one.
    pub format: [u8; 4],
    /// The codec, as [`Mp4Track::track`](super::Mp4Track::track) has it.
    pub track: Track,
    /// The edit list, if any.
    pub edits: Vec<Edit>,
    /// What the edit list adds to a media time to give its presentation time, in ticks, as
    /// [`Mp4Track::shift`](super::Mp4Track::shift).
    pub shift: i64,
    /// The entry counts of the sample tables.
    pub counts: TableCounts,
    nal_length: u8,
}

impl ProbedTrack {
    /// Whether this track carries a video codec the stack knows.
    pub fn is_video(&self) -> bool {
        self.track.codec.is_video()
    }

    /// The media duration from `mdhd` in nanoseconds (0 if unknown).
    pub fn duration_time(&self) -> Time {
        from_ticks(
            i64::try_from(self.duration).unwrap_or(i64::MAX),
            self.timescale,
        )
    }

    /// The heap bytes the track's [`SampleIndex`] will take once [`Movie::parse`](super::Movie::parse)
    /// builds it: [`SampleIndex::estimate_bytes`] of its counts, never less than the index
    /// takes.
    pub fn index_bytes_estimate(&self) -> usize {
        SampleIndex::estimate_bytes(&self.counts)
    }
}

/// An MP4 file as [`Prober`] read it: what [`Movie`](super::Movie) has but the sample
/// indexes. To serve its samples, read the `moov` whole at [`location`](Self::location) and
/// parse it with [`Movie::parse`](super::Movie::parse).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProbedMovie {
    /// The `ftyp`'s major brand when the prober located the `moov` and saw one.
    pub major_brand: Option<[u8; 4]>,
    /// The movie clock of `mvhd`.
    pub timescale: u32,
    /// The movie's duration from `mvhd`, in ticks of [`timescale`](Self::timescale); 0 if
    /// unknown.
    pub duration: u64,
    /// The file's size.
    pub file_size: u64,
    /// Where the `moov` is.
    pub moov_offset: u64,
    /// The `moov`'s size.
    pub moov_size: u64,
    /// The tracks, in the order of the `trak` boxes.
    pub tracks: Vec<ProbedTrack>,
}

impl ProbedMovie {
    /// The movie's duration from `mvhd` in nanoseconds (0 if unknown).
    pub fn duration_time(&self) -> Time {
        from_ticks(
            i64::try_from(self.duration).unwrap_or(i64::MAX),
            self.timescale,
        )
    }

    /// Where the `moov` is: read `moov_offset..moov_offset + moov_size` and pass it with
    /// this to [`Movie::parse`](super::Movie::parse) for the full movie.
    pub fn location(&self) -> MoovLocation {
        MoovLocation {
            offset: self.moov_offset,
            size: self.moov_size,
            file_size: self.file_size,
            major_brand: self.major_brand,
        }
    }

    /// The tracks as the media stack carries them, as [`Movie::av_tracks`](super::Movie::av_tracks)
    /// gives them.
    pub fn av_tracks(&self) -> Vec<Track> {
        self.tracks
            .iter()
            .map(|t| canonical(&t.track, t.nal_length))
            .collect()
    }

    /// The heap bytes the sample indexes of all tracks will take: the sum of
    /// [`ProbedTrack::index_bytes_estimate`], at least [`Movie::index_bytes`](super::Movie::index_bytes)
    /// of the movie parsed.
    pub fn index_bytes_estimate(&self) -> usize {
        self.tracks
            .iter()
            .map(ProbedTrack::index_bytes_estimate)
            .fold(0, usize::saturating_add)
    }
}

/// A box the walk enters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Moov,
    Trak,
    Edts,
    Udta,
    Mdia,
    Minf,
    Stbl,
}

/// A box the walk reads the start or whole of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaf {
    Mvhd,
    Tkhd,
    Elst,
    Name,
    Mdhd,
    Hdlr,
    Stsd,
    Stts,
    Ctts,
    Stss,
    Stsc,
    Stco,
    Co64,
    Stsz,
    Stz2,
}

#[derive(Debug, Clone, Copy)]
struct Frame {
    kind: Kind,
    end: u64,
}

/// What the probe reads next.
#[derive(Debug, Clone, Copy)]
enum Want {
    /// A box header at `pos`.
    Header,
    /// The first `len` bytes of a leaf's body at `off`, whose body is `body` bytes long and
    /// whose box ends at `end`.
    Body {
        leaf: Leaf,
        off: u64,
        len: usize,
        body: u64,
        end: u64,
    },
}

/// A `trak` being read.
#[derive(Debug, Default)]
struct Trak {
    id: Option<u32>,
    edits: Vec<Edit>,
    udta_name: Option<String>,
    have_mdia: bool,
    mdhd: Option<(u32, u64, String)>,
    handler: [u8; 4],
    hdlr_name: String,
    have_stbl: bool,
    stsd: Option<Vec<u8>>,
    heads: Heads,
}

#[derive(Debug)]
enum Phase {
    Locate(Locator),
    Probe,
    Spent,
}

/// Reads an MP4 file's tracks without their sample tables, through the reads it asks for:
/// the top-level box headers to the `moov` (as [`Locator`] does), then the `moov`'s boxes,
/// of which it reads the headers, the small boxes that describe the movie and its tracks
/// whole (`mvhd`, `tkhd`, `elst`, `mdhd`, `hdlr`, `name`, `stsd`) and, of the sample tables
/// (`stts`, `ctts`, `stss`, `stsc`, `stsz` / `stz2`, `stco` / `co64`), only their heads: 8
/// bytes each, 12 for the size tables, for their entry counts. It gives a [`ProbedMovie`]:
/// codecs, edit lists, durations and the tables' counts, from which
/// [`ProbedTrack::index_bytes_estimate`] sizes each track's index before it is built.
///
/// Reads: [`next_read`](Self::next_read) names an offset and a length; [`feed`](Self::feed)
/// takes the bytes read there, or more (every box within them is taken, so a caller that
/// read the first 64 KiB of a faststart file passes them all, and one that read a `moov`
/// whole passes it at once). A read is at most [`HEADER_BYTES`](super::HEADER_BYTES) for a
/// header, a fixed bound for each describing box (at most 280 bytes) and for a table head
/// (8 or 12), `8 + 20 ×` [`Limits::max_edits`] for an `elst`, and the `stsd` whole, within
/// the `moov` (itself at most [`Limits::max_moov_bytes`]). Reads go forward through the
/// file, one for each box header the walk meets and each box it reads, at most
/// [`Limits::max_boxes`] boxes for the `moov` (and as many for the top level). A file as
/// ffmpeg writes it, with a video and an audio track, takes some 55 reads of 1 to 4 KiB in
/// all (the `stsd`s most of it), whatever its length; the bytes read are at most the
/// `moov`'s size and 16 bytes a box header besides.
///
/// It checks what [`Movie::parse`](super::Movie::parse) checks of what it reads: the box
/// layout, every box within its container, the limits, the tables a track needs and every
/// table's count within its box. Whether the tables agree with each other (that `stts` and
/// `stsc` cover every sample, that chunks lie within the file) is known only once they are
/// read: a probed file can still fail [`Movie::parse`](super::Movie::parse), and one with
/// several faults can fail it with another error. A prober that returned a movie or an
/// error is spent.
///
/// ```
/// use akio_media::mp4::{Limits, Movie, Prober};
/// # fn read_at(file: &[u8], off: u64, len: usize) -> Vec<u8> {
/// #     let s = off as usize; file[s..(s + len).min(file.len())].to_vec()
/// # }
/// # fn demo(file: &[u8]) -> Result<(), akio_media::mp4::Mp4Error> {
/// let limits = Limits::default();
/// let mut p = Prober::new(file.len() as u64, &limits);
/// let probed = loop {
///     let (off, len) = p.next_read();
///     if let Some(m) = p.feed(&read_at(file, off, len))? {
///         break m;
///     }
/// };
/// // Admit the movie by its index's size, then read and parse its moov.
/// if probed.index_bytes_estimate() < 64 << 20 {
///     let at = probed.location();
///     let movie = Movie::parse(&read_at(file, at.offset, at.size as usize), &at, &limits)?;
///     # let _ = movie;
/// }
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct Prober {
    phase: Phase,
    limits: Limits,
    at: MoovLocation,
    pos: u64,
    opened: bool,
    stack: Vec<Frame>,
    want: Want,
    budget: usize,
    movie: ProbedMovie,
    trak: Option<Trak>,
    traks: usize,
}

impl Prober {
    /// A prober for a file of `file_size` bytes, which first finds the `moov`.
    pub fn new(file_size: u64, limits: &Limits) -> Prober {
        let mut p = Prober::at(&MoovLocation::new(0, 0, file_size), limits);
        p.phase = Phase::Locate(Locator::new(file_size, limits));
        p
    }

    /// A prober for the `moov` at `at`, for a caller that located it (with [`Locator`]) or
    /// knows where it is.
    pub fn at(at: &MoovLocation, limits: &Limits) -> Prober {
        Prober {
            phase: Phase::Probe,
            limits: *limits,
            at: *at,
            pos: at.offset,
            opened: false,
            stack: Vec::with_capacity(DEPTH),
            want: Want::Header,
            budget: limits.max_boxes,
            movie: ProbedMovie {
                major_brand: at.major_brand,
                timescale: 0,
                duration: 0,
                file_size: at.file_size,
                moov_offset: at.offset,
                moov_size: at.size,
                tracks: Vec::new(),
            },
            trak: None,
            traks: 0,
        }
    }

    /// The bytes to read next: `(offset, len)`. `len` is 0 only once the prober is spent
    /// (or, while it locates the `moov`, past the end of the file).
    pub fn next_read(&self) -> (u64, usize) {
        match &self.phase {
            Phase::Locate(l) => l.next_read(),
            Phase::Spent => (self.pos, 0),
            Phase::Probe => match self.want {
                Want::Header => (
                    self.pos,
                    self.end().saturating_sub(self.pos).min(16) as usize,
                ),
                Want::Body { off, len, .. } => (off, len),
            },
        }
    }

    /// Takes `data`, the bytes of the file from the offset [`next_read`](Self::next_read)
    /// gave (at least the length it gave, or more). Returns the movie once the `moov` is
    /// read, `None` while more reads are needed.
    ///
    /// Errors: those of [`Locator::feed`] while it locates the `moov`; then
    /// [`Mp4Error::Truncated`] when `data` is shorter than asked for or a box runs past its
    /// container, [`Mp4Error::Invalid`] for a malformed box or a `moov` without what a
    /// track needs, [`Mp4Error::Limit`] past a limit of [`Limits`] (a `moov` given to
    /// [`at`](Self::at) over [`Limits::max_moov_bytes`] too), [`Mp4Error::Fragmented`] for
    /// an `mvex`; `Invalid` once the prober is spent.
    pub fn feed(&mut self, data: &[u8]) -> Result<Option<ProbedMovie>, Mp4Error> {
        let r = self.feed_inner(data);
        if !matches!(r, Ok(None)) {
            self.phase = Phase::Spent;
        }
        r
    }

    fn feed_inner(&mut self, data: &[u8]) -> Result<Option<ProbedMovie>, Mp4Error> {
        let (start, need) = self.next_read();
        match &mut self.phase {
            Phase::Spent => return Err(Mp4Error::Invalid("prober (spent)")),
            Phase::Locate(l) => {
                let Some(at) = l.feed(data)? else {
                    return Ok(None);
                };
                *self = Prober::at(&at, &self.limits);
            }
            Phase::Probe => {
                if data.len() < need {
                    return Err(Mp4Error::Truncated);
                }
            }
        }
        if !self.opened && self.at.size > self.limits.max_moov_bytes {
            return Err(Mp4Error::Limit("moov bytes"));
        }
        loop {
            let (off, need) = self.next_read();
            let Some(skip) = off.checked_sub(start) else {
                break;
            };
            if skip.saturating_add(need as u64) > data.len() as u64 {
                break;
            }
            let skip = skip as usize;
            self.step(&data[skip..skip + need])?;
            if let Some(m) = self.settle()? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// Where the box being walked ends: the `moov`'s end before it is entered.
    fn end(&self) -> u64 {
        self.stack
            .last()
            .map_or_else(|| self.at.offset.saturating_add(self.at.size), |f| f.end)
    }

    /// Takes the bytes [`next_read`](Self::next_read) asked for.
    fn step(&mut self, b: &[u8]) -> Result<(), Mp4Error> {
        match self.want {
            Want::Header => self.header(b),
            Want::Body {
                leaf, body, end, ..
            } => {
                self.want = Want::Header;
                self.pos = end;
                self.leaf(leaf, b, body)
            }
        }
    }

    fn header(&mut self, h: &[u8]) -> Result<(), Mp4Error> {
        if self.budget == 0 {
            return Err(Mp4Error::Limit("boxes"));
        }
        self.budget -= 1;
        let left = self.end() - self.pos;
        if h.len() < 8 {
            return Err(Mp4Error::Truncated);
        }
        let typ = [h[4], h[5], h[6], h[7]];
        let (size, hdr) = match be32(h, 0)? {
            0 => (left, 8u64),
            1 => (be64(h, 8)?, 16),
            n => (u64::from(n), 8),
        };
        if size < hdr || size > left {
            return Err(Mp4Error::Truncated);
        }
        let (at, end) = (self.pos + hdr, self.pos + size);
        let Some(parent) = self.stack.last().map(|f| f.kind) else {
            if &typ != b"moov" || size != self.at.size {
                return Err(Mp4Error::Invalid("moov"));
            }
            self.opened = true;
            return self.enter(Kind::Moov, at, end);
        };
        let body = size - hdr;
        let leaf = |leaf: Leaf, cap: usize| Some((leaf, cap));
        let elst_cap = self.limits.max_edits.saturating_mul(20).saturating_add(8);
        let read = match (parent, &typ) {
            (Kind::Moov, b"mvhd") => leaf(Leaf::Mvhd, MVHD_BYTES),
            (Kind::Moov, b"trak") => {
                if self.traks >= self.limits.max_tracks {
                    return Err(Mp4Error::Limit("tracks"));
                }
                self.traks += 1;
                self.trak = Some(Trak::default());
                return self.enter(Kind::Trak, at, end);
            }
            (Kind::Moov, b"mvex") => return Err(Mp4Error::Fragmented),
            (Kind::Moov, b"cmov") => return Err(Mp4Error::Invalid("moov (compressed)")),
            (Kind::Trak, b"tkhd") => leaf(Leaf::Tkhd, TKHD_BYTES),
            (Kind::Trak, b"edts") => return self.enter(Kind::Edts, at, end),
            (Kind::Trak, b"udta") => return self.enter(Kind::Udta, at, end),
            (Kind::Trak, b"mdia") => {
                let t = self.trak_mut();
                if t.have_mdia {
                    return Err(Mp4Error::Invalid("trak (two mdia)"));
                }
                t.have_mdia = true;
                return self.enter(Kind::Mdia, at, end);
            }
            (Kind::Edts, b"elst") => leaf(Leaf::Elst, elst_cap),
            (Kind::Udta, b"name") => leaf(Leaf::Name, NAME_BYTES),
            (Kind::Mdia, b"mdhd") => leaf(Leaf::Mdhd, MDHD_BYTES),
            (Kind::Mdia, b"hdlr") => leaf(Leaf::Hdlr, HDLR_BYTES),
            (Kind::Mdia, b"minf") => return self.enter(Kind::Minf, at, end),
            (Kind::Minf, b"stbl") => {
                let t = self.trak_mut();
                if t.have_stbl {
                    return Err(Mp4Error::Invalid("minf (two stbl)"));
                }
                t.have_stbl = true;
                return self.enter(Kind::Stbl, at, end);
            }
            // The moov is at most max_moov_bytes, so its stsd's length fits a usize.
            (Kind::Stbl, b"stsd") => leaf(Leaf::Stsd, usize::try_from(body).unwrap_or(usize::MAX)),
            (Kind::Stbl, b"stts") => leaf(Leaf::Stts, TABLE_HEAD),
            (Kind::Stbl, b"ctts") => leaf(Leaf::Ctts, TABLE_HEAD),
            (Kind::Stbl, b"stss") => leaf(Leaf::Stss, TABLE_HEAD),
            (Kind::Stbl, b"stsc") => leaf(Leaf::Stsc, TABLE_HEAD),
            (Kind::Stbl, b"stco") => leaf(Leaf::Stco, TABLE_HEAD),
            (Kind::Stbl, b"co64") => leaf(Leaf::Co64, TABLE_HEAD),
            (Kind::Stbl, b"stsz") => leaf(Leaf::Stsz, SIZES_HEAD),
            (Kind::Stbl, b"stz2") => leaf(Leaf::Stz2, SIZES_HEAD),
            _ => None,
        };
        match read {
            None => self.pos = end,
            Some((leaf, cap)) => {
                let len = body.min(cap as u64) as usize;
                if len == 0 {
                    self.pos = end;
                    return self.leaf(leaf, &[], 0);
                }
                self.want = Want::Body {
                    leaf,
                    off: at,
                    len,
                    body,
                    end,
                };
            }
        }
        Ok(())
    }

    fn enter(&mut self, kind: Kind, at: u64, end: u64) -> Result<(), Mp4Error> {
        // The layout fixes the depth: a box is entered only within its parent.
        debug_assert!(self.stack.len() < DEPTH);
        self.stack.push(Frame { kind, end });
        self.pos = at;
        Ok(())
    }

    fn trak_mut(&mut self) -> &mut Trak {
        // A trak is open whenever a box within one is read.
        self.trak.get_or_insert_with(Trak::default)
    }

    /// Takes the start of a leaf box (all of it for the boxes read whole); `body` is the
    /// whole body's length.
    fn leaf(&mut self, leaf: Leaf, b: &[u8], body: u64) -> Result<(), Mp4Error> {
        let limits = self.limits;
        let head = |what: &'static str, slot: &mut Option<Head>| {
            if slot.is_some() {
                return Err(Mp4Error::Invalid(what));
            }
            *slot = Some(Head {
                b: b.to_vec(),
                len: body,
            });
            Ok(())
        };
        match leaf {
            Leaf::Mvhd => {
                let (ts, dur) = times(b)?;
                if ts == 0 {
                    return Err(Mp4Error::Invalid("mvhd (timescale 0)"));
                }
                (self.movie.timescale, self.movie.duration) = (ts, dur);
            }
            Leaf::Tkhd => {
                let at = if version(b)? == 1 { 20 } else { 12 };
                self.trak_mut().id = Some(be32(b, at)?);
            }
            Leaf::Elst => self.trak_mut().edits = elst(b, &limits)?,
            Leaf::Name => self.trak_mut().udta_name = Some(text(b)),
            Leaf::Mdhd => {
                let (ts, dur) = times(b)?;
                let at = if version(b)? == 1 { 32 } else { 20 };
                self.trak_mut().mdhd = Some((ts, dur, language(be16(b, at)?)));
            }
            Leaf::Hdlr => {
                let t = self.trak_mut();
                let h = b.get(8..12).ok_or(Mp4Error::Truncated)?;
                t.handler.copy_from_slice(h);
                t.hdlr_name = b.get(24..).map(text).unwrap_or_default();
            }
            Leaf::Stsd => {
                let t = self.trak_mut();
                if t.stsd.is_some() {
                    return Err(Mp4Error::Invalid("stbl (two stsd)"));
                }
                t.stsd = Some(b.to_vec());
            }
            Leaf::Stts => head("stbl (two stts)", &mut self.trak_mut().heads.stts)?,
            Leaf::Ctts => head("stbl (two ctts)", &mut self.trak_mut().heads.ctts)?,
            Leaf::Stss => head("stbl (two stss)", &mut self.trak_mut().heads.stss)?,
            Leaf::Stsc => head("stbl (two stsc)", &mut self.trak_mut().heads.stsc)?,
            Leaf::Stco | Leaf::Co64 => {
                let h = &mut self.trak_mut().heads;
                head("stbl (two chunk offset tables)", &mut h.chunks)?;
                h.co64 = leaf == Leaf::Co64;
            }
            Leaf::Stsz | Leaf::Stz2 => {
                let h = &mut self.trak_mut().heads;
                head("stbl (two sample size tables)", &mut h.sizes)?;
                h.stz2 = leaf == Leaf::Stz2;
            }
        }
        Ok(())
    }

    /// Leaves every box whose end the walk reached; the movie once it leaves the `moov`.
    fn settle(&mut self) -> Result<Option<ProbedMovie>, Mp4Error> {
        while let Some(f) = self.stack.last().copied() {
            if self.pos < f.end || !matches!(self.want, Want::Header) {
                return Ok(None);
            }
            self.stack.pop();
            match f.kind {
                Kind::Trak => {
                    let t = self.trak.take().unwrap_or_default();
                    let t = finish(t, &self.limits)?;
                    self.movie.tracks.push(t);
                }
                Kind::Moov => {
                    let m = &mut self.movie;
                    if m.timescale == 0 {
                        return Err(Mp4Error::Invalid("moov (no mvhd)"));
                    }
                    for t in &mut m.tracks {
                        t.shift = shift(&t.edits, m.timescale, t.timescale);
                    }
                    return Ok(Some(std::mem::replace(
                        m,
                        ProbedMovie {
                            major_brand: None,
                            timescale: 0,
                            duration: 0,
                            file_size: 0,
                            moov_offset: 0,
                            moov_size: 0,
                            tracks: Vec::new(),
                        },
                    )));
                }
                _ => {}
            }
        }
        Ok(None)
    }
}

/// A track from what the walk read of its `trak`, checked as [`Movie::parse`](super::Movie::parse)
/// checks it.
fn finish(t: Trak, limits: &Limits) -> Result<ProbedTrack, Mp4Error> {
    let id = t.id.ok_or(Mp4Error::Invalid("trak (no tkhd)"))?;
    if !t.have_mdia {
        return Err(Mp4Error::Invalid("trak (no mdia)"));
    }
    let (timescale, duration, language) = t.mdhd.ok_or(Mp4Error::Invalid("mdia (no mdhd)"))?;
    if timescale == 0 {
        return Err(Mp4Error::Invalid("mdhd (timescale 0)"));
    }
    if !t.have_stbl {
        return Err(Mp4Error::Invalid("minf (no stbl)"));
    }
    let stsd = t.stsd.ok_or(Mp4Error::Invalid("stbl (no stsd)"))?;
    let (format, track, nal_length) = codec(&stsd, timescale)?;
    let counts = counts(&t.heads, limits)?;
    Ok(ProbedTrack {
        id,
        handler: t.handler,
        language,
        name: t.udta_name.unwrap_or(t.hdlr_name),
        timescale,
        duration,
        format,
        track,
        edits: t.edits,
        shift: 0,
        counts,
        nal_length,
    })
}
