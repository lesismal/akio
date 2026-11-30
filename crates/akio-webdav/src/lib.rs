#![forbid(unsafe_code)]
//! WebDAV (RFC 4918) for akio: a server answering classes 1 and 2 on top of akio-http, over a
//! storage you choose.
//!
//! [`WebDav`] is an [`akio_http::Service`]. It answers `OPTIONS` (`DAV: 1, 2`), `GET`/`HEAD`
//! (conditional, with single byte ranges), `PUT`, `DELETE`, `MKCOL`, `COPY` and `MOVE`
//! (`Destination`, `Overwrite`, `Depth`), `PROPFIND` (`Depth` 0, 1 or infinity; `allprop`,
//! `propname` and `prop`), `PROPPATCH` (dead properties, applied all or none), and `LOCK` /
//! `UNLOCK` (exclusive and shared write locks with tokens, timeouts and refresh, checked
//! against the `If` header). Failures inside a collection come back as `207 Multi-Status`.
//!
//! The storage is a [`FileSystem`]: [`LocalFs`] serves a directory, [`MemFs`] a tree in
//! memory. Request paths are percent-decoded and normalized ([`DavPath`]) before a file system
//! sees them, so `..` cannot climb out of the tree, and `LocalFs` refuses symbolic links that
//! lead out of its root.
//!
//! ```no_run
//! use akio::{Engine, Listener};
//! use akio_http::serve;
//! use akio_webdav::{LocalFs, WebDav};
//!
//! let dav = WebDav::new(LocalFs::new("/srv/dav")?);
//! let engine = Engine::builder()
//!     .listen(Listener::tcp("127.0.0.1:8080".parse().unwrap()).serve(serve(dav)))
//!     .build()?;
//! engine.run()?;
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! Locks and dead properties live in memory: they last as long as the `WebDav` value. Request
//! bodies are buffered, so `HttpConfig::max_body_bytes` bounds a `PUT`.
#![warn(clippy::unwrap_used)]

mod dav;
mod fs;
mod lock;
mod path;
mod props;
mod xml;

pub use dav::WebDav;
pub use fs::{Content, FileSystem, LocalFs, MemFs, Metadata};
pub use path::{DavPath, PathError};
