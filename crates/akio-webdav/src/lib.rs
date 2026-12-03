#![forbid(unsafe_code)]
//! WebDAV for akio: a server on akio-http over a storage you choose.
//!
//! [`WebDav`] is an [`akio_http::Service`]. It answers:
//! - RFC 4918, classes 1 and 2: `OPTIONS`, `GET`/`HEAD` (conditional; single and multiple byte
//!   ranges), `PUT` (streamed into the file system), `DELETE`, `MKCOL`, `COPY`/`MOVE`,
//!   `PROPFIND` (`allprop` with `include`, `propname`, `prop`), `PROPPATCH`, `LOCK`/`UNLOCK`
//!   (exclusive and shared write locks, checked against the `If` header);
//! - RFC 3744 access control: the `ACL` method, inherited ACLs, owners, and the `DAV:acl`,
//!   `DAV:current-user-privilege-set` and related properties, with users named by
//!   [`WebDav::authenticate`] or [`WebDav::basic_auth`], and
//!   principal resources and groups ([`Directory`]), and RFC 3744's reports;
//! - all of RFC 3253 (DeltaV): version control with automatic versions on `PUT`, version
//!   histories, workspaces, `UPDATE`, `LABEL`, working resources, `MERGE`, baselines,
//!   activities and version-controlled collections, under `<prefix>/.webdav/`;
//! - RFC 5323 `SEARCH` with `DAV:basicsearch` and its query schema, and RFC 4331's quota
//!   properties.
//!
//! The storage is a [`FileSystem`]: [`LocalFs`] serves a directory, [`MemFs`] a tree in
//! memory. Request paths are percent-decoded and normalized ([`DavPath`]) before a file system
//! sees them, so `..` cannot climb out of the tree, and `LocalFs` refuses symbolic links that
//! lead out of its root.
//!
//! ```no_run
//! use akio::{Engine, Listener};
//! use akio_http::serve;
//! use akio_webdav::{Ace, LocalFs, Principal, Privilege, WebDav};
//!
//! let dav = WebDav::new(LocalFs::new("/srv/dav")?)
//!     .basic_auth("files", |user, pass| user == "ann" && pass == "secret")
//!     .default_acl(vec![Ace::grant(Principal::Authenticated, &[Privilege::All])])
//!     .persist("/var/lib/dav-state")?;
//! let engine = Engine::builder()
//!     .listen(Listener::tcp("127.0.0.1:8080".parse().unwrap()).serve(serve(dav)))
//!     .build()?;
//! engine.run()?;
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! Requests on unrelated parts of the tree run at once; requests touching the same part run
//! one after the other. Without [`WebDav::persist`], locks, dead properties, ACLs and versions
//! last as long as the `WebDav` value.
#![warn(clippy::unwrap_used)]

mod acl;
mod dav;
mod deltav;
mod fs;
mod listing;
mod lock;
mod path;
mod principal;
mod props;
mod region;
mod res;
mod run;
mod search;
mod state;
mod upload;
mod version;
mod xml;

pub use acl::{Ace, Directory, Principal, Privilege};
pub use dav::{DavState, WebDav};
pub use fs::{Content, FileSystem, FileWriter, LocalFs, MemFs, Metadata, Quota};
pub use lock::{Lock, LockError, LockSystem, MemLocks, NewLock, check_locks, new_token};
pub use path::{DavPath, PathError};
