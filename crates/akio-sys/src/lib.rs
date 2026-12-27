//! Thin, audited `unsafe` wrappers over OS primitives: a readiness [`Poller`] (epoll on Linux,
//! kqueue on macOS), a cross-thread [`Waker`], and socket helpers (`SO_REUSEPORT` listeners,
//! non-blocking connect, `sendfile`), file change notification ([`FsWatcher`]: inotify / kqueue
//! `EVFILT_VNODE`), the kernel CSPRNG (`getrandom` / `getentropy`, for
//! `akio-crypto`), the host's network interfaces ([`interfaces`], `getifaddrs`) and sending a
//! datagram out of one of them ([`send_to_on`]), process plumbing ([`process`]: CPU affinity, signals, the effective user), a terminal's echo and raw mode ([`terminal`], `tcgetattr` / `tcsetattr`), a file system's size and free space ([`fs`], `statvfs` / `statfs`), TUN devices and their interface settings (`tun_open` on Linux, `utun_open` on macOS) and, on Linux, batched datagram I/O (`recvmmsg` /
//! `sendmmsg` with UDP GRO / GSO, traffic class bytes (DSCP and ECN) in control messages, and
//! the ICMP errors of unconnected sockets through `IP_RECVERR`; on macOS one datagram per
//! `sendmsg` / `recvmsg` with its traffic class, and the ICMP errors of unconnected sockets
//! through an unprivileged ICMP socket) and, hidden, kernel TLS offload (`TCP_ULP`
//! "tls", `SOL_TLS`, NIC TLS offload features through ethtool; akio-tls's `ktls` feature).
//!
//! All `unsafe` in the network stack's hot path lives here, each block with a comment stating the invariant it relies on.
//!
//! Guide: [Architecture](https://lesismal.github.io/akio/en/architecture.html)
//! (中文: [架构](https://lesismal.github.io/akio/zh-CN/architecture.html)).
#![cfg(any(target_os = "linux", target_os = "macos"))]
#![warn(clippy::unwrap_used)]

#[doc(hidden)]
pub mod ffi;
pub mod fs;
mod fswatch;
#[cfg(target_os = "linux")]
mod icmp;
#[cfg(target_os = "macos")]
mod icmp_mac;
mod icmp_packet;
mod iface;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod ktls;
mod net;
pub mod numa;
mod poller;
pub mod process;
mod random;
pub mod terminal;
mod tun;
#[cfg(target_os = "linux")]
mod udp;
#[cfg(target_os = "macos")]
mod udp_mac;
mod waker;

pub use fswatch::{FsEvent, FsWatcher, WatchId};
#[cfg(target_os = "linux")]
pub use icmp::{IcmpReport, enable_recverr, is_icmp_error, recv_icmp};
#[cfg(target_os = "macos")]
pub use icmp_mac::{IcmpListener, icmp_source_matches};
pub use icmp_packet::{IcmpPacket, parse_icmp_error};
#[doc(hidden)]
pub use iface::multicast_send_guard;
pub use iface::{Interface, InterfaceAddr, InterfaceFlags, interfaces, send_to_on};
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub use net::listen_backlog;
pub use net::{
    RecvInfo, accept_stream, buffer_sizes, connect_nonblocking, connect_nonblocking_from,
    connect_unix_nonblocking, dont_fragment, enable_recv_interface, listen, listen_udp,
    listen_unix, listen_with_options, multicast_hops_v6, path_mtu, reset_on_close, sendfile,
    set_backlog, set_buffer_sizes, set_dont_fragment, set_multicast_hops_v6, set_tcp_user_timeout,
    set_unicast_hops_v6, stop_listening, unicast_hops_v6,
};
pub use net::{accept_tcp, set_listener_nodelay};
pub use poller::{Event, Poller, Registry};
#[doc(hidden)]
pub use random::fill_random;
pub use tun::{
    if_add_addr, if_del_addr, if_index, if_is_up, if_mtu, if_set_mtu, if_set_up, read_packet,
    tun_gone, write_packet,
};
#[cfg(target_os = "linux")]
pub use tun::{tun_is_multi_queue, tun_open};
#[cfg(target_os = "macos")]
pub use tun::{utun_name, utun_open};
#[cfg(target_os = "linux")]
pub use udp::{
    Batch, MAX_GSO_BYTES, MAX_GSO_SEGMENTS, RecvBatch, SEND_BATCH, SendBatch, disable_gso,
    ecn_available, enable_ecn, enable_gro, enable_recv_ttl, gro_available, gso_enabled,
    send_to_ecn, send_to_ip, send_to_tos,
};
#[cfg(target_os = "macos")]
pub use udp_mac::{
    ecn_available, enable_ecn, enable_recv_ttl, recv_from_ecn, recv_from_info, recv_from_ip,
    recv_from_tos, send_to_ecn, send_to_ip, send_to_tos,
};
#[cfg(target_os = "linux")]
pub use waker::EventFd;
pub use waker::Waker;
