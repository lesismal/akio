#!/usr/bin/env python3
"""libtorrent (python3-libtorrent 2.0.x) side of the BitTorrent client benchmark (M15-T26).

    lt-bench.py seed  <torrent> <data-dir> <port>
        seed until killed; prints "lt seeding on 127.0.0.1:<port>" once ready
    lt-bench.py leech <torrent> <data-dir> <port> <seeder-host:port> [--timeout seconds]
        download from that seeder and print, then exit 0:
        complete: <bytes> bytes in <secs>s (<MiB/s> MiB/s)

Session settings as tools/interop/bittorrent/lt.py: listen on 127.0.0.1, TCP only (no uTP),
encryption disabled, no DHT / LSD / UPnP / NAT-PMP, no tracker, one peer address. The seeder
uses libtorrent's seed_mode (the files are trusted complete), so it seeds at once; the leecher
is timed from add_torrent to is_seeding (both peers' work, hashing included), the same span
the akio side (`bt-interop leech`) times.
"""
import sys
import time

import libtorrent as lt


def session(port):
    settings = {
        "listen_interfaces": "127.0.0.1:%d" % port,
        "enable_dht": False,
        "enable_lsd": False,
        "enable_upnp": False,
        "enable_natpmp": False,
        "allow_multiple_connections_per_ip": True,
        "enable_outgoing_tcp": True,
        "enable_incoming_tcp": True,
        "enable_outgoing_utp": False,
        "enable_incoming_utp": False,
        "out_enc_policy": lt.enc_policy.disabled,
        "in_enc_policy": lt.enc_policy.disabled,
        "allowed_enc_level": lt.enc_level.both,
        "alert_mask": lt.alert.category_t.error_notification,
        "user_agent": "libtorrent-bench",
    }
    return lt.session(settings)


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("seed", "leech"):
        sys.exit(__doc__)
    cmd, torrent, save, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    sess = session(port)
    params = lt.add_torrent_params()
    params.ti = lt.torrent_info(torrent)
    params.save_path = save
    if cmd == "seed":
        params.flags |= lt.torrent_flags.seed_mode
        h = sess.add_torrent(params)
        while True:
            st = h.status()
            if st.is_seeding:
                print("lt seeding on 127.0.0.1:%d" % port, flush=True)
                break
            time.sleep(0.02)
        while True:
            time.sleep(1)
    peer = sys.argv[5]
    timeout = 120.0
    a = sys.argv[6:]
    i = 0
    while i < len(a):
        if a[i] == "--timeout":
            timeout = float(a[i + 1])
            i += 1
        else:
            sys.exit("unknown option " + a[i])
        i += 1
    h = sess.add_torrent(params)
    host, p = peer.rsplit(":", 1)
    h.connect_peer((host, int(p)))
    start = time.time()
    while True:
        st = h.status()
        if st.is_seeding:
            secs = time.time() - start
            n = st.total_wanted
            print(
                "complete: %d bytes in %.2fs (%.1f MiB/s)"
                % (n, secs, n / secs / 1048576.0),
                flush=True,
            )
            return
        if time.time() - start > timeout:
            sys.exit(
                "lt timed out: state=%s progress=%.3f peers=%d"
                % (st.state, st.progress, st.num_peers)
            )
        time.sleep(0.005)


if __name__ == "__main__":
    main()
