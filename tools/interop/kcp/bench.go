// The kcp-go counterpart of crates/akio-kcp/examples/kcp-bench.rs, in one process over loopback:
//
//	go run . bench bulk MB SIZE CRYPT DATA PARITY   MB megabytes written SIZE bytes at a time to a
//	                                                counting server
//	go run . bench echo SECS CONC CRYPT DATA PARITY echoed 64-byte messages per second, CONC in
//	                                                flight on one session
//
// Both sides run kcptun's fast3 (SetNoDelay(1, 10, 2, 1)), 1024-segment send and receive windows
// and kcp-go's default 1400-byte datagrams (crypt and FEC headers included), as kcp-bench gives
// akio-kcp. CRYPT: plain (no crypt layer), none, xor, aes, aes-128, aes-128-gcm. CPU is the
// process's user + system time (getrusage) over the measured interval, client and server together.
package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

func benchTune(s *kcp.UDPSession) {
	s.SetNoDelay(1, 10, 2, 1)
	s.SetWindowSize(1024, 1024)
	s.SetMtu(1400)
}

func cpuSecs() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		fail(err)
	}
	tv := func(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)/1e6 }
	return tv(ru.Utime) + tv(ru.Stime)
}

type benchOpts struct {
	crypt        string
	data, parity int
}

func (o benchOpts) label() string {
	return fmt.Sprintf("%s fec %d/%d", o.crypt, o.data, o.parity)
}

// benchPair listens on a loopback port, dials it and returns both ends, tuned.
func benchPair(o benchOpts) (client, server *kcp.UDPSession) {
	l, err := kcp.ListenWithOptions("127.0.0.1:0", block(o.crypt), o.data, o.parity)
	if err != nil {
		fail(err)
	}
	accepted := make(chan *kcp.UDPSession, 1)
	go func() {
		s, err := l.AcceptKCP()
		if err != nil {
			fail(err)
		}
		benchTune(s)
		accepted <- s
	}()
	c, err := kcp.DialWithOptions(l.Addr().String(), block(o.crypt), o.data, o.parity)
	if err != nil {
		fail(err)
	}
	benchTune(c)
	// The listener sees the session with its first datagram.
	if _, err := c.Write([]byte{0}); err != nil {
		fail(err)
	}
	s := <-accepted
	one := make([]byte, 1)
	if _, err := io.ReadFull(s, one); err != nil {
		fail(err)
	}
	return c, s
}

func bench(a []string) {
	if len(a) < 6 {
		fmt.Println("usage: bench bulk MB SIZE CRYPT DATA PARITY | bench echo SECS CONC CRYPT DATA PARITY")
		os.Exit(2)
	}
	n1, _ := strconv.Atoi(a[1])
	n2, _ := strconv.Atoi(a[2])
	data, _ := strconv.Atoi(a[4])
	parity, _ := strconv.Atoi(a[5])
	o := benchOpts{a[3], data, parity}
	switch a[0] {
	case "bulk":
		benchBulk(n1, n2, o)
	case "echo":
		benchEcho(n1, n2, o)
	default:
		fail(fmt.Errorf("unknown bench %q", a[0]))
	}
}

func benchBulk(mb, size int, o benchOpts) {
	c, s := benchPair(o)
	total := int64(mb) << 20
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 64<<10)
		var got int64
		for got < total {
			n, err := s.Read(buf)
			if err != nil {
				fail(err)
			}
			got += int64(n)
		}
		close(done)
	}()
	msg := make([]byte, size)
	for i := range msg {
		msg[i] = 0x5a
	}
	snmp0 := kcp.DefaultSnmp.Copy()
	cpu0 := cpuSecs()
	start := time.Now()
	var sent int64
	for sent < total {
		if _, err := c.Write(msg); err != nil {
			fail(err)
		}
		sent += int64(size)
	}
	select {
	case <-done:
	case <-time.After(120 * time.Second):
		fail(fmt.Errorf("not all delivered"))
	}
	el := time.Since(start).Seconds()
	cpu := cpuSecs() - cpu0
	sn := kcp.DefaultSnmp.Copy()
	fmt.Printf("kcp-go bulk: %d MB in %d-byte messages in %.2fs = %.0f Mbit/s (blocking Write, %d segments out (data + ACK, both sides), %d retransmitted) [%s] cpu %.2fs = %.2f ms/MB\n",
		mb, size, el, float64(sent*8)/el/1e6,
		sn.OutSegs-snmp0.OutSegs, sn.RetransSegs-snmp0.RetransSegs,
		o.label(), cpu, cpu*1e3*float64(1<<20)/float64(sent))
}

func benchEcho(secs, conc int, o benchOpts) {
	c, s := benchPair(o)
	go func() { _, _ = io.Copy(s, s) }()
	msg := make([]byte, 64)
	for i := range msg {
		msg[i] = 7
	}
	got := make([]byte, 64)
	cpu0 := cpuSecs()
	for i := 0; i < conc; i++ {
		if _, err := c.Write(msg); err != nil {
			fail(err)
		}
	}
	start := time.Now()
	end := start.Add(time.Duration(secs) * time.Second)
	var n int64
	for time.Now().Before(end) {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, got); err != nil {
			fail(fmt.Errorf("echo stalled: %w", err))
		}
		n++
		if _, err := c.Write(msg); err != nil {
			fail(err)
		}
	}
	el := time.Since(start).Seconds()
	cpu := cpuSecs() - cpu0
	fmt.Printf("kcp-go echo: %d in %.1fs = %.0f msg/s (%d in flight) [%s] cpu %.2fs = %.2f us/msg\n",
		n, el, float64(n)/el, conc, o.label(), cpu, cpu*1e6/float64(max(n, 1)))
}
