// pion-bench — in-memory DTLS 1.2 records and handshakes with pion/dtls v3, the Go reference
// for akio-dtls's dtls-bench and dtls-hs-bench.
//
//	pion-bench records <payload> <n> <aes128|chacha>
//	pion-bench handshakes <n>
//
// One process, no sockets: the two pion connections sit on two PacketConns that pass datagrams
// through channels, so the measurement is the record layer and the handshake only, as akio's
// examples and openssl-bench measure them. pion/dtls v3 is DTLS 1.2 (ECDSA P-256 self-signed,
// ECDHE, AES-128-GCM or ChaCha20-Poly1305).
//
// Like the other two tools it runs one thread at a time: GOMAXPROCS(1) puts every goroutine of
// the process on one OS thread (the Go runtime keeps its own background threads). The client
// and the server are two goroutines that take turns on that thread, where akio and OpenSSL run
// both ends in sequence on the one thread.
//
// The server does not ask for a HelloVerifyRequest (InsecureSkipVerifyHello), as akio's
// dtls-hs-bench sets `with_hello_verify(false)` and openssl-bench leaves SSL_OP_COOKIE_EXCHANGE
// off: the handshake measured is the same one-flight shape in all three.
//
// One measurement per invocation, printed as
//   pion <op> dtls1.2 <suite> <payload> <rate> <MB/s>
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/pion/dtls/v3"
)

type memAddr string

func (a memAddr) Network() string { return "mem" }
func (a memAddr) String() string  { return string(a) }

type packet struct {
	data []byte
	from net.Addr
}

// memConn is a net.PacketConn whose datagrams go to its peer over a pair of channels.
type memConn struct {
	local, remote net.Addr
	in, out       chan packet
	mu            sync.Mutex
	readDeadline  time.Time
	closed        chan struct{}
	once          sync.Once
}

func newMemPair(aAddr, bAddr string) (*memConn, *memConn) {
	a2b := make(chan packet, 1024)
	b2a := make(chan packet, 1024)
	a := &memConn{local: memAddr(aAddr), remote: memAddr(bAddr), in: b2a, out: a2b, closed: make(chan struct{})}
	b := &memConn{local: memAddr(bAddr), remote: memAddr(aAddr), in: a2b, out: b2a, closed: make(chan struct{})}
	return a, b
}

func (c *memConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	dl := c.readDeadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt := <-c.in:
		return copy(p, pkt.data), pkt.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *memConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	buf := make([]byte, len(p))
	copy(buf, p)
	select {
	case c.out <- packet{buf, c.local}:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *memConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *memConn) LocalAddr() net.Addr  { return c.local }
func (c *memConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}
func (c *memConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

func fail(what string, err error) {
	fmt.Fprintf(os.Stderr, "pion-bench: %s: %v\n", what, err)
	os.Exit(1)
}

// selfSigned is an ECDSA P-256 self-signed certificate, the key type akio's
// Identity::generate_self_signed makes.
func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fail("key", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pion-bench"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		fail("certificate", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func suite(arg string) (dtls.CipherSuiteID, string) {
	switch arg {
	case "aes128":
		return dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "ECDHE-ECDSA-AES128-GCM-SHA256"
	case "chacha":
		return dtls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, "ECDHE-ECDSA-CHACHA20-POLY1305"
	}
	fail("suite", errors.New("aes128 or chacha"))
	return 0, ""
}

// connect runs one handshake between a client and a server over a fresh in-memory pair.
func connect(cert tls.Certificate, id dtls.CipherSuiteID) (*dtls.Conn, *dtls.Conn, error) {
	ca, cb := newMemPair("192.0.2.1:5000", "192.0.2.2:6000")
	ccfg := &dtls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true,
		CipherSuites:       []dtls.CipherSuiteID{id},
	}
	scfg := &dtls.Config{
		Certificates: []tls.Certificate{cert},
		CipherSuites: []dtls.CipherSuiteID{id},
		// No HelloVerifyRequest: the handshake is the one-flight shape akio and OpenSSL run.
		InsecureSkipVerifyHello: true,
	}
	var wg sync.WaitGroup
	var client, server *dtls.Conn
	var cerr, serr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		c, err := dtls.Client(ca, cb.LocalAddr(), ccfg)
		if err == nil {
			// pion's Client/Server only build the Conn: the handshake runs on the first
			// Handshake/Read/Write, so it is done here, on both sides at once.
			err = c.Handshake()
		}
		client, cerr = c, err
	}()
	go func() {
		defer wg.Done()
		s, err := dtls.Server(cb, ca.LocalAddr(), scfg)
		if err == nil {
			err = s.Handshake()
		}
		server, serr = s, err
	}()
	wg.Wait()
	if cerr != nil {
		if server != nil {
			server.Close()
		}
		return nil, nil, fmt.Errorf("client: %w", cerr)
	}
	if serr != nil {
		if client != nil {
			client.Close()
		}
		return nil, nil, fmt.Errorf("server: %w", serr)
	}
	return client, server, nil
}

func main() {
	if len(os.Args) < 2 {
		fail("usage", errors.New("pion-bench records <payload> <n> <aes128|chacha> | handshakes <n>"))
	}
	// One OS thread for the whole process, like the other two tools (see the package comment).
	runtime.GOMAXPROCS(1)
	cert := selfSigned()
	switch os.Args[1] {
	case "records":
		if len(os.Args) != 5 {
			fail("usage", errors.New("records <payload> <n> <aes128|chacha>"))
		}
		var size int
		var n int
		if _, err := fmt.Sscanf(os.Args[2], "%d", &size); err != nil {
			fail("payload", err)
		}
		if _, err := fmt.Sscanf(os.Args[3], "%d", &n); err != nil {
			fail("n", err)
		}
		id, name := suite(os.Args[4])
		client, server, err := connect(cert, id)
		if err != nil {
			fail("handshake", err)
		}
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = 0x5a
		}
		buf := make([]byte, size)
		t0 := time.Now()
		for i := 0; i < n; i++ {
			if _, err := client.Write(payload); err != nil {
				fail("write", err)
			}
			got, err := server.Read(buf)
			if err != nil || got != size {
				fail("read", fmt.Errorf("got %d, %v", got, err))
			}
		}
		took := time.Since(t0).Seconds()
		client.Close()
		server.Close()
		fmt.Printf("pion records dtls1.2 %s %d %.0f %.1f\n", name, size, float64(n)/took,
			float64(n)*float64(size)/took/1e6)

	case "handshakes":
		if len(os.Args) != 3 {
			fail("usage", errors.New("handshakes <n>"))
		}
		var n int
		if _, err := fmt.Sscanf(os.Args[2], "%d", &n); err != nil {
			fail("n", err)
		}
		id, _ := suite("aes128")
		t0 := time.Now()
		for i := 0; i < n; i++ {
			client, server, err := connect(cert, id)
			if err != nil {
				fail("handshake", err)
			}
			client.Close()
			server.Close()
		}
		took := time.Since(t0).Seconds()
		fmt.Printf("pion handshakes dtls1.2 full 0 %.0f 0\n", float64(n)/took)

	default:
		fail("mode", errors.New("records or handshakes"))
	}
}
