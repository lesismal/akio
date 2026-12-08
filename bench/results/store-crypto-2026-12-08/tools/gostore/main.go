// Go's side of akio-crypto's examples/store_bench.rs: argon2.IDKey, blake2b.Sum512 and
// chacha20poly1305.NewX (fit's store), in the same cases and output units.
package main

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

var sink byte

func timeNs(ms int64, min int, f func()) float64 {
	f()
	start := time.Now()
	n := 0
	for n < min || time.Since(start) < time.Duration(ms)*time.Millisecond {
		f()
		n++
	}
	return float64(time.Since(start).Nanoseconds()) / float64(n)
}

func rate(bytes int, f func()) float64 {
	ns := timeNs(300, 0, func() {
		for i := 0; i < 64; i++ {
			f()
		}
	}) / 64
	return float64(bytes) / ns * 1e3
}

func main() {
	which := ""
	if len(os.Args) > 1 {
		which = os.Args[1]
	}
	pw := []byte("correct horse battery staple")
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = 0x5a
	}
	if which == "once" {
		// One call at fit's setting in a fresh process: the heap is new, as for a store that
		// derives its key once at start-up.
		start := time.Now()
		k := argon2.IDKey(pw, salt, 3, 64*1024, 4, 32)
		fmt.Printf("argon2id once t=3 m=65536 KiB p=4   go %10.3f ms\n", float64(time.Since(start).Nanoseconds())/1e6)
		sink ^= k[0]
		return
	}
	if which == "" || which == "argon2" {
		cases := [][3]uint32{{3, 64 * 1024, 4}, {3, 64 * 1024, 1}, {1, 64 * 1024, 4}, {1, 64 * 1024, 1}, {1, 1024, 4}, {1, 64, 4}}
		for _, c := range cases {
			ms := int64(500)
			if c[1] >= 64*1024 {
				ms = 3000
			}
			ns := timeNs(ms, 5, func() {
				k := argon2.IDKey(pw, salt, c[0], c[1], uint8(c[2]), 32)
				sink ^= k[0]
			})
			fmt.Printf("argon2id t=%d m=%6d KiB p=%d   go %10.3f ms\n", c[0], c[1], c[2], ns/1e6)
		}
	}
	if which == "" || which == "blake2b" {
		for _, n := range []int{64, 256, 1024, 4096, 16 * 1024} {
			data := make([]byte, n)
			r := rate(n, func() {
				s := blake2b.Sum512(data)
				sink ^= s[0]
			})
			fmt.Printf("blake2b-512 %6d B   go %9.1f MB/s\n", n, r)
		}
	}
	if which == "" || which == "xchacha" {
		key := make([]byte, 32)
		x, _ := chacha20poly1305.NewX(key)
		c, _ := chacha20poly1305.New(key)
		xn := make([]byte, 24)
		cn := make([]byte, 12)
		for _, n := range []int{64, 1024, 16 * 1024} {
			buf := make([]byte, n, n+16)
			sx := rate(n, func() { buf = x.Seal(buf[:0], xn, buf[:n], nil) })
			sc := rate(n, func() { buf = c.Seal(buf[:0], cn, buf[:n], nil) })
			msg := x.Seal(nil, xn, make([]byte, n), nil)
			out := make([]byte, 0, n)
			ox := rate(n, func() {
				var err error
				out, err = x.Open(out[:0], xn, msg, nil)
				if err != nil {
					panic(err)
				}
			})
			fmt.Printf("xchacha seal %6d B   go-x %9.1f MB/s   go-chacha %9.1f   open go-x %9.1f\n", n, sx, sc, ox)
		}
	}
	_ = sink
}
