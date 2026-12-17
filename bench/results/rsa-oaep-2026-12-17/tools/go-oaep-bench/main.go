// go-oaep-bench — Go crypto/rsa RSA-OAEP reference for akio-crypto (ADR-203, akit A329;
// bench/results/rsa-oaep-2026-12-17). fit's MySQL client uses Go's rsa.EncryptOAEP.
//
//	go-oaep-bench --check
//	go-oaep-bench <case> [ms=500]
//	go-oaep-bench [all] [ms=500]
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"hash"
	"os"
	"runtime"
	"strconv"
	"time"
)

var sink byte

const goVec2048Sha1Hex = "" +
	"5db12eca3c5cb3d2ecd7a0776c64f30a6346f8f326c932ae4e716e4248535663" +
	"59a3b07757b5c9600027a7f03179a7875409cd7b486031bf53657c2f2d0079e2" +
	"da4571e2e1874fb84b2abcedca5a144545a72eb1b2688e2f9fff3231cabf50bc" +
	"6057d97f721bb28b60fe5c7980965daaef5ba455bd0d5d900376f959b1a58914" +
	"9852dbc972c153a94dce6a04e39ca3e674943210deebd984da278eb89ef324fc" +
	"4498435249c0d27a43411727c1c719ed02e69011cd710f87b0aef1e441eb8225" +
	"c40276739c39217b2c3e734a3b604b851fbfe531466c792afed1fe044af4baee" +
	"5cd8e825e1819308afb2d31b41e75f98a198c19d881f388296b3aa5a830f6fe7"

const goVec2048Sha256Hex = "" +
	"7981e4602fb3b506cbb16325f11fe2abb4877359bce5fa4872bdc3f39139db05" +
	"c1163e9168fd35c87e4a35742a08458383cd83094688934edf148c5aa5e9cc01" +
	"6c41bfb1c57418527fd542a02996d20095379bea85ca6dda0fc5e34ab7f96ca6" +
	"7d9e4976bedfa4ab8fe96b94749592237286e6779a927d40dadb51c50e50af21" +
	"cd900447ed53dd98047e5d18816b7a6780431571b1a9e26e62371230131a7af2" +
	"7750e964dd975d6f57d44a776821bd3eb8ff547a65b319a8a17c093f8a5566fe" +
	"90b289efc005f11dac586dbc98293d2e72bbb517f71805510b55666b9fe02570" +
	"20b1830f9118019d4750c336813031d6505326398afd37592afd3e8b8a5c1de9"

var allCases = []string{
	"rsa2048_enc_sha1",
	"rsa2048_enc_sha256",
	"rsa2048_dec_sha1",
	"rsa2048_dec_sha256",
	"rsa4096_enc_sha1",
	"rsa4096_enc_sha256",
	"rsa4096_dec_sha1",
	"rsa4096_dec_sha256",
	"rsa2048_pem_enc_sha1",
}

func must(err error, what string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-oaep-bench: %s: %v\n", what, err)
		os.Exit(1)
	}
}

func loadKey(envName, defPath string) *rsa.PrivateKey {
	path := os.Getenv(envName)
	if path == "" {
		path = defPath
	}
	data, err := os.ReadFile(path)
	must(err, "read "+path)
	block, _ := pem.Decode(data)
	if block == nil {
		must(fmt.Errorf("no PEM block"), "pem.Decode")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	must(err, "ParsePKCS8PrivateKey")
	rk, ok := key.(*rsa.PrivateKey)
	if !ok {
		must(fmt.Errorf("not RSA private key"), "type assert")
	}
	return rk
}

func spkiPEM(k *rsa.PrivateKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	must(err, "MarshalPKIXPublicKey")
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	must(err, "hex.DecodeString")
	return b
}

func runCheck(k2048, k4096 *rsa.PrivateKey, pub2048PEM, msg []byte) {
	pt1, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, k2048, unhex(goVec2048Sha1Hex), nil)
	must(err, "decrypt Go 2048 SHA-1 vector")
	if !bytes.Equal(pt1, []byte("password\x00")) {
		must(fmt.Errorf("mismatch"), "Go 2048 SHA-1 vector")
	}
	pt256, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, k2048, unhex(goVec2048Sha256Hex), nil)
	must(err, "decrypt Go 2048 SHA-256 vector")
	if !bytes.Equal(pt256, []byte("password\x00")) {
		must(fmt.Errorf("mismatch"), "Go 2048 SHA-256 vector")
	}

	for _, k := range []*rsa.PrivateKey{k2048, k4096} {
		for _, newH := range []func() hash.Hash{sha1.New, sha256.New} {
			ct, err := rsa.EncryptOAEP(newH(), rand.Reader, &k.PublicKey, msg, nil)
			must(err, "check EncryptOAEP")
			pt, err := rsa.DecryptOAEP(newH(), rand.Reader, k, ct, nil)
			must(err, "check DecryptOAEP")
			if !bytes.Equal(pt, msg) {
				must(fmt.Errorf("roundtrip mismatch"), "check")
			}
		}
	}

	blk, _ := pem.Decode(pub2048PEM)
	if blk == nil {
		must(fmt.Errorf("pem decode"), "pem check")
	}
	parsed, err := x509.ParsePKIXPublicKey(blk.Bytes)
	must(err, "ParsePKIXPublicKey")
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, parsed.(*rsa.PublicKey), msg, nil)
	must(err, "pem check EncryptOAEP")
	pt, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, k2048, ct, nil)
	must(err, "pem check DecryptOAEP")
	if !bytes.Equal(pt, msg) {
		must(fmt.Errorf("pem roundtrip mismatch"), "pem check")
	}

	sum := sha256.Sum256(pub2048PEM)
	fmt.Printf("go check=OK spki_pem_sha256=%x rsa2048_bits=%d rsa4096_bits=%d version=%s gomaxprocs=%d\n",
		sum, k2048.N.BitLen(), k4096.N.BitLen(), runtime.Version(), runtime.GOMAXPROCS(0))
}

func bench(caseName string, ms int64, fn func()) {
	for i := 0; i < 5; i++ {
		fn()
	}
	target := time.Duration(ms) * time.Millisecond
	t0 := time.Now()
	var ops uint64
	for time.Since(t0) < target || ops < 10 {
		fn()
		ops++
	}
	elapsed := time.Since(t0).Seconds()
	opsPerS := float64(ops) / elapsed
	usPerOp := elapsed * 1e6 / float64(ops)
	fmt.Printf("rsa-oaep-bench tool=go case=%s ops=%d elapsed_s=%.6f ops_per_s=%.1f us_per_op=%.3f\n",
		caseName, ops, elapsed, opsPerS, usPerOp)
}

func runCase(c string, ms int64, k2048, k4096 *rsa.PrivateKey, pub2048PEM, msg []byte) {
	switch c {
	case "rsa2048_enc_sha1":
		h := sha1.New()
		bench(c, ms, func() {
			ct, err := rsa.EncryptOAEP(h, rand.Reader, &k2048.PublicKey, msg, nil)
			must(err, c)
			sink ^= ct[0]
		})
	case "rsa2048_enc_sha256":
		h := sha256.New()
		bench(c, ms, func() {
			ct, err := rsa.EncryptOAEP(h, rand.Reader, &k2048.PublicKey, msg, nil)
			must(err, c)
			sink ^= ct[0]
		})
	case "rsa2048_dec_sha1":
		h := sha1.New()
		ct, err := rsa.EncryptOAEP(h, rand.Reader, &k2048.PublicKey, msg, nil)
		must(err, "prep "+c)
		bench(c, ms, func() {
			pt, err := rsa.DecryptOAEP(h, rand.Reader, k2048, ct, nil)
			must(err, c)
			sink ^= pt[0]
		})
	case "rsa2048_dec_sha256":
		h := sha256.New()
		ct, err := rsa.EncryptOAEP(h, rand.Reader, &k2048.PublicKey, msg, nil)
		must(err, "prep "+c)
		bench(c, ms, func() {
			pt, err := rsa.DecryptOAEP(h, rand.Reader, k2048, ct, nil)
			must(err, c)
			sink ^= pt[0]
		})
	case "rsa4096_enc_sha1":
		h := sha1.New()
		bench(c, ms, func() {
			ct, err := rsa.EncryptOAEP(h, rand.Reader, &k4096.PublicKey, msg, nil)
			must(err, c)
			sink ^= ct[0]
		})
	case "rsa4096_enc_sha256":
		h := sha256.New()
		bench(c, ms, func() {
			ct, err := rsa.EncryptOAEP(h, rand.Reader, &k4096.PublicKey, msg, nil)
			must(err, c)
			sink ^= ct[0]
		})
	case "rsa4096_dec_sha1":
		h := sha1.New()
		ct, err := rsa.EncryptOAEP(h, rand.Reader, &k4096.PublicKey, msg, nil)
		must(err, "prep "+c)
		bench(c, ms, func() {
			pt, err := rsa.DecryptOAEP(h, rand.Reader, k4096, ct, nil)
			must(err, c)
			sink ^= pt[0]
		})
	case "rsa4096_dec_sha256":
		h := sha256.New()
		ct, err := rsa.EncryptOAEP(h, rand.Reader, &k4096.PublicKey, msg, nil)
		must(err, "prep "+c)
		bench(c, ms, func() {
			pt, err := rsa.DecryptOAEP(h, rand.Reader, k4096, ct, nil)
			must(err, c)
			sink ^= pt[0]
		})
	case "rsa2048_pem_enc_sha1":
		h := sha1.New()
		bench(c, ms, func() {
			blk, _ := pem.Decode(pub2048PEM)
			if blk == nil {
				must(fmt.Errorf("no PEM block"), c)
			}
			parsed, err := x509.ParsePKIXPublicKey(blk.Bytes)
			must(err, c)
			ct, err := rsa.EncryptOAEP(h, rand.Reader, parsed.(*rsa.PublicKey), msg, nil)
			must(err, c)
			sink ^= ct[0]
		})
	default:
		fmt.Fprintf(os.Stderr, "go-oaep-bench: unknown case '%s'\n", c)
		os.Exit(2)
	}
}

func main() {
	runtime.GOMAXPROCS(1)
	k2048 := loadKey("KEY2048", "crates/akio-crypto/tests/data/rsa2048_test_key.pem")
	k4096 := loadKey("KEY4096", "crates/akio-crypto/tests/data/rsa4096_test_key.pem")
	pub2048PEM := spkiPEM(k2048)
	msg := bytes.Repeat([]byte{0x5a}, 32)

	mode := "all"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if mode == "--check" {
		runCheck(k2048, k4096, pub2048PEM, msg)
		return
	}
	var ms int64 = 500
	if len(os.Args) > 2 {
		if v, err := strconv.ParseInt(os.Args[2], 10, 64); err == nil && v > 0 {
			ms = v
		}
	}
	if mode == "all" {
		for _, c := range allCases {
			runCase(c, ms, k2048, k4096, pub2048PEM, msg)
		}
	} else {
		runCase(mode, ms, k2048, k4096, pub2048PEM, msg)
	}
}
