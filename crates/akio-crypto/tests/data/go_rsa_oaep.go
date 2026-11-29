// Prints RSA-OAEP vectors for akio-crypto from Go's crypto/rsa (what fit's MySQL client uses):
// each ciphertext made with a fixed seed, so the encoding can be compared byte for byte.
// Output: tests/data/go_rsa_oaep.txt.
//
//	go run go_rsa_oaep.go > go_rsa_oaep.txt
package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
)

func pat(n int, mul, add byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)*mul + add
	}
	return b
}

func h(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return fmt.Sprintf("%x", b)
}

func main() {
	fmt.Printf("# Go %s crypto/rsa, from go_rsa_oaep.go in this directory.\n", "1.27")
	fmt.Println("# oaep key_file hash seed label message ciphertext (rsa.EncryptOAEP, the seed as its randomness)")
	hashes := []struct {
		name string
		h    crypto.Hash
	}{{"sha1", crypto.SHA1}, {"sha256", crypto.SHA256}, {"sha384", crypto.SHA384}, {"sha512", crypto.SHA512}}
	for _, file := range []string{"rsa2048_test_key.pem", "rsa3072_test_key.pem", "rsa4096_test_key.pem"} {
		text, err := os.ReadFile(file)
		if err != nil {
			panic(err)
		}
		block, _ := pem.Decode(text)
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			panic(err)
		}
		pub := &key.(*rsa.PrivateKey).PublicKey
		k := pub.Size()
		for i, hh := range hashes {
			hl := hh.h.Size()
			max := k - 2*hl - 2
			for j, c := range []struct{ label, msg []byte }{
				{nil, nil},
				{nil, []byte("password\x00")},
				{[]byte("label"), pat(20, 7, 3)},
				{pat(33, 5, 1), pat(max, 3, byte(i))},
			} {
				seed := pat(hl, byte(11+j), byte(i+j))
				ct, err := rsa.EncryptOAEP(hh.h.New(), bytes.NewReader(seed), pub, c.msg, c.label)
				if err != nil {
					panic(err)
				}
				fmt.Printf("oaep %s %s %s %s %s %s\n", file, hh.name, h(seed), h(c.label), h(c.msg), h(ct))
			}
		}
	}
}
