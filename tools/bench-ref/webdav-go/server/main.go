// The reference WebDAV server for tools/bench/webdav.sh: golang.org/x/net/webdav over a local
// directory (webdav.Dir) with in-memory locks (webdav.NewMemLS), as akio-webdav's
// `webdav-serve` example serves LocalFs with its in-memory locks.
//
//	go run ./server DIR ADDR
package main

import (
	"log"
	"net/http"
	"os"

	"golang.org/x/net/webdav"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: server DIR ADDR")
	}
	h := &webdav.Handler{
		FileSystem: webdav.Dir(os.Args[1]),
		LockSystem: webdav.NewMemLS(),
	}
	log.Printf("webdav on %s", os.Args[2])
	log.Fatal(http.ListenAndServe(os.Args[2], h))
}
