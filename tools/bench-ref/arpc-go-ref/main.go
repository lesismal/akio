// Reference Go arpc server (github.com/lesismal/arpc) for the akio-arpc benchmark (M15-T17):
//
//	arpc-go-ref <addr> <threads> [--inline | --default | --writev | --sync-write]
//
// Serves `/echo` on the arpc wire format with `GOMAXPROCS=threads` and logging silenced:
//   - `--inline` (default): apples-to-apples configuration matching `akio-arpc`'s inline handler
//     and pooled/batched I/O: `SetAsyncResponse(false)`, `EnablePool(true)`,
//     `SetRecvBufferSize(65536)`, `SetSendBufferSize(65536)`, and `TCP_NODELAY`.
//   - `--default`: stock `arpc.NewServer()` defaults (`AsyncResponse=true` goroutine per request,
//     no buffer pool, 8 KiB recv buffer, `SendBufferSize=0`, Nagle enabled).
//   - `--writev`: inline + pool + `SetAsyncWritev(true)` + `TCP_NODELAY`.
//   - `--sync-write`: inline + pool + `SetAsyncWrite(false)` + `TCP_NODELAY`.
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strconv"

	"github.com/lesismal/arpc"
	arpclog "github.com/lesismal/arpc/log"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "usage: arpc-go-ref <addr> <threads> [--inline|--default|--writev|--sync-write]\n")
		os.Exit(2)
	}
	addr := os.Args[1]
	threads, err := strconv.Atoi(os.Args[2])
	if err != nil || threads <= 0 {
		log.Fatalf("invalid threads %q", os.Args[2])
	}
	mode := "--inline"
	if len(os.Args) > 3 {
		mode = os.Args[3]
	}

	runtime.GOMAXPROCS(threads)
	arpclog.SetLevel(arpclog.LevelNone)

	srv := arpc.NewServer()
	switch mode {
	case "--inline":
		srv.Handler.SetAsyncResponse(false)
		srv.Handler.EnablePool(true)
		srv.Handler.SetRecvBufferSize(65536)
		srv.Handler.SetSendBufferSize(65536)
		srv.Handler.HandleConnected(setTCPNoDelay)
	case "--writev":
		srv.Handler.SetAsyncResponse(false)
		srv.Handler.EnablePool(true)
		srv.Handler.SetRecvBufferSize(65536)
		srv.Handler.SetAsyncWritev(true)
		srv.Handler.HandleConnected(setTCPNoDelay)
	case "--sync-write":
		srv.Handler.SetAsyncResponse(false)
		srv.Handler.EnablePool(true)
		srv.Handler.SetRecvBufferSize(65536)
		srv.Handler.SetAsyncWrite(false)
		srv.Handler.HandleConnected(setTCPNoDelay)
	case "--default":
		// Keep stock arpc.NewServer() settings untouched.
	default:
		log.Fatalf("unknown mode %q (expected --inline, --default, --writev, or --sync-write)", mode)
	}

	srv.Handler.Handle("/echo", func(ctx *arpc.Context) {
		_ = ctx.Write(ctx.Body())
	})

	lis, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}
	fmt.Printf("listening on %s\n", lis.Addr())
	if err := srv.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

func setTCPNoDelay(c *arpc.Client) {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
}
