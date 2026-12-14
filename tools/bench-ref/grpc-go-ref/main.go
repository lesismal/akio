// Reference gRPC server (grpc-go + google.golang.org/protobuf) for the akio gRPC benchmark
// (M15-T15):
//
//	grpc-go-ref <addr> <threads> [--raw]
//
// Serves `bench.Echo` from `crates/akio-grpc/proto/bench_echo.proto` with `GOMAXPROCS=threads`:
//   - Default mode: unmodified built-in grpc-go `proto` CodecV2; `/bench.Echo/Unary` decodes
//     `*echopb.EchoMessage`, increments `Id` by 1, and encodes the reply.
//   - `--raw` mode: registers a pass-through `CodecV2` for `/bench.Echo/Raw` (no protobuf
//     decode/encode), isolating protobuf codec cost without altering default-mode `/Unary`.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strconv"

	"grpcref/echopb"

	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
)

type echoSvc interface{}

func unaryHandler(_ any, _ context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
	in := new(echopb.EchoMessage)
	if err := dec(in); err != nil {
		return nil, err
	}
	in.Id++
	return in, nil
}

func rawHandler(_ any, _ context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
	var in []byte
	if err := dec(&in); err != nil {
		return nil, err
	}
	return &in, nil
}

var echoServiceDesc = grpc.ServiceDesc{
	ServiceName: "bench.Echo",
	HandlerType: (*echoSvc)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "Unary", Handler: unaryHandler},
		{MethodName: "Raw", Handler: rawHandler},
	},
}

// rawCodecV2 passes `*[]byte` through without protobuf marshaling/unmarshaling. Registered ONLY
// when `--raw` is passed so `/bench.Echo/Unary` uses grpc-go's stock built-in protobuf CodecV2.
type rawCodecV2 struct{}

func (rawCodecV2) Marshal(v any) (mem.BufferSlice, error) {
	b := *(v.(*[]byte))
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}

func (rawCodecV2) Unmarshal(data mem.BufferSlice, v any) error {
	p := v.(*[]byte)
	*p = data.Materialize()
	return nil
}

func (rawCodecV2) Name() string { return "proto" }

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "usage: grpc-go-ref <addr> <threads> [--raw]\n")
		os.Exit(2)
	}
	addr := os.Args[1]
	threads, err := strconv.Atoi(os.Args[2])
	if err != nil || threads <= 0 {
		log.Fatalf("invalid threads %q", os.Args[2])
	}
	rawMode := len(os.Args) > 3 && os.Args[3] == "--raw"

	runtime.GOMAXPROCS(threads)
	if rawMode {
		encoding.RegisterCodecV2(rawCodecV2{})
	}

	lis, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}
	srv := grpc.NewServer()
	srv.RegisterService(&echoServiceDesc, struct{}{})
	fmt.Printf("listening on %s\n", lis.Addr())
	if err := srv.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
