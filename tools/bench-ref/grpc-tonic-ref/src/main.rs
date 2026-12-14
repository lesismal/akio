//! Reference gRPC server (`tonic` + `prost`) for the akio gRPC benchmark (M15-T15):
//! `grpc-tonic-ref <addr> <threads>`
//!
//! Serves `bench.Echo` from `crates/akio-grpc/proto/bench_echo.proto`:
//! * `/bench.Echo/Unary`: decodes `EchoMessage` with `prost` via `tonic_prost::ProstCodec`,
//!   increments `id` by 1, and encodes the reply `EchoMessage`.
//! * `/bench.Echo/Raw`: echoes raw request bytes via a zero-copy `Bytes` codec without protobuf
//!   decode/encode (isolates protobuf codec cost on the gRPC path).
//!
//! Uses `tonic::transport::Server` with `tcp_nodelay(true)` (matching `akio` and `grpc-go`) and
//! `threads` Tokio worker threads.

use std::{
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, BufMut, Bytes};
use tonic::{
    body::Body,
    codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder},
    server::{Grpc, NamedService, UnaryService},
    transport::Server,
    Request, Response, Status,
};
use tonic_prost::ProstCodec;
use tower_service::Service;

/// `bench.EchoMessage` (proto3), matching `crates/akio-grpc/proto/bench_echo.proto`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct EchoMessage {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(int64, tag = "2")]
    pub timestamp: i64,
    #[prost(string, tag = "3")]
    pub tag: String,
    #[prost(bytes = "vec", tag = "4")]
    pub payload: Vec<u8>,
}

/// Pass-through codec for `/bench.Echo/Raw` (no protobuf decode/encode).
#[derive(Clone, Copy, Default)]
struct RawCodec;

#[derive(Clone, Copy, Default)]
struct RawEncoder;

#[derive(Clone, Copy, Default)]
struct RawDecoder;

impl Encoder for RawEncoder {
    type Item = Bytes;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        dst.put_slice(&item);
        Ok(())
    }
}

impl Decoder for RawDecoder {
    type Item = Bytes;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        let len = src.remaining();
        Ok(Some(src.copy_to_bytes(len)))
    }
}

impl Codec for RawCodec {
    type Encode = Bytes;
    type Decode = Bytes;
    type Encoder = RawEncoder;
    type Decoder = RawDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        RawEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        RawDecoder
    }
}

#[derive(Clone, Copy)]
struct UnarySvc;

impl UnaryService<EchoMessage> for UnarySvc {
    type Response = EchoMessage;
    type Future = std::future::Ready<Result<Response<Self::Response>, Status>>;

    fn call(&mut self, req: Request<EchoMessage>) -> Self::Future {
        let mut msg = req.into_inner();
        msg.id = msg.id.wrapping_add(1);
        std::future::ready(Ok(Response::new(msg)))
    }
}

#[derive(Clone, Copy)]
struct RawSvc;

impl UnaryService<Bytes> for RawSvc {
    type Response = Bytes;
    type Future = std::future::Ready<Result<Response<Self::Response>, Status>>;

    fn call(&mut self, req: Request<Bytes>) -> Self::Future {
        std::future::ready(Ok(Response::new(req.into_inner())))
    }
}

#[derive(Clone, Copy)]
struct EchoServer;

impl NamedService for EchoServer {
    const NAME: &'static str = "bench.Echo";
}

impl Service<http::Request<Body>> for EchoServer {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        match req.uri().path() {
            "/bench.Echo/Unary" => Box::pin(async move {
                let codec = ProstCodec::<EchoMessage, EchoMessage>::default();
                let mut grpc = Grpc::new(codec);
                Ok(grpc.unary(UnarySvc, req).await)
            }),
            "/bench.Echo/Raw" => Box::pin(async move {
                let mut grpc = Grpc::new(RawCodec);
                Ok(grpc.unary(RawSvc, req).await)
            }),
            _ => Box::pin(async move {
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "12")
                    .body(Body::empty())
                    .expect("unimplemented response");
                Ok(resp)
            }),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("usage: grpc-tonic-ref <addr> <threads>");
        std::process::exit(2);
    }
    let addr: SocketAddr = args[0].parse().expect("address");
    let threads: usize = args[1].parse().expect("threads");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async move {
        println!("listening on {addr}");
        Server::builder()
            .tcp_nodelay(true)
            .add_service(EchoServer)
            .serve(addr)
            .await
            .expect("tonic serve");
    });
}
