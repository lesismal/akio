//! Encode / decode time of akio-protobuf against prost 0.13 for a few message shapes.
//!
//! `cargo run --release -p protobuf-test --example pb-bench [-- --tsv]`

#[path = "../prost_mirror.rs"]
mod mirror;

use std::{hint::black_box, time::Instant};

use akio_protobuf::{
    DecodeError, Message,
    encoding::{
        self as pb, BytesCodec, Double, Int32, Int64, Reader, StringCodec, Uint64, WireType,
    },
};
use protobuf_test::{
    routeguide::{Feature, Point},
    test::all::{AllTypes, Color, all_types},
};

#[derive(Clone, PartialEq, prost::Message)]
struct PPoint {
    #[prost(int32, tag = "1")]
    latitude: i32,
    #[prost(int32, tag = "2")]
    longitude: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PFeature {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, optional, tag = "2")]
    location: Option<PPoint>,
}

/// `bench.EchoMessage` matching `crates/akio-grpc/proto/bench_echo.proto`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct EchoMessage {
    id: u64,
    timestamp: i64,
    tag: String,
    payload: Vec<u8>,
}

impl Message for EchoMessage {
    #[inline]
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        pb::encode_implicit::<Uint64>(1, &self.id, buf);
        pb::encode_implicit::<Int64>(2, &self.timestamp, buf);
        pb::encode_implicit::<StringCodec>(3, &self.tag, buf);
        pb::encode_implicit::<BytesCodec>(4, &self.payload, buf);
    }

    #[inline]
    fn encoded_len(&self) -> usize {
        pb::implicit_len::<Uint64>(1, &self.id)
            + pb::implicit_len::<Int64>(2, &self.timestamp)
            + pb::implicit_len::<StringCodec>(3, &self.tag)
            + pb::implicit_len::<BytesCodec>(4, &self.payload)
    }

    #[inline]
    fn merge_field(
        &mut self,
        field: u32,
        wire_type: WireType,
        r: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        match field {
            1 if pb::accepts::<Uint64>(wire_type) => {
                pb::merge_value::<Uint64>(1, wire_type, r, &mut self.id)
            }
            2 if pb::accepts::<Int64>(wire_type) => {
                pb::merge_value::<Int64>(2, wire_type, r, &mut self.timestamp)
            }
            3 if pb::accepts::<StringCodec>(wire_type) => {
                pb::merge_value::<StringCodec>(3, wire_type, r, &mut self.tag)
            }
            4 if pb::accepts::<BytesCodec>(wire_type) => {
                pb::merge_value::<BytesCodec>(4, wire_type, r, &mut self.payload)
            }
            _ => r.skip_field(field, wire_type).map(drop),
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct PEchoMessage {
    #[prost(uint64, tag = "1")]
    id: u64,
    #[prost(int64, tag = "2")]
    timestamp: i64,
    #[prost(string, tag = "3")]
    tag: String,
    #[prost(bytes = "vec", tag = "4")]
    payload: Vec<u8>,
}

fn make_echo(target_bytes: usize) -> (EchoMessage, PEchoMessage) {
    let mut msg = EchoMessage {
        id: 1_000,
        timestamp: 1_700_000_000,
        tag: "bench-echo".to_owned(),
        payload: Vec::new(),
    };
    let header_len = msg.encoded_len();
    if target_bytes > header_len + 2 {
        let rem = target_bytes - header_len - 1;
        let mut n = rem.saturating_sub(1);
        for _ in 0..4 {
            let vlen = pb::varint_len(n as u64);
            let want = rem.saturating_sub(vlen);
            if want == n {
                break;
            }
            n = want;
        }
        msg.payload = vec![b'x'; n];
    }
    let pmsg = PEchoMessage {
        id: msg.id,
        timestamp: msg.timestamp,
        tag: msg.tag.clone(),
        payload: msg.payload.clone(),
    };
    (msg, pmsg)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PackedInt32 {
    values: Vec<i32>,
}

impl Message for PackedInt32 {
    #[inline]
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        pb::encode_packed::<Int32>(1, &self.values, buf);
    }

    #[inline]
    fn encoded_len(&self) -> usize {
        pb::packed_len::<Int32>(1, &self.values)
    }

    #[inline]
    fn merge_field(
        &mut self,
        field: u32,
        wire_type: WireType,
        r: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        match field {
            1 if pb::accepts_repeated::<Int32>(wire_type) => {
                pb::merge_repeated::<Int32>(1, wire_type, r, &mut self.values)
            }
            _ => r.skip_field(field, wire_type).map(drop),
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct PPackedInt32 {
    #[prost(int32, repeated, packed = "true", tag = "1")]
    values: Vec<i32>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct PackedDouble {
    values: Vec<f64>,
}

impl Message for PackedDouble {
    #[inline]
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        pb::encode_packed::<Double>(1, &self.values, buf);
    }

    #[inline]
    fn encoded_len(&self) -> usize {
        pb::packed_len::<Double>(1, &self.values)
    }

    #[inline]
    fn merge_field(
        &mut self,
        field: u32,
        wire_type: WireType,
        r: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        match field {
            1 if pb::accepts_repeated::<Double>(wire_type) => {
                pb::merge_repeated::<Double>(1, wire_type, r, &mut self.values)
            }
            _ => r.skip_field(field, wire_type).map(drop),
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct PPackedDouble {
    #[prost(double, repeated, packed = "true", tag = "1")]
    values: Vec<f64>,
}

/// ns per call of `f`, best of 5 runs of ~100 ms.
fn time(mut f: impl FnMut()) -> f64 {
    let mut n = 1u64;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            f();
        }
        if t.elapsed().as_millis() >= 100 {
            break;
        }
        n *= 2;
    }
    (0..5)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..n {
                f();
            }
            t.elapsed().as_nanos() as f64 / n as f64
        })
        .fold(f64::MAX, f64::min)
}

fn row<O: Message, P: prost::Message + Default>(
    tsv: bool,
    slug: &str,
    name: &str,
    ours: &O,
    theirs: &P,
) {
    let ob = ours.encode_to_vec();
    let pb = theirs.encode_to_vec();
    let mut buf = Vec::with_capacity(ob.len().max(pb.len()) * 2);
    let enc_o = time(|| {
        buf.clear();
        black_box(ours).encode(&mut buf);
        black_box(&buf);
    });
    let enc_p = time(|| {
        buf.clear();
        black_box(theirs).encode(&mut buf).unwrap();
        black_box(&buf);
    });
    let dec_o = time(|| {
        black_box(O::decode(black_box(&ob)).unwrap());
    });
    let dec_p = time(|| {
        black_box(P::decode(black_box(pb.as_slice())).unwrap());
    });
    if tsv {
        println!(
            "{slug}\t{}\t{enc_o:.2}\t{enc_p:.2}\t{dec_o:.2}\t{dec_p:.2}",
            ob.len()
        );
    } else {
        println!(
            "| {name} | {} B | {enc_o:.1} | {enc_p:.1} | {dec_o:.1} | {dec_p:.1} |",
            ob.len()
        );
    }
}

fn main() {
    let tsv = std::env::args().any(|a| a == "--tsv");
    if !tsv {
        println!(
            "| message | size | encode ns (akio) | encode ns (prost) | decode ns (akio) | decode ns (prost) |"
        );
        println!("|---|---|---|---|---|---|");
    }
    let p = Point {
        latitude: 409_146_138,
        longitude: -746_188_906,
        ..Default::default()
    };
    row(
        tsv,
        "point",
        "Point (2 varints)",
        &p,
        &PPoint {
            latitude: p.latitude,
            longitude: p.longitude,
        },
    );
    let f = Feature {
        name: "Berkshire Valley Management Area Trail, Jefferson, NJ, USA".into(),
        location: Some(p.clone()),
        ..Default::default()
    };
    row(
        tsv,
        "feature",
        "Feature (string + message)",
        &f,
        &PFeature {
            name: f.name.clone(),
            location: Some(PPoint {
                latitude: p.latitude,
                longitude: p.longitude,
            }),
        },
    );
    let nested = |a| all_types::Nested {
        a,
        r#type: "nested".into(),
        ..Default::default()
    };
    let all = AllTypes {
        f_int32: -42,
        f_int64: 1 << 40,
        f_uint32: 7,
        f_uint64: u64::MAX,
        f_sint32: -3,
        f_sint64: -(1 << 50),
        f_fixed32: 1,
        f_fixed64: 2,
        f_sfixed32: -1,
        f_sfixed64: -2,
        f_float: 1.5,
        f_double: 2.5,
        f_bool: true,
        f_string: "hello world".into(),
        f_bytes: vec![1; 64],
        f_enum: Color::GREEN,
        f_nested: Some(nested(1)),
        r_int32: (0..32).collect(),
        r_double: (0..16).map(f64::from).collect(),
        r_string: (0..8).map(|i| format!("item {i}")).collect(),
        r_nested: (0..8).map(nested).collect(),
        m_string_int32: (0..8).map(|i| (format!("k{i}"), i)).collect(),
        choice: Some(all_types::Choice::CString("oneof".into())),
        ..Default::default()
    };
    row(
        tsv,
        "all_types",
        "AllTypes (scalars, repeated, maps, nested)",
        &all,
        &mirror::to_prost(&all),
    );
    let (e64, pe64) = make_echo(64);
    row(tsv, "echo_64", "EchoMessage 64 B (gRPC)", &e64, &pe64);
    let (e4096, pe4096) = make_echo(4096);
    row(
        tsv,
        "echo_4096",
        "EchoMessage 4096 B (gRPC)",
        &e4096,
        &pe4096,
    );
    let packed_i32_vals: Vec<i32> = (0..256)
        .map(|i| match i % 4 {
            0 => i,
            1 => i * 1_000,
            2 => -i - 1,
            _ => i * 100_000,
        })
        .collect();
    row(
        tsv,
        "packed_int32_256",
        "Packed int32 (256 mixed)",
        &PackedInt32 {
            values: packed_i32_vals.clone(),
        },
        &PPackedInt32 {
            values: packed_i32_vals,
        },
    );
    let packed_f64_vals: Vec<f64> = (0..64).map(|i| f64::from(i) * 1.25).collect();
    row(
        tsv,
        "packed_double_64",
        "Packed double (64)",
        &PackedDouble {
            values: packed_f64_vals.clone(),
        },
        &PPackedDouble {
            values: packed_f64_vals,
        },
    );
}
