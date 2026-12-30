use super::*;
use crate::{
    reflect::Value,
    well_known::{
        self, Any, BoolValue, Duration, FieldMask, Int64Value, ListValue, Struct, Timestamp,
    },
};

fn roundtrip<M: ReflectMessage + PartialEq + fmt::Debug>(m: &M, want: &str) {
    let s = to_string(m).unwrap();
    assert_eq!(s, want);
    assert_eq!(&from_str::<M>(&s).unwrap(), m);
}

#[test]
fn well_known_types() {
    roundtrip(
        &Timestamp {
            seconds: 0,
            nanos: 1000,
        },
        "\"1970-01-01T00:00:00.000001Z\"",
    );
    roundtrip(
        &Duration {
            seconds: 3,
            nanos: 0,
        },
        "\"3s\"",
    );
    roundtrip(
        &FieldMask {
            paths: vec!["foo_bar".into(), "a.b_c".into()],
        },
        "\"fooBar,a.bC\"",
    );
    roundtrip(&Int64Value { value: -5 }, "\"-5\"");
    roundtrip(&BoolValue { value: false }, "false");
    let st: Struct = from_str(r#"{"a":[1,"x",null,true,{"b":{}}]}"#).unwrap();
    assert_eq!(
        to_string(&st).unwrap(),
        r#"{"a":[1,"x",null,true,{"b":{}}]}"#
    );
    let l: ListValue = from_str("[]").unwrap();
    assert!(l.values.is_empty());
    let any = Any::pack(&Duration {
        seconds: 1,
        nanos: 0,
    });
    roundtrip(
        &any,
        r#"{"@type":"type.googleapis.com/google.protobuf.Duration","value":"1s"}"#,
    );
    assert!(
        from_str::<Any>(
            r#"{"@type":"type.googleapis.com/google.protobuf.Duration","value":"1s","value":"2s"}"#
        )
        .is_err()
    );
    let any = Any::pack(&well_known::Empty {});
    roundtrip(
        &any,
        r#"{"@type":"type.googleapis.com/google.protobuf.Empty"}"#,
    );
    roundtrip(&Any::default(), "{}");
    assert!(to_string(&well_known::Value::default()).is_err());
}

#[test]
fn rejects_bad_json() {
    for s in [
        "{\"a\":1,}",
        "[1,]",
        "01",
        "\"\\x\"",
        "\"\\ud800\"",
        "\"a\u{1}\"",
        "1.",
        "-",
        "{\"a\" 1}",
        "nul",
    ] {
        assert!(tree::parse(s).is_err(), "{s}");
    }
    let deep = "[".repeat(101) + &"]".repeat(101);
    assert!(tree::parse(&deep).is_err());
    let ok = "[".repeat(100) + &"]".repeat(100);
    assert!(tree::parse(&ok).is_ok());
    let v = tree::parse(r#"{"a":"\u00e9\ud83d\ude00","b":-1.5e+3}"#).unwrap();
    let mut out = String::new();
    tree::write(&mut out, &v);
    assert_eq!(out, "{\"a\":\"é😀\",\"b\":-1.5e+3}");
}

/// X-886befd4e1: the value count is bounded, so a body of tiny elements cannot
/// amplify into an unbounded allocation (array elements and object members alike).
#[test]
#[cfg_attr(
    miri,
    ignore = "parses 65,536 JSON values six times; too slow under Miri"
)]
fn tree_parse_bounds_the_value_count() {
    let at_limit = format!("[{}]", vec!["1"; 65_536].join(","));
    assert!(tree::parse(&at_limit).is_ok());
    let over_limit = format!("[{}]", vec!["1"; 65_537].join(","));
    assert!(tree::parse(&over_limit).is_err());
    // Nested tiny objects: the elements count, not just the scalars.
    let objs_at = format!("[{}]", vec!["{}"; 65_536].join(","));
    assert!(tree::parse(&objs_at).is_ok());
    let objs_over = format!("[{}]", vec!["{}"; 65_537].join(","));
    assert!(tree::parse(&objs_over).is_err());
    // Object members count too.
    let members_at: String = (0..65_536)
        .map(|i| format!("\"k{i}\":1"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(tree::parse(&format!("{{{members_at}}}")).is_ok());
    let members_over: String = (0..65_537)
        .map(|i| format!("\"k{i}\":1"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(tree::parse(&format!("{{{members_over}}}")).is_err());
}

#[test]
fn dynamic_messages() {
    let desc = well_known::descriptor_pool()
        .get_message_by_name("google.protobuf.Type")
        .unwrap();
    let m = parse_dynamic(
        desc.clone(),
        r#"{"name":"t","fields":[{"kind":"TYPE_INT32","number":3,"jsonName":"x"}],"syntax":1}"#,
        &ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(
        m.get_by_name("name").as_deref(),
        Some(&Value::String("t".into()))
    );
    let s = m.to_json(&PrintOptions::default()).unwrap();
    assert_eq!(
        s,
        r#"{"name":"t","fields":[{"kind":"TYPE_INT32","number":3,"jsonName":"x"}],"syntax":"SYNTAX_PROTO3"}"#
    );
    let s = m
        .to_json(&PrintOptions {
            preserve_proto_field_names: true,
            ..Default::default()
        })
        .unwrap();
    assert!(s.contains("\"json_name\":\"x\""));
    assert!(parse_dynamic(desc.clone(), r#"{"nope":1}"#, &ParseOptions::default()).is_err());
    let lax = ParseOptions {
        ignore_unknown_fields: true,
        ..Default::default()
    };
    assert!(parse_dynamic(desc.clone(), r#"{"nope":1}"#, &lax).is_ok());
    assert!(parse_dynamic(desc, r#"{"name":"a","name":"b"}"#, &ParseOptions::default()).is_err());
}

#[test]
fn any_nesting_is_limited_when_printing() {
    use crate::encoding::{self, WireType};
    let desc = well_known::descriptor_pool()
        .get_message_by_name("google.protobuf.Any")
        .unwrap();
    // 102 nested Any values: decoding each level is fine (Any.value is opaque bytes), but
    // printing must not recurse without a depth bound.
    let mut value = Vec::new();
    for _ in 0..102 {
        let mut next = Vec::new();
        encoding::put_tag(&mut next, 1, WireType::Len);
        encoding::put_bytes(&mut next, b"type.googleapis.com/google.protobuf.Any");
        encoding::put_tag(&mut next, 2, WireType::Len);
        encoding::put_bytes(&mut next, &value);
        value = next;
    }
    let m = DynamicMessage::decode(desc, &value).unwrap();
    assert!(m.to_json(&PrintOptions::default()).is_err());
}
