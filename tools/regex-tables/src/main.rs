//! Writes `crates/akio-regex/src/tables.rs` to stdout:
//!
//! ```text
//! cargo run --release --manifest-path tools/regex-tables/Cargo.toml > crates/akio-regex/src/tables.rs
//! ```
//!
//! The tables are the Unicode `\w`, `\d` and `\s` classes, the general categories and scripts
//! (`\p{...}`, akit A326) and simple case folding exactly as
//! regex-syntax (pinned to the version in fuzz/Cargo.lock) builds them, so the differential fuzz
//! target `regex_search` compares the engines and not two Unicode versions.

use std::collections::BTreeSet;

use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, HirKind};

const VERSION: &str = "0.8.11";

/// The general categories with two-letter names (Unicode's leaves; `Cn` is unassigned).
const CATEGORIES: &[&str] = &[
    "Cc", "Cf", "Cn", "Co", "Cs", "Ll", "Lm", "Lo", "Lt", "Lu", "Mc", "Me", "Mn", "Nd", "Nl", "No",
    "Pc", "Pd", "Pe", "Pf", "Pi", "Po", "Ps", "Sc", "Sk", "Sm", "So", "Zl", "Zp", "Zs",
];

/// The Script property's values (Scripts.txt of regex-syntax's Unicode version), as Go's
/// `unicode.Scripts` names them.
const SCRIPTS: &[&str] = &[
    "Adlam",
    "Ahom",
    "Anatolian_Hieroglyphs",
    "Arabic",
    "Armenian",
    "Avestan",
    "Balinese",
    "Bamum",
    "Bassa_Vah",
    "Batak",
    "Bengali",
    "Bhaiksuki",
    "Bopomofo",
    "Brahmi",
    "Braille",
    "Buginese",
    "Buhid",
    "Canadian_Aboriginal",
    "Carian",
    "Caucasian_Albanian",
    "Chakma",
    "Cham",
    "Cherokee",
    "Chorasmian",
    "Common",
    "Coptic",
    "Cuneiform",
    "Cypriot",
    "Cypro_Minoan",
    "Cyrillic",
    "Deseret",
    "Devanagari",
    "Dives_Akuru",
    "Dogra",
    "Duployan",
    "Egyptian_Hieroglyphs",
    "Elbasan",
    "Elymaic",
    "Ethiopic",
    "Garay",
    "Georgian",
    "Glagolitic",
    "Gothic",
    "Grantha",
    "Greek",
    "Gujarati",
    "Gunjala_Gondi",
    "Gurmukhi",
    "Gurung_Khema",
    "Han",
    "Hangul",
    "Hanifi_Rohingya",
    "Hanunoo",
    "Hatran",
    "Hebrew",
    "Hiragana",
    "Imperial_Aramaic",
    "Inherited",
    "Inscriptional_Pahlavi",
    "Inscriptional_Parthian",
    "Javanese",
    "Kaithi",
    "Kannada",
    "Katakana",
    "Kawi",
    "Kayah_Li",
    "Kharoshthi",
    "Khitan_Small_Script",
    "Khmer",
    "Khojki",
    "Khudawadi",
    "Kirat_Rai",
    "Lao",
    "Latin",
    "Lepcha",
    "Limbu",
    "Linear_A",
    "Linear_B",
    "Lisu",
    "Lycian",
    "Lydian",
    "Mahajani",
    "Makasar",
    "Malayalam",
    "Mandaic",
    "Manichaean",
    "Marchen",
    "Masaram_Gondi",
    "Medefaidrin",
    "Meetei_Mayek",
    "Mende_Kikakui",
    "Meroitic_Cursive",
    "Meroitic_Hieroglyphs",
    "Miao",
    "Modi",
    "Mongolian",
    "Mro",
    "Multani",
    "Myanmar",
    "Nabataean",
    "Nag_Mundari",
    "Nandinagari",
    "New_Tai_Lue",
    "Newa",
    "Nko",
    "Nushu",
    "Nyiakeng_Puachue_Hmong",
    "Ogham",
    "Ol_Chiki",
    "Ol_Onal",
    "Old_Hungarian",
    "Old_Italic",
    "Old_North_Arabian",
    "Old_Permic",
    "Old_Persian",
    "Old_Sogdian",
    "Old_South_Arabian",
    "Old_Turkic",
    "Old_Uyghur",
    "Oriya",
    "Osage",
    "Osmanya",
    "Pahawh_Hmong",
    "Palmyrene",
    "Pau_Cin_Hau",
    "Phags_Pa",
    "Phoenician",
    "Psalter_Pahlavi",
    "Rejang",
    "Runic",
    "Samaritan",
    "Saurashtra",
    "Sharada",
    "Shavian",
    "Siddham",
    "SignWriting",
    "Sinhala",
    "Sogdian",
    "Sora_Sompeng",
    "Soyombo",
    "Sundanese",
    "Sunuwar",
    "Syloti_Nagri",
    "Syriac",
    "Tagalog",
    "Tagbanwa",
    "Tai_Le",
    "Tai_Tham",
    "Tai_Viet",
    "Takri",
    "Tamil",
    "Tangsa",
    "Tangut",
    "Telugu",
    "Thaana",
    "Thai",
    "Tibetan",
    "Tifinagh",
    "Tirhuta",
    "Todhri",
    "Toto",
    "Tulu_Tigalari",
    "Ugaritic",
    "Vai",
    "Vithkuqi",
    "Wancho",
    "Warang_Citi",
    "Yezidi",
    "Yi",
    "Zanabazar_Square",
];

fn class(pattern: &str) -> Vec<(u32, u32)> {
    let hir = regex_syntax::Parser::new().parse(pattern).unwrap();
    let c = match hir.kind() {
        HirKind::Class(Class::Unicode(c)) => c,
        // A class of one character (`Zl`, `Zp`) comes back as that character.
        HirKind::Literal(l) => {
            let s = std::str::from_utf8(&l.0).unwrap();
            let mut chars = s.chars();
            let (Some(ch), None) = (chars.next(), chars.next()) else {
                panic!("{pattern}: not one character");
            };
            return vec![(ch as u32, ch as u32)];
        }
        _ => panic!("{pattern}: not a Unicode class"),
    };
    c.ranges()
        .iter()
        .map(|r| (r.start() as u32, r.end() as u32))
        .collect()
}

fn members(c: char) -> Vec<u32> {
    let mut cls = ClassUnicode::new([ClassUnicodeRange::new(c, c)]);
    cls.case_fold_simple();
    cls.ranges()
        .iter()
        .flat_map(|r| r.start() as u32..=r.end() as u32)
        .collect()
}

/// Prints `name` as a table of `(property value, ranges)`, one `const` per value.
fn print_property(name: &str, doc: &str, prefix: &str, values: &[&str], key: &str) {
    for v in values {
        // Surrogates are not `char`s, so regex-syntax has no `Cs`: it is their block.
        let ranges = if *v == "Cs" {
            vec![(0xd800, 0xdfff)]
        } else {
            class(&format!(r"\p{{{key}={v}}}"))
        };
        assert!(!ranges.is_empty(), "{key}={v}: empty");
        print_pairs(&format!("{prefix}_{}", v.to_uppercase()), &[], &ranges);
    }
    println!("/// {doc}");
    println!("pub(crate) const {name}: &[(&str, &[(u32, u32)])] = &[");
    for v in values {
        println!("    (\"{v}\", {prefix}_{}),", v.to_uppercase());
    }
    println!("];");
}

fn print_pairs(name: &str, doc: &[&str], r: &[(u32, u32)]) {
    for d in doc {
        println!("/// {d}");
    }
    let vis = if doc.is_empty() { "" } else { "pub(crate) " };
    println!("{vis}const {name}: &[(u32, u32)] = &[");
    for chunk in r.chunks(5) {
        let row: Vec<String> = chunk
            .iter()
            .map(|(a, b)| format!("(0x{a:x}, 0x{b:x})"))
            .collect();
        println!("    {},", row.join(", "));
    }
    println!("];");
}

fn main() {
    println!(
        "//! Unicode tables generated by `tools/regex-tables` from regex-syntax {VERSION}; do not edit."
    );
    println!();
    print_pairs(
        "WORD",
        &["`\\w`: Alphabetic, marks, decimal numbers, connector punctuation, Join_Control."],
        &class(r"\w"),
    );
    println!();
    print_pairs("DIGIT", &["`\\d`: decimal numbers (Nd)."], &class(r"\d"));
    println!();
    print_pairs("SPACE", &["`\\s`: White_Space."], &class(r"\s"));
    println!();

    // Simple case folding as cycles: each character with other case variants maps to the next
    // member of its orbit (in code point order, wrapping), so following the map from any member
    // visits the whole orbit.
    let mut next: Vec<(u32, u32)> = Vec::new();
    let mut done = BTreeSet::new();
    for cp in 0..=0x10_ffffu32 {
        let Some(c) = char::from_u32(cp) else {
            continue;
        };
        if done.contains(&cp) {
            continue;
        }
        let orbit = members(c);
        if orbit.len() == 1 {
            continue;
        }
        for &m in &orbit {
            let other = members(char::from_u32(m).unwrap());
            assert_eq!(orbit, other, "case folding of {m:x} is not an equivalence");
            done.insert(m);
        }
        for (i, &m) in orbit.iter().enumerate() {
            next.push((m, orbit[(i + 1) % orbit.len()]));
        }
    }
    next.sort_unstable();
    print_pairs(
        "FOLD",
        &[
            "Simple case folding: `(c, next)` for every character with other case variants,",
            "sorted by `c`; following `next` from `c` cycles through all its variants.",
        ],
        &next,
    );
    println!();
    print_property(
        "CATEGORIES",
        "General categories (`\\p{Lu}`), by two-letter name, sorted.",
        "GC",
        CATEGORIES,
        "gc",
    );
    println!();
    print_property(
        "SCRIPTS",
        "Scripts (`\\p{Han}`: the Script property, as Go reads it, not Script_Extensions), sorted.",
        "SC",
        SCRIPTS,
        "sc",
    );
}
