// Prints the tables of crates/akio-regex/tests/go_syntax.rs (akit A326, ADR-200): Go's
// FindAllStringIndex for each pattern and subject. From this directory: `go run .`, then
// replace the file's tables with the output.
package main

import (
	"fmt"
	"regexp"
	"strings"
)

type c struct {
	p string
	s []string
}

func main() {
	un := []string{"", "a", "Z", "z", "0", "_", "-", " ", "\t", "\n", "\x00", "\x7f", "é", "É", "ſ", "K", "ǅ", "ß", "Σσς", "汉字", "かな", "カナ", "ひらがなカタカナ漢字", "Ωμέγα", "Привет", "١٢٣", "²", "Ⅻ", "€$", "、", "—", " ", "­", "", "\U0010ffff", "͸", "⠁⠃", "ᐁᐃ", "a1_B2-c3", "hello, world!", "Tab\tand space"}
	cases := []c{
		{`\p{Braille}`, nil}, {`\p{^Braille}`, nil}, {`\P{Braille}`, nil}, {`\P{^Braille}`, nil},
		{`[\p{Braille}]`, nil}, {`[\p{^Braille}]`, nil}, {`[^\p{Braille}]`, nil},
		{`\p{Lu}`, nil}, {`\p{Uppercase_Letter}`, nil}, {`\p{upper case-let ter}`, nil}, {`\p{__upper case-let ter}`, nil},
		{`\p{Canadian_Aboriginal}`, nil}, {`[\p{Lu}]`, nil}, {`(?i)[\p{Lu}]`, nil}, {`(?i)\p{Lu}`, nil}, {`(?i)\P{Lu}`, nil}, {`(?i)\p{Ll}`, nil}, {`\p{Lt}`, nil},
		{`\p{Any}`, nil}, {`\p{^Any}`, nil}, {`(?i)\p{ascii}`, nil}, {`\p{ASCII}+`, nil}, {`\p{Assigned}`, nil}, {`\p{^Assigned}`, nil},
		{`\pL`, nil}, {`\PL`, nil}, {`\pN+`, nil}, {`\pL+`, nil}, {`\p{Han}+`, nil}, {`\p{Greek}+`, nil}, {`\p{Latin}+`, nil}, {`\p{Hiragana}+`, nil},
		{`\p{Katakana}+`, nil}, {`\p{Common}`, nil}, {`\p{Cyrillic}+`, nil}, {`\p{Arabic}+`, nil}, {`\p{LC}`, nil}, {`\p{lc}`, nil}, {`\p{L}`, nil},
		{`\p{letter}+`, nil}, {`\p{digit}+`, nil}, {`\p{punct}`, nil}, {`\p{cntrl}`, nil}, {`\p{Zs}`, nil}, {`\p{Z}`, nil}, {`\p{Sc}`, nil},
		{`\p{Cn}`, nil}, {`\p{C}`, nil}, {`\p{Co}`, nil}, {`\p{Cf}`, nil}, {`\p{No}`, nil}, {`\p{Nl}`, nil}, {`\p{Nd}+`, nil}, {`\p{Pd}`, nil}, {`\p{P}+`, nil},
		{`\p{M}`, nil}, {`\p{S}`, nil}, {`\p{Other}`, nil}, {`\p{Separator}`, nil}, {`\p{Old_Italic}`, nil}, {`\p{olditalic}`, nil}, {`\p{Inherited}`, nil},
		{`[\p{Han}\p{Hiragana}]+`, nil}, {`^[\p{L}\p{N}_]+$`, nil}, {`[^\p{Han}]+`, nil}, {`[\P{Han}]+`, nil}, {`[^\P{Han}]+`, nil}, {`(?i)[^\p{Lu}]`, nil},
		{`[\p{Lu}a-c]+`, nil}, {`\pL\pN`, nil},
		{`[[:lower:]]`, nil}, {`[^[:lower:]]`, nil}, {`[[:^lower:]]`, nil}, {`(?i)[[:lower:]]`, nil}, {`(?i)[^[:lower:]]`, nil}, {`(?i)[[:^lower:]]`, nil},
		{`(?i)[[:upper:]]`, nil}, {`[[:upper:]]`, nil}, {`[[:alnum:]]+`, nil}, {`[[:alpha:]]+`, nil}, {`[[:ascii:]]+`, nil}, {`[[:blank:]]`, nil},
		{`[[:cntrl:]]`, nil}, {`[[:digit:]]+`, nil}, {`[[:graph:]]+`, nil}, {`[[:print:]]+`, nil}, {`[[:punct:]]+`, nil}, {`[[:space:]]`, nil},
		{`[[:word:]]+`, nil}, {`[[:xdigit:]]+`, nil}, {`[[:alpha:][:digit:]_-]+`, nil}, {`[^[:alpha:][:space:]]+`, nil}, {`[[:^alpha:]]+`, nil}, {`[x[:digit:]]+`, nil},
		{`\Q+|*?{[\E`, []string{"+|*?{[", "a+|*?{[b", "+"}}, {`\Q+\E+`, []string{"+++", "x"}}, {`\Qab\E+`, []string{"abbb", "abab", "a"}},
		{`\Q\\E`, []string{`\`, `\\`, "E"}}, {`\Q\\\E`, []string{`\\`, `\`}}, {`\Qa.b`, []string{"a.b", "axb"}}, {`(?i)\Qab\E`, []string{"AB", "aB"}},
		{`x\Q(y)\Ez`, []string{"x(y)z", "xyz"}}, {`\Q\E`, []string{"", "a"}}, {`\Qa\E{2}b`, []string{"aab", "ab"}}, {`a\Q|b`, []string{"a|b", "b"}},
		{`(\Qa)\E)`, []string{"a)", "a"}},
		{`\0`, []string{"\x00", "0"}}, {`\141`, []string{"a", "b"}}, {`\12`, []string{"\n", "12"}}, {`\101\102`, []string{"AB", "ab"}},
		{`[\60-\71]+`, []string{"0123456789", "x"}}, {`\1010`, []string{"A0", "A"}}, {`\777`, []string{"ǿ", "7"}}, {`(?i)\141`, []string{"A"}},
		{`\08`, []string{"\x008"}}, {`[\0-\40]+`, []string{" \t\n", "a"}},
	}
	fmt.Print("const SUBJECTS: &[&str] = &[")
	for _, s := range un {
		fmt.Printf("%s, ", q(s))
	}
	fmt.Println("];")
	fmt.Println()
	fmt.Println("/// Pattern; then Go's matches (`FindAllStringIndex`) in each of [`SUBJECTS`].")
	fmt.Println("#[rustfmt::skip]")
	fmt.Println("const ON_SUBJECTS: &[(&str, &[Found])] = &[")
	for _, k := range cases {
		if k.s != nil {
			continue
		}
		re := regexp.MustCompile(k.p)
		var row strings.Builder
		for _, s := range un {
			row.WriteString("&[" + idx(re.FindAllStringIndex(s, -1)) + "], ")
		}
		fmt.Printf("    (%s, &[%s]),\n", rq(k.p), strings.TrimSuffix(row.String(), ", "))
	}
	fmt.Println("];")
	fmt.Println()
	fmt.Println("/// Pattern, subject, Go's matches (`FindAllStringIndex`).")
	fmt.Println("const OWN: &[(&str, &str, Found)] = &[")
	for _, k := range cases {
		if k.s == nil {
			continue
		}
		re := regexp.MustCompile(k.p)
		for _, s := range k.s {
			fmt.Printf("    (%s, %s, &[%s]),\n", rq(k.p), q(s), idx(re.FindAllStringIndex(s, -1)))
		}
	}
	fmt.Println("];")
}

func idx(m [][]int) string {
	var b strings.Builder
	for _, x := range m {
		fmt.Fprintf(&b, "(%d, %d), ", x[0], x[1])
	}
	return strings.TrimSuffix(b.String(), ", ")
}

func rq(s string) string {
	if !strings.Contains(s, "\"") {
		return "r\"" + s + "\""
	}
	return q(s)
}

func q(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || r == 0x2028 || r == 0xad || r == 0x378 || r >= 0xe000 && r < 0xf900 || r > 0xffff:
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
