# ADR-200：akio-regex 读取 Go 的正则表达式语法

[English](200-regex-go-syntax.md) | 简体中文

状态：已采纳（2026-11-29）。akit 的 A326。

## 背景

akit 用 akio-regex 编译 fit 的模式：路由改写、重定向、日志与 LLM 过滤，以及 I159 起 BitTorrent RSS
规则里的 `re:` 模式。fit 运行 Go 的 `regexp`，用户写的是 Go 的语法。akio-regex 原先只读 `regex` crate
语法的一个子集，所以带 Unicode 类（给中日韩标题用的 `\p{Han}`）、POSIX 类（`[[:alpha:]]`）、`\Q...\E`
或八进制转义的 fit 配置在 akit 加载时会被拒绝。akit 请求支持这些语法，并且匹配结果与 Go 一致。

## 决定

akio-regex 的解析器按 Go 1.27 的 `regexp/syntax` 读取：

- **Unicode 类**：`\pL`（单字母名称）、`\p{Name}`、取反形式 `\PL`、`\P{Name}`，以及 `\p{^Name}`
  （`\P{^Name}` 即 `\p{Name}`），方括号内外均可。名称可以是 `Any`、`Assigned`、`ASCII`、通用类别
  （`Lu`、单字母并集 `L` ... `Z`、`LC`、Unicode 长名称 `Uppercase_Letter`、`Letter`，以及 Go 的
  `cntrl`、`digit`、`punct`），或文字（`Han`、`Greek`、`Old_Italic`）。名称按 Go 的方式比较：去掉 `_`、
  `-` 和空格，忽略大小写（`\p{upper case-letter}` 即 `\p{Lu}`）。未知名称被拒绝。文字取 Script 属性，
  与 Go 相同；`regex` crate 的 `\p{Greek}` 读的是 Script_Extensions，其中还包括 `、` 这类共用标点。
  在 `(?i)` 下，类先做大小写折叠再取反，与 Go 相同（`(?i)\P{Lu}` 既不匹配 `A` 也不匹配 `a`）。
- **POSIX 类**（方括号内）：Go 的十四个（`alnum`、`alpha`、`ascii`、`blank`、`cntrl`、`digit`、
  `graph`、`lower`、`print`、`punct`、`space`、`upper`、`word`、`xdigit`）及取反形式
  `[[:^alpha:]]`，只含 ASCII。在 `(?i)` 下先折叠再取反，与 Go 相同（`(?i)[[:^lower:]]` 同样排除
  `A`-`Z`、`ſ` 和开尔文符号）。未知名称被拒绝；类中不构成 POSIX 类的 `[` 仍被拒绝（Go 把它当作字符
  本身，`regex` crate 当作嵌套类）。
- **`\Q...\E`**：直到 `\E`（或模式结尾）的文本按字面读取，其中没有转义（`\Q\\E` 是一个 `\`）；其后的
  重复只作用于最后一个字符（`\Qab\E+` 即 `ab+`），空的 `\Q\E` 后跟重复被拒绝。不能用在方括号中。
- **八进制转义**：`\0`，以及两到三位八进制数字（`\12`、`\101`，最大 `\777`），方括号内外均可；单独的
  `\1` ... `\7` 是反向引用，仍被拒绝。

Unicode 数据沿用 akio-regex 已有的、由 `tools/regex-tables` 从 regex-syntax 0.8.11 生成的表
（Unicode 16.0），新增 30 个两字母通用类别和 170 个文字：约 5,000 个区间、40 KB 只读数据。单字母类别和
长名称在编译模式时由并集构建。Go 1.27 是 Unicode 17.0：17.0 新增的文字（例如 `Sidetic`）在这里被拒绝，
17.0 新增的字符也不在其类中。

只有解析器改变。类最终变成与方括号类相同的有序区间，所以 NFA、DFA、Pike VM 及其开销都不变，原先能编译的
模式编译出的程序也相同。不支持的转义的错误消息不再列出 Unicode 类。

## 影响

- akit 移动 akio 版本后，其配置加载不再拒绝这些模式（I159 的 RSS 规则，以及其他编译 fit 模式的地方）。
- `regex_search` 和 `regex_match` 模糊测试目标在比较前先把这些语法改写成 `regex` crate 的写法
  （`fuzz/fuzz_targets/regex_go.rs`）：`\Q...\E` 逐字转义，八进制改为 `\x{...}`，类改为 `\p{gc=...}`
  或 `\p{sc=...}`。路由器与旧引擎的比较把旧引擎对类中转义和 POSIX 类的拒绝计入已记录的超集。
- 仍然拒绝而 Go 接受的：类中单独的 `[`，以及 `[\d-z]`（Go 把 `-` 当作字面字符；`regex` crate 拒绝）。
- Go 与 `regex` crate 读法不同之处，akio-regex 仍按 Go 读：`[!--x]` 是范围 `!`-`-` 加 `x`，而 `regex` crate
  把 `--` 读作集合差。八进制转义让这种范围很容易写出（`[\0--x]`）后，模糊测试发现了这一点，现在跳过含 `--`
  的模式。

## 验证

`crates/akio-regex/tests/go_syntax.rs`：116 个模式（Go `parse_test.go` 中涉及这些语法的用例及更多），
每个在 41 个通用主题或各自的主题上匹配，每个匹配位置都由 Go 1.27 的 `regexp`（`FindAllStringIndex`，
`tools/regex-tables/go-syntax`）打印，开启与不开启 `ascii_classes`，经由 `find_iter`、`is_match` 和
`is_match_fmt`；Go 拒绝的模式；Go 的名称比较。`regex_search` 和 `regex_match` 模糊测试目标在字典中加入
新语法后运行（4 个 worker，各 5 分钟，两次），第二次无发现。

gpu51 上 `codec-bench regex` 与 `logregex` 与 `main` 的 A/B（BENCHMARKS“akio-regex 中 Go 的正则表达式语法”）：
路由与日志过滤模式编译出的程序与之前相同。最初的构建在一个日志模式上慢 8%、5 ns 的路由用例慢 4–9%，而匹配器
代码未变、大小相同：差别在于热循环在二进制中的位置。两边都把循环对齐到 64 字节构建时结果相同（0.990–1.008）；
新的解析函数标为 `#[cold]` 与 `#[inline(never)]`，合入的版本各用例为 `main` 的 0.925–1.023 倍。
