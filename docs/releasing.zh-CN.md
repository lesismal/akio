# 发布 akio

[English](releasing.md)

workspace 中所有 crate 共用一个版本号，并以锁步方式发布。引擎在 crates.io 的包名是
`akio-rs`，库名是 `akio`。

1. 设置 `Cargo.toml` 中的 `[workspace.package] version` 和 `[workspace.dependencies]` 中所有
   精确的 `=...` 版本。
2. 把两种语言的变更日志中的 `[Unreleased]` 改成带日期的 `## [x.y.z] - YYYY-MM-DD` 一节：
   `CHANGELOG.md` 和 `CHANGELOG.zh-CN.md`，并更新比较链接与发布链接。
3. 在 Linux 上，如果有公开 API 变化，用 `tools/api/public-api.sh --bless` 更新快照，并与
   变更日志一起提交。
4. 运行 `cargo test --workspace` 和 `cargo package --workspace --no-verify`，两者都必须通过。
5. 准备好 crates.io token（`cargo login` 或 `CARGO_REGISTRY_TOKEN`）后，在发布提交上运行
   `cargo publish --workspace`。Cargo 会按依赖顺序发布；不要只发布子集，因为所有 crate
   相互依赖的版本都是精确的 `=x.y.z`。
6. 给发布提交打 `vX.Y.Z` 标签，推送提交和标签，并创建 GitHub release；随后检查 crates.io、
   docs.rs 和 CI 的 semver-checks 任务。

引擎包名是 `akio-rs`：用户在 `Cargo.toml` 中写 `akio-rs = "1"`，在 Rust 中写
`use akio::...`。
