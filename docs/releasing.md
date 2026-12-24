# Releasing akio

[中文](releasing.zh-CN.md)

All workspace crates share one version and are released in lockstep. The engine's crates.io
package is `akio-rs`; its library crate is `akio`.

1. Set `[workspace.package] version` in `Cargo.toml` and the exact `=...` versions in
   `[workspace.dependencies]`.
2. Move the changelog's `[Unreleased]` section to a dated `## [x.y.z] - YYYY-MM-DD` section in
   both `CHANGELOG.md` and `CHANGELOG.zh-CN.md`, and update the comparison and release links.
3. On Linux, update any public API snapshot with `tools/api/public-api.sh --bless` and commit
   it together with the changelog entry.
4. Run `cargo test --workspace`, `cargo package --workspace --no-verify`, and
   `tools/release/publish.sh --dry-run`; all must pass.
5. With a crates.io token (`cargo login` or `CARGO_REGISTRY_TOKEN`), run
   `tools/release/publish.sh` (or `cargo publish --workspace`) from the release commit.
   The script publishes all 44 crates in topological dependency order, skips already-live
   versions, waits for index visibility, and automatically sleeps through crates.io `429`
   new-crate rate-limit windows so the whole workspace finishes unattended. Do not publish a
   subset: all crates use exact `=x.y.z` dependencies on each other.
6. Tag the release commit `vX.Y.Z`, push the commit and tag, and publish the GitHub release.
   Then check crates.io, docs.rs and the semver-checks CI job.

The engine package is `akio-rs`; users write `akio-rs = "1"` in `Cargo.toml` and
`use akio::...` in Rust.
