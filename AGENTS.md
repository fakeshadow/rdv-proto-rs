# Agent guide for rdv-proto-rs

Read [README.md](README.md) and [docs/RDV.md](docs/RDV.md) before making changes.

## Ground rules

- **No game-derived files or secrets in this repository**: never add game executables, decrypted binaries, extracted assets, access keys, station keys, raw tickets, packet captures, or decompiler exports. Keep tests strictly on reviewed synthetic fixtures.
- **Keep title-specific protocols out of this crate**: `rdv-proto-rs` owns shared PRUDPv0 transport and standard SDK-branch layers (`online_sdk`, `hermes_rv`). Title-specific custom RPC protocols, admission policies, persistence, and I/O runtimes belong in downstream server projects.
- **Safe, bounded, fail-closed Rust**: preserve `unsafe_code = "forbid"` in [Cargo.toml](Cargo.toml), checked release arithmetic (`overflow-checks = true`), explicit wire widths/endianness, bounded allocations/decompression, and no panics/`unwrap` on reachable untrusted input paths.
- **No implicit commits or publication**: preserve the MIT [LICENSE](LICENSE), and do not run `git commit` or `cargo publish` without explicit owner approval.

## Validation

Run with the pinned Rust `1.99.1` toolchain ([rust-toolchain.toml](rust-toolchain.toml)):

```text
cargo fmt --all -- --check
cargo test --locked --offline
cargo clippy --all-targets --locked --offline -- -D warnings
cargo build --release --locked --offline
```

Report unit-test verification separately from real-client acceptance (which requires downstream server integration and explicit device testing).
