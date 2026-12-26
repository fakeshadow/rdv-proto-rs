# rdv-proto-rs

An independently implemented, socket-free Rust library providing PRUDPv0 `OnlineCore` transport state machines, wire codecs, first-flight inspection, and Ubisoft Rendez-Vous (RDV) SDK-branch protocol modules.

## Legal and license status

This is an independent community project, not affiliated with, endorsed by, or sponsored by any game developer, publisher, or platform provider. Game and platform names, trademarks, and original content belong to their respective owners. This crate contains no game executables, assets, keys, credentials, or publisher secrets.

Licensed under the MIT License ([LICENSE](LICENSE)).

## Limitations

- **Library only (no I/O or game logic)**: `rdv-proto-rs` owns deterministic, bounded transport/codec state machines (`prudp`, `crypto`, `transport`, `reliable`, `heartbeat`, `handshake`, `endpoint`, `connection`, `connectionless`) and standard SDK-branch RPC/DDL layers (`online_sdk`, `hermes_rv`). UDP/TCP sockets, admission policy, account/session storage, and title-specific custom protocols belong to downstream server adapters.
- **No built-in game credentials or default keys**: access keys, station cipher keys, station IDs, directional bindings, and checksum seeds must be supplied explicitly by the caller (e.g. extracted at runtime from user-owned game files).
- **Bounded protocol coverage**: currently supports PRUDPv0 `OnlineCore` profiles (`LegacyChecksum1Rc4` + `online_sdk` numeric RMC, and `Checksum4Rc4` + `hermes_rv` string-dispatched RV). PRUDPv1, NAT traversal, optional security modes, and uninspected title variants are out of scope and fail closed.
- **Offline synthetic verification only**: passing unit and full-stack tests does not establish real-console or retail client acceptance.

## Module layout

- `prudp`: PRUDPv0 `OnlineCore` framing (`Profile::{LegacyChecksum1Rc4, Checksum4Rc4}`, `ChecksumSeed::{U8, U32}`, `checksum1`, `checksum4`, `encode_frame`, `decode_datagram`) and stateless first-flight inspection (`prudp::inspect::{inspect_syn_shape, match_syn, inspect_rpc_envelope}`).
- `online_sdk`: Ubisoft `OnlineSDK 1.4.x` / classic Quazal numeric RMC (`online_sdk::rmc`, `online_sdk::calls`; re-exported at top-level `rmc` and `calls`).
- `hermes_rv`: Ubisoft `Hermes / RendezVousClientSDK` string-dispatched RV (`rv`, `calls`, `ddl`, `simple_auth`, `game_session`, `notification`, `user_storage`).
- Shared transport layers: `crypto`, `transport`, `reliable`, `heartbeat`, `handshake`, `endpoint`, `connection`, `connectionless`.

See [docs/RDV.md](docs/RDV.md) for the transport, handshake, endpoint, and SDK-branch contracts.

## Build and test

Pinned toolchain: Rust `1.99.1` ([rust-toolchain.toml](rust-toolchain.toml)), edition `2024`, MSRV `1.99`, `#![forbid(unsafe_code)]`, checked release arithmetic (`overflow-checks = true`).

```text
cargo fmt --all -- --check
cargo test --locked --offline
cargo clippy --all-targets --locked --offline -- -D warnings
cargo build --release --locked --offline
```

Registry sources must already be present in the local Cargo cache for `--offline`.
