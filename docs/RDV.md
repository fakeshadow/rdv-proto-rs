# Shared RDV / PRUDP library (`rdv-proto-rs`)

`rdv-proto-rs` is a standalone, socket-free Rust library. It owns the shared PRUDPv0 `OnlineCore` wire codec, checksum variants, station transforms, secure stream transform, shared handshake mechanics, bounded receive/reassembly, reliable output, established endpoint lifecycle, connectionless channel, first-flight wire inspection, and SDK-branch RPC/DDL layers. It has no dependency on any game server crate, game file, configuration extractor, player store, I/O runtime, or platform service. Licensed under the MIT License ([LICENSE](../LICENSE)).

## SDK-branch layout

SDK-branch modules are organized by recovered Ubisoft/Quazal protocol lineage so downstream servers can share transport without mixing incompatible RPC layers:

- `prudp`: shared PRUDPv0 `OnlineCore` framing (`Profile`, `ChecksumSeed`, `checksum1`, `checksum4`, `encode_frame`, `decode_datagram`) and stateless first-flight inspection (`prudp::inspect::{inspect_syn_shape, match_syn, inspect_rpc_envelope}`).
- `station_url`: shared Quazal `StationURL` parsing, server-authoritative peer URL construction (`build_peer_station_urls`, `StationUrlOptions`), and `NATTraversal` probe-relay authorization (`resolve_probe_relay`, `ProbeRelay`) backed by `peer-nat-core`.
- `crypto`: shared KDF (`derive_key`), HMAC-MD5 / RC4 transforms, bounded Quazal Zlib compression/decompression (`compress_zlib_if_smaller`, `decompress`, `uncompressed`), and optional feature-gated `twofish` (`crypto::twofish`) PRUDPv0 Twofish-256-CBC and Kerberos payload/key transforms.
- `online_sdk`: Ubisoft `OnlineSDK 1.4.x` / classic Quazal numeric RMC (`online_sdk::rmc`, `online_sdk::calls`, `Profile::LegacyChecksum1Rc4`, `ChecksumSeed::U8`). Top-level `rmc` and `calls` re-export this module for compatibility.
- `hermes_rv`: Ubisoft `Hermes / RendezVousClientSDK` string-dispatched RV (`hermes_rv::rv`, `hermes_rv::calls`, `hermes_rv::ddl`, `hermes_rv::simple_auth`, `hermes_rv::game_session`, `hermes_rv::notification`, `hermes_rv::user_storage`, `Profile::Checksum4Rc4`, `ChecksumSeed::U32`, per-request DDL class-version map, `'*'`-suffixed success responses, swapped-`Data4` 16-byte `Guid`, `QResult`, `Variant`, `ClientVersionInfo`, `RvConnectionData`, `Property`, `SimpleAuthenticationProtocol` `LoginWithToken_V2`/`Register_V1`, standard `GameSessionProtocol` `RegisterURLs_V1`/`SearchSessionsWithParticipants_V1`, `NotificationProtocol::ProcessNotificationEvent_V1` + strict `cJSON`-compatible `NotificationJson`, and all 17 compiled `UserStorageProtocol` request/response codecs).

## Supported profiles

Adapters must explicitly select a `prudp::Profile` (re-exported as `endpoint::Profile`) paired with matching typed `ChecksumSeed` values:

- `Profile::LegacyChecksum1Rc4` + `ChecksumSeed::U8`: PRUDPv0 with 1-byte folded checksum, LE field layout, station types 2/3 with the five-byte station cipher key, and `online_sdk` numeric RMC encoding.
- `Profile::Checksum4Rc4` + `ChecksumSeed::U32`: PRUDPv0 with 4-byte LE checksum (`checksum4`), LE field layout, station types 2/3 with the five-byte station cipher key, and `hermes_rv` string-dispatched RV encoding.

Keys, station IDs, directional sessions/signatures, and checksum seeds are supplied by the adapter. There are no compiled game credentials or assumed default seeds. Mismatched `(Profile, ChecksumSeed)` pairs or handshake/endpoint profile disagreements fail closed at construction.

Optional Cargo feature `twofish` enables `crypto::twofish` for Quazal titles that use Twofish-256-CBC PRUDPv0 payload encryption and Twofish-256-CBC + HMAC-MD5 Kerberos envelopes instead of RC4 (`derive_access_key_material`, `kerberos_twofish_key`, `quazal_add_padding`/`quazal_remove_padding`, `build_prudp_iv_ctx`, `derive_prudp_iv`, `encrypt_prudp_payload`/`decrypt_prudp_payload`, `kerberos_encrypt`/`kerberos_decrypt`). All access keys, salts, and passwords remain adapter-supplied. Default builds do not pull in `twofish`, `cbc`, or `cipher`.

`prudp::inspect` provides pure, stateless helpers to classify first-flight PRUDPv0 `SYN` datagrams (`inspect_syn_shape`, `match_syn`) and decrypted/decompressed first RPC envelopes (`inspect_rpc_envelope`) for diagnostics, offline capture tooling, or explicitly allowlisted routing. Ambiguous matches fail closed; production listeners should still pin their expected `Profile` explicitly.

The raw codec recognizes packet kinds 0–5. Recognizing a kind does not implement its lifecycle. The endpoint accepts established DATA, DATA ACK, reliable DISCONNECT/ACK, and empty PING requests. SYN/CONNECT admission belongs to the adapter; unsupported controls and unknown flag combinations fail explicitly. PING ACKs are accepted only for a matching, outstanding scheduled probe when heartbeat is enabled. Disconnect body mode must be selected explicitly: empty or one opaque byte. The library does not interpret that byte as a game action.

Neither the crate name nor passing synthetic tests establishes compatibility with other PRUDP versions (such as PRUDPv1), optional security modes, NAT traversal, or uninspected titles. A new adapter must pin its own wire and service contract and add independent vectors before claiming support.

## Handshake admission contract

`handshake::Handshake` owns SYN/CONNECT framing, cookies, directional binding, initial reliable sequences, deadline, and exact logical retry caching. The owner supplies the explicit profile, identity values, station configuration, and input/reply budgets. There is no built-in permissive admission policy. Every service implements `Admission::admit`, `validate`, and `release` with its own typed handle. An error from `admit` must leave no service allocation behind; the core calls `release` if a successful admission returns an oversized/unencodable reply. Constructor preflight verifies that the maximum configured reply fits before admission begins.

Only one control frame is admitted per call. Checksums, remote address, station pair, issued cookie, session, and initial sequence are checked before invoking the service. A retry is bound to its session, signature, and decoded payload digest; optional length framing may differ. Established retries and polling revalidate the service handle. Closing or failed validation releases it once and drops the confirmation cache. No raw CONNECT request is cached. A rejected request returns a Rust error; mapping that to a supported wire failure or connection-drop policy still belongs to the I/O integration.

Pending timeout is absolute and does not renew on SYN/CONNECT retries. Established lifetime must come from service validation or the adapter's absolute deadline. The owner must keep the same authority for admission, validation, and release, drive `poll`, and coordinate handshake-cache removal with established endpoint closure. A returned binding is a snapshot, not continuing permission.

## Endpoint and connection contract

`connection::Connection` composes the handshake and endpoint for one remote address. It preflights both configurations, requires matching keys, profiles, and frame limits, routes single SYN/CONNECT controls separately from established traffic, and retains the original endpoint on CONNECT retries. Mixed control/DATA datagrams are rejected before delivery. Admission is revalidated on receive, enqueue, and timer polling. Endpoint closure releases the service handle once while retaining only the bounded final DISCONNECT ACK cache. Call `close` with the same admission authority before removing the connection or shutting down; the core does not own the service ledger. It accepts complete message bytes and does not implicitly add any service cipher.

Construct `endpoint::Endpoint` only after admission, with the full remote IP/port, both directional bindings, initial reliable sequences, and explicit resource/timer policies. Incoming and outgoing session bytes and header signatures can differ. An endpoint owns its sender and receiver. `enqueue` accepts complete transport messages, after any required service secure-stream transform. `receive` returns outbound datagrams and reassembled bytes; the caller applies the service transform and dispatches RPC. A transport ACK never asserts an application transaction committed.

The endpoint verifies the remote, checks every frame checksum, matches every directional header, and validates/transforms the entire datagram before applying any frame. Decoded bytes per datagram are bounded. Framing/validation errors produce no delivery or ACK; semantic reassembly/ACK-state failures close both directions. A control-only packet never becomes an application request. When a remote disconnect arrives, any messages from that same datagram are discarded and `disconnected` is returned.

Call `poll` even when no packets arrive. It drives retransmission and enforces monotonic time, incomplete-message expiry, idle time, and absolute endpoint lifetime. Successful traffic can refresh idle time; it cannot renew the absolute lifetime or a message's assembly/retry lifetime. Timer values are owned server policy, not recovered client defaults. The I/O layer must separately enforce aggregate peer/memory/rate limits.

Reliable DATA ACKs retire individual packets, not all earlier sequences. Selective ACKs cannot widen the window beyond the oldest missing packet. Retries reuse encoded bytes. Fragment indices run 1–255, wrap to 1, and terminate at 0. Sequence numbers can wrap numerically, but each initial sequence position can be consumed only once per incarnation (`Sender::remaining_sequences`, `Receiver::remaining_sequences`, `Endpoint::sequence_budget`). Renewal is not implemented in the transport layer; owners must stop new calls before exhaustion, drain pending work, reserve an outgoing position for DISCONNECT, and perform a fresh handshake/admission.

For local graceful close, wait for DATA ACKs, call `disconnect`, and continue polling for its reliable retry/ACK or timeout. New DATA cannot be enqueued while closing. A remote close releases sender/reassembly buffers immediately, with a bounded cached final ACK for matching disconnect retries. `is_closed` is already true during this linger period: no new application admission is allowed. The linger deadline never extends on retry. `close` cancels everything, including the cached ACK. Buffer release is not cryptographic zeroization.

## Heartbeat, adaptive retries, and connectionless channel

Optional `endpoint::Settings::heartbeat` schedules empty PING probes on an independent sequence. The owner supplies the interval and response timeout in milliseconds and drives `poll` with monotonic time. The timeout must be positive and no greater than the interval, and the interval must be shorter than the idle limit. Delayed polling emits at most one probe, without a catch-up burst. Probes are not retransmitted. A matched, timely ACK updates `round_trip()` statistics; duplicate, stale, or unrelated PING ACKs neither produce a sample nor refresh the idle deadline.

`reliable::Policy::adaptive` optionally bounds retry timing with explicit minimum and maximum intervals. In an endpoint, adaptive timing requires scheduled heartbeat. Matched PING samples set the base interval to smoothed RTT plus four times its variation (with a minimum 1 ms margin), clamped to the supplied limits. Retries multiply that base by the transmission attempt number, capped at the maximum. DATA ACKs are not RTT samples.

`connectionless::Channel` implements the type-5 datagram shape separately from `Connection`. It applies the selected profile's station transform and checksum, requires the same configured station byte in both directions and zero session/signature/sequence fields, and returns opaque messages with their remote address. It accepts bounded coalesced frames and validates the entire batch before delivery. No ACK, retry, fragmentation, duplicate suppression, or session admission occurs.

## Inbound, outgoing, and one-way RPC call ledgers

Both `online_sdk::calls` (numeric `(protocol, call_id)`) and `hermes_rv::calls` (string `(protocol_name, call_id)`) provide matching `Inbound` and `outgoing::Outgoing` ownership ledgers:

- `Inbound` tracks unfinished incoming requests within explicit concurrent-pending, message-size, and deadline bounds. Duplicate pending requests are suppressed; changing a pending request or expected response method fails. Completion and cancellation immediately release entries.
- `outgoing::Outgoing` owns server-initiated calls on one admitted transport incarnation (such as `NotificationProtocol::ProcessNotificationEvent_V1`), allocates non-wrapping nonzero call IDs, retains response digests rather than bodies, suppresses exact duplicate replies, rejects changed completed replies, and surfaces expiries via `poll`.
- `begin_one_way` uses the ordinary request envelope only for contracts explicitly requiring no response, reserving an identity without pending response state and rejecting replies.

## Verification boundary

Unit and synthetic integration tests cover hand-computed control bytes, both 1-byte and 4-byte PRUDPv0 profiles, DATA loss/reorder/duplicate/wrap, coalesced corruption, silent expiry, clock reversal, send exhaustion, simultaneous close, lost final ACK, session revocation, numeric RMC, and full-stack Hermes-JD auth/session/notification/user-storage exchanges. They use synthetic fixtures and open no sockets; real-client acceptance belongs to downstream server verification.
