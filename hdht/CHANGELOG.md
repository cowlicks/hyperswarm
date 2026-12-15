# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<!-- next-header -->

## [Unreleased] - ReleaseDate

### Added

### Changed

### Fixed

### Removed



## [0.3.0] - 2026-12-15

### Added

- The announce `bump` from JS hyperdht 6.24: a timestamp an announcer may set, which storing nodes keep the largest of per topic and return in LOOKUP replies. Encoded and decoded in announces and LOOKUP replies, and exposed as `LookupResponse::bump`. Rust nodes do not store bumps yet, so they reply with 0.

### Changed

- Dependencies bumped, including `rand` to 0.10 and `thiserror` to 2.
- **Breaking:** `hypercore_handshake` bumped to 0.8, whose `CipherTrait` `Connection` implements.
- A LOOKUP reply from a Rust node ends with a bump, as JS nodes' replies do.

### Fixed

- Debug builds panicked (`assertion failed: _rest.is_empty()`) on the first LOOKUP reply from a current JS node, which on the public DHT is almost every lookup, because the reply's trailing bump was not decoded.

### Removed



## [0.2.0] - 2026-12-07

### Added

- Holepunching, ported from JS (`holepuncher.js`, `connect.js`, `server.js`), so two peers
  behind NATs can connect, Rust to Rust and Rust to JS in both directions:
  - A node works out the kind of NAT it is behind (consistent or random) by pinging a few DHT
    nodes and comparing where each saw it, as JS's `nat.js` does.
  - Each connection talks from a socket of its own, from a socket pool, so it gets a NAT
    mapping of its own.
  - The holepunch negotiation is sealed end to end, so relays cannot read the firewall verdict
    or the addresses to aim at (JS's `secure-payload.js`).
  - A firewalled server offers relays in its handshake and answers the client's holepunch
    rounds; a firewalled client runs JS's rounds through the server's relay. Both punch in
    JS's cases.
  - Consistent NATs punch with JS's probe rounds. With one random NAT, the consistent side
    guesses ports and the random side opens 256 birthday sockets, one random punch at a time,
    20 s apart, as in JS. Two random NATs give up after the probe round with JS's error names.
  - `Error::HolepunchFailed` carries JS's name for why: `REMOTE_ABORTED`,
    `HOLEPUNCH_PROBE_TIMEOUT`, `HOLEPUNCH_DOUBLE_RANDOMIZED_NATS` and so on.
- The LAN shortcut, as in JS: peers share their private addresses, and a client that finds the
  server behind its own public address connects over the private one, so two peers behind a
  router that does not hairpin can still connect. Turn it off with
  `DhtConfig::no_local_connection`.
- The firewall check, as in JS: after bootstrapping, a node asks a few nodes to reply to a
  socket that has never sent anything. `Dht::firewalled` reports the verdict, and handshakes
  only claim `Open` when it passed. A firewalled node stays ephemeral (claims no id), and checks
  again after 20 minutes, then every 60 while its address changes.
- Relaying of `PEER_HOLEPUNCH` rounds between a client and a server, as JS's relays do.
- Handshakes through two relays, as in JS: a relay passes a forwarded handshake on to the relay
  the server announced through (`FROM_SECOND_RELAY`), and the server answers through the relay
  the client reached first. Before, a node sent either mode panicked.
- `Dht::connect_with_keypair` and `PeerHandshakeArgs::local_keypair`, so a server knows a client
  by the keypair it announces under instead of a fresh random key. hyperswarm uses these to
  keep one connection per peer pair.
- `Dht::id`, `Dht::set_address` (tells a node, such as a bootstrap node, the address others
  reach it on), and `WeakConnection`, `Connection::downgrade`, `Connection::destroy`,
  `Connection::is_closed` and `Connection::bytes_received`.
- Each connection a `PEER_HANDSHAKE` creates is logged with its mode, addresses, relay and UDX
  stream ids, so a connection can be matched across peers' logs.

### Changed

- Breaking: `Error` variants no longer end in `Error`: `RpcError`, `CompactEncodingError`,
  `IoError`, `LibSodiumGenericHashError`, `RpcDhtBuilderError`, `RecvError`, `AddrParseError`
  and `HypercoreProtocolError` are now `Rpc`, `CompactEncoding`, `Io`, `LibSodiumGenericHash`,
  `RpcDhtBuilder`, `Recv`, `AddrParse` and `HypercoreProtocol`.
- Breaking: `Dht::lookup` takes only the target. Its `Commit` argument is gone with dht-rpc's
  `Commit` enum; drop the `Commit::No`.
- Breaking: `on_peer_handshake_as_relay` takes `&self` instead of `&mut self`.
- Breaking: `Connection::new` and `Connection::new_with_rpc` are no longer public; connections
  come from `Dht::connect` and `Server`.
- Breaking: requires `hypercore_handshake` 0.7, so connections implement 0.7's `CipherTrait`,
  and dht-rpc 0.0.4.
- Breaking: `DhtConfig::empty_bootstrap_nodes()` now means "join no network". Before, an empty
  list was filled with the public bootstrap nodes, so a local test network contacted the
  internet.
- A node's id is derived from its address, as dht-rpc requires, instead of random bytes, so
  routing tables fill and lookups walk past the first node.
- The DHT socket binds `0.0.0.0:0` by default instead of `127.0.0.1:0`, which could not reach
  any public bootstrap node or peer. Loopback tests should bind `127.0.0.1:0` explicitly.
- A server announces to the 3 nodes closest to its key, as JS does, instead of to every closest
  reply its lookup finds (about 20 on a large network). It unannounces from no more than those.
- Requires `udx` 0.3 and `uint24le_framing` 0.2.1.
- Clippy now lints the public API too (`avoid-breaking-exported-api = false` in `.clippy.toml`).

### Fixed

- `PEER_HOLEPUNCH` reached a `todo!()`, so one message from any peer behind a NAT took a node
  down.
- A relay resent a forwarded handshake every second, so the server built a second connection
  whose close ended the real one; live replication through a relay died about 15 s in. Relays
  now forward once, with dht-rpc's `Rpc::relay`.
- A server built a new connection for each resent copy of a handshake. It now answers a resend
  from a cache, for 10 s, as JS does.
- `DhtInner::poll_next` handled one rpc event and returned `Pending`, so events queued behind it
  waited for an unrelated wake, and a relay could miss a handshake.
- Encoding of `Holepunch` messages.
- A server's handshake reply that is not a handshake payload, or that names no UDX stream,
  panicked the client. It now fails that handshake with `Error::BadMsgFromPeer`, and `connect`
  moves on to the next peer.
- A request with a command hyperdht does not handle, such as JS's `MUTABLE_GET`, panicked the
  node. It is now logged and ignored.

### Removed



## [0.1.1] - 2026-06-19

### Added

### Changed

### Removed

<!-- next-url -->
[Unreleased]: https://github.com/cowlicks/hyperswarm/compare/hyperdht-v0.3.0...HEAD
[0.3.0]: https://github.com/cowlicks/hyperswarm/compare/hyperdht-v0.2.0...hyperdht-v0.3.0
[0.2.0]: https://github.com/cowlicks/hyperswarm/compare/hyperdht-v0.1.1...hyperdht-v0.2.0
[0.1.1]: https://github.com/cowlicks/hyperswarm/compare/hyperdht-v0.1.0...hyperdht-v0.1.1
