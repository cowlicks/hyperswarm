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



## [0.0.5] - 2026-12-15

### Added

### Changed

- Dependencies bumped, including `rand` to 0.10, `arrayvec` to 0.7 and `thiserror` to 2.

### Fixed

### Removed



## [0.0.4] - 2026-12-07

### Added

- Sockets besides the main one, for holepunching, where each connection talks from a socket
  (and so a NAT mapping) of its own, as JS does with `opts.socket`:
  - `SocketId` names a socket; `SocketId::MAIN` is the node's own. Incoming requests and
    responses record the socket they arrived on, and `OutRequestBuilder::socket` picks the one
    a request leaves from. A resend leaves from where the first send did.
  - `Rpc::attach_socket` starts reading a socket and lets requests and replies leave from it;
    `Rpc::detach_socket` stops, failing requests still waiting on it at once. Traffic on an
    attached socket carries no node id and never reaches the routing table.
  - `DhtConfig::socket_factory` (a `SocketFactory`) makes the sockets a pool hands out.
  - `Rpc::poll_holepunch` yields the holepunch datagrams (one byte or less, as in JS) that
    arrive on an attached socket. `MessageDataStream` yields them as `Incoming::Holepunch`
    instead of failing to decode them; on the main socket they are dropped, as in JS.
  - `WeakRpc`, from `Rpc::downgrade`, so a holder of a socket does not keep the node alive.
- `Rpc::relay`, the equivalent of JS's `req.relay`: forwards a request once, keeping its tid,
  command and target, without tracking it.
- `OutRequestBuilder::send_once` gives up after one send instead of three, like JS's
  `retry: false`.
- Firewall state, as in JS: a node is firewalled until a check clears it, and only then takes
  up an id. `Rpc::is_firewalled`, `Rpc::clear_firewalled`, `DhtConfig::set_firewalled`, and
  `DhtConfig::assume_firewalled` to skip the check. `DhtConfig::set_address` marks a node
  reachable, as JS's bootstrapper does.
- `DhtConfig::no_local_connection`, read by hyperdht, turns off connecting to peers behind the
  same NAT over their private addresses (JS's `localConnection: false`).
- `Rpc::nodes_by_recency`, `Rpc::bootstrap_nodes` and `Rpc::own_address`.
- `MsgData`, `Incoming` and `MessageDataStream` are exported, so the type `DhtConfig::socket`
  holds can be named and a node run on a socket the caller built, such as one on a simulated
  network.

### Changed

- Breaking: `Error` variants no longer end in `Error`: `CompactEncodingError`, `IoError`,
  `LibSodiumGenericHashError`, `RpcDhtBuilderError`, `RecvError`, `AddrParseError`,
  `RequestChannelSendError` and `RequestBuilderError` are now `CompactEncoding`, `Io`,
  `LibSodiumGenericHash`, `RpcDhtBuilder`, `Recv`, `AddrParse`, `RequestChannelSend` and
  `RequestBuilder`.
- Breaking: `IdBytes::to_vec` takes `self` by value, since `IdBytes` is `Copy`.
- Breaking: `Rpc::respond` takes the `SocketId` to reply from; pass the request's `socket`.
- Breaking: `MessageDataStream::defualt_bind` is renamed `default_bind`, and binds `0.0.0.0:0`
  instead of `127.0.0.1:0`, as JS does. Linux refuses to send from a loopback-bound socket to a
  public address, so a node not given a socket could reach no public bootstrap node or peer.
  Loopback tests that hand a node's address to others should bind `127.0.0.1:0` explicitly.
- Unanswered requests are resent every second and time out after the third send, as in JS's
  `io.js`. The waiting future gets `Error::Timeout`, a query marks the node failed, and the node
  leaves the routing table. Before, nothing timed a request out, and each dead node stalled a
  query for 10 s.
- Requires `udx` 0.3.
- Clippy now lints the public API too (`avoid-breaking-exported-api = false` in `.clippy.toml`).

### Fixed

- A relay forwarded a handshake as a tracked request and resent it every second, so the server
  built a second connection for it whose close later ended the real one; live replication
  through a relay died about 15 s in. Both hops now use `Rpc::relay`.
- `MessageDataStream` woke itself on every `Pending`, keeping every idle node at 100% of a core
  or more.
- A pending request future discarded the node's queued events while driving it, so an incoming
  `RpcEvent::CustomRequest` could be lost while any request was in flight.
- Sockets and timers were polled with only the current poller's waker, so a reply or resend
  deadline could wake a task that had already finished instead of the one waiting.
- A reply arriving after its request timed out no longer hits a `todo!()`.
- A request that cannot be encoded, which today means one to an IPv6 address, fails at once
  with the encoding error instead of panicking the node. A query stops waiting on that peer.
- A reply to a `FIND_NODE` or `DOWN_HINT` sent with `Rpc::request`, outside a query, no longer
  panics the node; the request gets it, as in JS.

### Removed

- Breaking: `Rpc::request2` and `OutRequestBuilder::from_request`; use `Rpc::relay`.
- Breaking: the `Commit` enum, `QueryArgs::commit` and `RpcEvent::ReadyToCommit`, with the
  internal commit state machine behind them. Nothing committed through them, and their paths
  ended in `todo!()`. To commit after a query, send requests to its result's
  `closest_replies`, as hyperdht's announce does.
- The unused `prost-build` build-dependency.



## [0.0.3] - 2026-08-24

### Added

- `DhtConfig::set_address` / `Rpc::set_address`, telling a node the address other nodes
  reach it on. A node's id is the hash of that address, and a bootstrap node has no peer to
  learn it from, so it has to be told - the equivalent of JS dht-rpc's
  `DHT.bootstrapper(port, host)` seeding its NAT sampler.
- `id_from_address`, exported so that "a node's id is the hash of its address" is
  checkable from outside the crate.

### Changed

- A node no longer drops incoming requests while it is driving a query, request or
  bootstrap of its own. Those futures have to poll the same state machine to make
  progress, and used to discard the `RpcEvent`s that came out of it, so a
  `RpcEvent::CustomRequest` that arrived at the wrong moment was lost and the peer that
  sent it waited out its timeout. Events are now queued for whoever polls `Rpc` as a
  `Stream`, and every registered poller is woken rather than only the most recent one.

- `Rpc::respond`'s `closer_nodes` argument now means what the same argument means in JS
  dht-rpc: `None` sends the closest nodes this node knows to the request's target, instead
  of sending an empty list. The peers in that list are the only candidates a requester's
  query iterator ever gains, so a handler that omitted them stranded every query at its
  seed set. Pass `Some(nodes)` to name peers explicitly, and `Some(vec![])` for a reply
  that is not part of a query walk.

- A node now derives its id from its own address rather than from random bytes. `validate_id`
  only accepts a claimed id that really is the hash of the address a message came from, so a
  random id never matched and `add_node` was never reached from `on_request`/`on_response`:
  routing tables stayed empty, and every query stopped at the node it was seeded with. A node
  now starts ephemeral, claiming no id, learns its address from the `to` field replies echo
  back, and settles once enough of them agree - rebuilding its routing table around the new
  id and bootstrapping once more so peers see it. A node asked to stay ephemeral never
  settles, and an id pinned through `config.local_id` is left alone.

- A query no longer contacts the node that started it. Peers hand back whoever they think is
  closest, which can include us; JS dht-rpc filters that out and this did not, so a node
  could stall its own query for a peer timeout waiting on itself.

- `DhtConfig::empty_bootstrap_nodes()` is now distinguishable from leaving the list unset, via
  `allow_default_bootstrap`. Crates layered on top (hyperdht) fill an empty list with their own
  defaults, so asking for no bootstrap nodes used to get you the public ones.

### Removed



## [0.0.2] - 2026-06-17

### Added

Initial release

### Changed

### Removed

<!-- next-url -->
[Unreleased]: https://github.com/cowlicks/hyperswarm/compare/dht-rpc-v0.0.5...HEAD
[0.0.5]: https://github.com/cowlicks/hyperswarm/compare/dht-rpc-v0.0.4...dht-rpc-v0.0.5
[0.0.4]: https://github.com/cowlicks/hyperswarm/compare/dht-rpc-v0.0.3...dht-rpc-v0.0.4
[0.0.3]: https://github.com/cowlicks/hyperswarm/compare/dht-rpc-v0.0.2...dht-rpc-v0.0.3
[0.0.2]: https://github.com/cowlicks/hyperswarm/compare/dht-rpc-v0.1.0...dht-rpc-v0.0.2
