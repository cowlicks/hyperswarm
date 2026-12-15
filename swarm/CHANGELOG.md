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

### Changed

- Dependencies bumped, including `rand` to 0.10 and `thiserror` to 2.
- **Breaking:** connections implement `CipherTrait` from `hypercore_handshake` 0.8 (was 0.7), as hypercore 0.17.0-alpha.3 needs.

### Fixed

### Removed



## [0.2.0] - 2026-12-07

### Added

- `SwarmConfig::keypair`, so a swarm keeps its identity across restarts. Without it each start generated a new keypair, and announcements from the previous run pointed at a key nobody held until they expired.
- Firewalled peers connect to each other by holepunching, through hyperdht.
- `ConnectionInfo::{pending_client, connected, is_pending_client, is_closed, looks_orphaned}`, `ConnectionSet::{insert, closed}`, `keep_incoming_connection` (the tie-break between two connections to one peer) and `ORPHANED_SERVER_CONNECTION_AFTER`.
- `Debug` for `Swarm` and `SwarmEvent`.

### Changed

- **Breaking:** one connection per pair of peers, as in JS hyperswarm. Our own attempt is registered before it opens, and when both ends dial each other, both keep the connection initiated by the peer with the larger public key. Previously both ends kept both connections. A peer whose connection closed is dialed again.
- The swarm connects with its own keypair, so peers know it by the key it announces. Previously each connection used a fresh key.
- **Breaking:** `ConnectionInfo::new` replaced by `pending_client` and `connected`, and `ConnectionSet::add` by `insert` and `keep_incoming_connection`.
- The DHT socket binds `0.0.0.0:0` by default (from dht-rpc), so a swarm with no explicit socket can reach public bootstrap nodes and peers.
- Requires hyperdht 0.2 and dht-rpc 0.0.4.

### Fixed

- A swarm polled from several tasks (a driver, `connections()`, `flush()`) could stop running when the task that polled it last stopped polling it, for example once `flush()` returned. The swarm now wakes every task that polls it.
- A swarm that both announces and looks up a topic connected to itself. Lookup results with our own public key are skipped, as in JS.
- An incoming connection the peer never completed blocked the peer's retries for about 13 s, until UDX gave up on it. One that has received nothing for 3 s now counts as gone.
- A deadlock in `ConnectionStream`'s debug log, when a writer such as `Swarm::leave` queued between its two reads. Only reachable with `hyperswarm=debug`.
- Tracking a topic's closest replies dropped nodes it should have kept, and never added a further node while the list was not full.

### Removed

- **Breaking:** `AddResult`, `ConnectionInfo::bytes_transferred`, and `ConnectionSet::{client_count, server_count, get_mut, iter, iter_mut}`.

## [0.1.0] - 2026-06-19

### Added

### Changed

### Removed

<!-- next-url -->
[Unreleased]: https://github.com/cowlicks/hyperswarm/compare/hyperswarm-v0.3.0...HEAD
[0.3.0]: https://github.com/cowlicks/hyperswarm/compare/hyperswarm-v0.2.0...hyperswarm-v0.3.0
[0.2.0]: https://github.com/cowlicks/hyperswarm/compare/hyperswarm-v0.1.0...hyperswarm-v0.2.0
[0.1.0]: https://github.com/cowlicks/hyperswarm/compare/hyperswarm-v0.1.0...hyperswarm-v0.1.0
