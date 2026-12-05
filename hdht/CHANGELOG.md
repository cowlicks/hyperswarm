# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<!-- next-header -->

## [Unreleased] - ReleaseDate

### Added

### Changed

- Breaking: `Error` variants no longer end in `Error`: `RpcError`, `CompactEncodingError`,
  `IoError`, `LibSodiumGenericHashError`, `RpcDhtBuilderError`, `RecvError`, `AddrParseError`
  and `HypercoreProtocolError` are now `Rpc`, `CompactEncoding`, `Io`, `LibSodiumGenericHash`,
  `RpcDhtBuilder`, `Recv`, `AddrParse` and `HypercoreProtocol`.
- Breaking: `on_peer_handshake_as_relay` takes `&self` instead of `&mut self`.
- Clippy now lints the public API too (`avoid-breaking-exported-api = false` in `.clippy.toml`).

### Removed



## [0.1.1] - 2026-06-19

### Added

### Changed

### Removed

<!-- next-url -->
[Unreleased]: https://github.com/cowlicks/hyperswarm/compare/hyperdht-v0.1.1...HEAD
[0.1.1]: https://github.com/cowlicks/hyperswarm/compare/hyperdht-v0.1.0...hyperdht-v0.1.1
