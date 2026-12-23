# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Host::service_until` lets a caller wake the receive wait without interrupting outgoing sends.

## [0.2.1] - 2026-12-23

### Fixed

- Unreliable packets are no longer dropped after a reliable packet on the same channel, when the sender counts them from 1 again after each reliable one, as ENet does.
- Fragments of unreliable packets now carry the number of the reliable packet before them, as ENet does. A host with this version drops the fragmented unreliable packets that version 0.2.0 or older sends after a reliable packet on the same channel.

## [0.2.0] - 2026-12-20

### Added

- `Host::from_socket` and the `UdpSocketImpl` trait: run a host on an existing socket, such as a socket of a userspace network stack ([#5](https://github.com/hgaiser/tokio-enet/pull/5), @scottjab).
- `HostConfig::intercept`, `Event::Intercepted` and `Host::send_to`: claim the datagrams of another protocol that shares the port, and answer them from the host's socket.
- `Host::set_peer_address`: move a peer to a new address, for a client whose address changed.

### Changed

- `Host::new` is replaced by `Host::bind(address, config)` and `Host::from_socket(socket, config)`, and `HostConfig` no longer has `address`. Replace `Host::new(HostConfig { address: Some(a), .. })` with `Host::bind(a, HostConfig { .. })`; a client-only host binds `0.0.0.0:0` or `[::]:0` ([#5](https://github.com/hgaiser/tokio-enet/pull/5)).
- `Event` has a new variant, `Intercepted`: a `match` on it needs an arm for it.

### Fixed

- A host bound to `::` accepts IPv4 peers on every platform: the socket clears `IPV6_V6ONLY`, which FreeBSD and Windows set by default ([#4](https://github.com/hgaiser/tokio-enet/pull/4), @ocochard).

## [0.1.1] - 2026-06-14

### Added

- CI workflow check for README.md.

### Changed

- Pinned dependency versions to exact patch versions for reproducible builds.
- Removed platform-dependent `socket2` feature for cross-platform compatibility ([#3](https://github.com/hgaiser/tokio-enet/pull/3)).

### Fixed

- `socket::Socket` no longer uses `socket2::Socket::only_v6()` which is not available on all platforms.

## [0.1.0] - 2026-03-19

### Added

- Initial implementation of the ENet protocol in pure Rust.
- `Host` for creating ENet servers and clients.
- `Peer` for managing connections to remote peers.
- `Packet` for sending and receiving data.
- `Channel` for ordered, unreliable messaging.
- `Compressor` type for protocol-level compression.
- `Socket` abstraction over UDP sockets.
- Protocol codec for encoding/decoding ENet packets.
- Connection test suite.
