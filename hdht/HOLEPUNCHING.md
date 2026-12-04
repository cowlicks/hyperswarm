# Holepunching: plan and progress

Living record. Update it as slices land. For how holepunching behaves, and what `Open`,
`Firewalled`, `Unknown`, `Consistent` and the rest mean, see
[`HOW_HOLEPUNCHING_WORKS.md`](HOW_HOLEPUNCHING_WORKS.md).

## Goal

Give `on_peer_holepunch` (`src/adht.rs`) a working UDP holepuncher behind its server case, so two peers that are both behind NATs can reach each other directly instead of
failing or relaying forever.

Port of `js/hyperdht/lib/holepuncher.js`, `lib/nat.js`, `lib/router.js`'s `onpeerholepunch`,
and the punch-related parts of `lib/connect.js` and `lib/server.js`.

## Why it is hard to test, and what we did about it

The behaviour under test lives in someone else's router. `tapnat` (`../../tapnat`) moves the
router into the test process: a topology of hosts, NATs and public nodes, driven
deterministically. It is built and already carries real `UdxSocket`s over real simulated
NATs. That is the foundation the test plan below rests on.

## The one fact everything turns on

A NAT either hands out the same external port whoever it is talking to, or a fresh port per
destination. If it is the same port, a third party's report of that port is worth aiming at.
If it is a fresh port per destination, the port a third party saw is the one allocated *for
that third party*, and nobody else will ever see it.

Each peer classifies itself, tells the other, and the pair looks up a strategy. From
`holepuncher.js:188`, with `Open` coerced to `Consistent` (`:329`):

| local | remote | strategy | needs |
|---|---|---|---|
| Consistent | Consistent | `_consistentProbe`: both aim at the reported address | one socket |
| Consistent | Random | `_randomProbes`: fire at random ports, ~1750 tries at 20ms | one socket |
| Random | Consistent | `_openBirthdaySockets`: 256 sockets to spread the mappings | socket pool |
| Random | Random | refuse; relay instead | nothing |

Rows 2 and 3 are the same strategy from its two ends, running simultaneously in one
connection. Row 4 is a real limit, not a gap to fill later: neither side knows where to aim
and neither can make itself aimable, so hyperdht does not try.

## Done

- [x] **`udx` prerequisites** (branch `per-datagram-ttl` in `../../async-udx`). Per-datagram
  TTL with `UdxSocket::send_with_ttl`, because punchers send the first rounds at a low TTL
  (hyperdht uses 5) so they cross the local NAT, creating the mapping that is the whole
  point, but expire before reaching the peer. Delivering them would look like a port scan and
  get the source blocked. Plus `udx::Transport` / `UdxSocket::with_transport`, the seam that
  lets a test substitute a simulated network for the kernel socket.
- [x] **`tapnat`**. NAT model on the RFC 4787 axes with full-cone / port-restricted-cone /
  symmetric as presets, a simulated network, observable drops with reasons, and a seeded
  `ChaCha8Rng` so a failed punch replays. See `../../tapnat/PLAN.md`.
- [x] **Slice A: the classifier** (`src/nat.rs`). `Nat::add` / `update` / `freeze` /
  `is_settled` and the `Firewall` enum. Ports the classification half of `nat.js`; the
  `autoSample` half that chooses which nodes to ping is deliberately left out, because it is
  I/O and has to obey the structured-concurrency rule. 12 unit tests.
- [x] **Slice B: `HolepunchPayload`** (`src/cenc.rs`). The encrypted negotiation that rides
  inside `Holepunch.payload`. Pinned to golden bytes from the real JS encoder.

## Remaining

### Slice P: the socket pool (do first)

Decided 2026-12-01: build the pool before any punching, even though Consistent + Consistent
could get by on the main DHT socket. JS punches from a fresh socket per connection, and
switching to that later would mean a second round of API changes across `rpc` and `hdht`.

**What a pooled socket has to do**, from `js/hyperdht/lib/socket-pool.js` and its callers:

| Job | JS | Rust before this slice |
|---|---|---|
| Created on demand, bound like the main socket | `SocketPool.acquire` | One socket, from `DhtConfig::socket` |
| Send rpc requests from itself: NAT-sampling pings, `PEER_HOLEPUNCH` | `session.ping(node, { socket })` (`nat.js:52`), `dht.request(.., { socket })` (`router.js:142`) | Every send goes out the main socket |
| Send replies from itself: the server answers handshake and holepunch from the puncher's socket | `req.reply(.., { socket: reply.socket })` (`router.js:90, 183`) | `respond` / `relay` use the main socket |
| Receive replies and match them by tid | `SocketRef._onmessage` → `dht.onmessage(socket, ..)` | Only the main socket is read |
| Its traffic is *external*: it must not touch the routing table or our own address | `_addNodeFromNetwork(!external, ..)` (`rpc/index.js:468, 524`) | No such notion. A pooled socket's `to` must never reach the `NatSampler` that picks our node id |
| Hand 1-byte datagrams to its owner | `onholepunchmessage` | They fail to decode and are logged as `InSocketErr` |
| Host the UDX stream once a punch lands | `onconnect(ref.socket, ..)` | `new_connection` hardcodes `rpc.socket()` |
| Close when nobody holds it | refcounted `release()` / `active()` | `UdxSocket` closes when its last clone drops |

Left out on purpose: the 3s linger and `SocketRoutes`. Both serve only `reusableSocket`, which
every Rust payload sends as `false`, and JS's own `acquire` never reuses a socket either.

**Design.**

- `rpc` gives sockets an identity, `SocketId`, with `SocketId::MAIN` for today's socket.
  Incoming requests and responses record the socket they arrived on. `respond` and `relay`
  take the socket to send from, and `OutRequestBuilder::socket` picks one for a request. The
  socket travels beside the wire message, not inside `RequestMsgData`, which stays a pure
  wire type.
- `rpc` can attach and detach extra sockets. `IoHandler` polls all of them. Traffic on an
  attached socket is external. A 1-byte datagram on one surfaces as
  `RpcEvent::HolepunchDatagram { socket, from }`, and on the main socket it is dropped, as in
  JS (`rpc/index.js:118`).
- The pool lives in `hdht`, as in JS. `SocketPool::acquire() -> SocketRef`, a cloneable
  handle. When the last clone drops it detaches from `rpc`, which drops `rpc`'s copy and
  closes the socket. The puncher holds one clone and a `Connection` riding the socket holds
  another: JS's refcount, done with `Drop`.
- Sockets come from a factory on `DhtConfig`, defaulting to binding `0.0.0.0:0`. A `tapnat`
  test passes a closure over `Network::bind_behind(nat, ..)`, which is what makes the pool
  testable at all.
- Connections take their socket explicitly rather than reaching for `rpc.socket()`.

**Sub-slices.**

| # | What | Test |
|---|---|---|
| P1 | `SocketId` on every message in and out of `rpc`. Only `MAIN` is nameable, so no behaviour changes | The existing suite, unchanged |
| P2 | Attach / detach, polling every socket, the external rule, `OutRequestBuilder::socket` | A ping from an attached socket is answered there. Negative control: routing table and node id untouched. Detach closes the socket |
| P3 | 1-byte datagrams become `HolepunchDatagram` on attached sockets, dropped on the main one | One datagram to each kind of socket |
| P4 | `SocketPool`, `SocketRef`, the factory, connections taking a `SocketRef` | A socket stays open while any clone lives and closes after the last |
| P5 | Sample a pooled socket's NAT: the `autoSample` half of `nat.js` slice A left out | On `tapnat`: `Consistent` behind a port-restricted cone, `Random` behind a symmetric NAT, main socket's id unchanged in both |

Progress: **slice P is done.** P5: `src/nat_sampler.rs`, a port of `autoSample`, as a future
that pings up to 4 nodes from a pooled socket (most recently seen first, skipping the 5
newest when the table has 8 or more, then one more round if short) and feeds each reply's
`to` into `Nat`. Tested on `tapnat`: `Consistent` behind a port-restricted cone, advertising
the pooled socket's own external address; `Random` behind a symmetric NAT, advertising the
host with port 0; the node's id unchanged in both. Two differences from JS, both open:
rpc resends a ping up to 3 times where JS sends once (`retry: false`), so a dead node costs
~3s rather than ~1s; and the sampler is told the node is firewalled, since nothing measures
that yet (the `PING_NAT` gap). P4 done (`8ab81db`): `src/socket_pool.rs` (`SocketPool::acquire` / `main`, `SocketRef`),
`DhtConfig::socket_factory`, `Rpc::downgrade`, and `Connection::new` taking a `SocketRef`.
A `SocketRef` holds the node weakly, so a connection outliving its `Dht` does not keep the
node alive. P1 done (`c962fb4`). P3 done (`64375df`): `MessageDataStream` yields `Incoming::Holepunch` for
datagrams of a byte or less, raised as `RpcEvent::HolepunchDatagram` on attached sockets and
dropped on the main one. Along the way, `c01e43f` fixed `RpcDhtRequestFuture` popping and
discarding the node's queued events, which also affects `master`.
P2 done (`2fe5134`): `Rpc::attach_socket` / `detach_socket`, tested in
`../rpc/tests/attached_socket.rs`, each test checked to fail with its fix removed. Untested:
that a request *arriving* on an attached socket stays out of the routing table, which needs a
peer the node can have met no other way.

P5 is the milestone. It exercises every job above except hosting a stream. (This plan
said `src/nat.rs` could then drop its `#![allow(dead_code)]`, which was wrong: only tests use
the sampler until the puncher does, so both modules keep it until slice E.)

**Known in advance.** Each udx socket spawns its own driver task
(`async-udx/src/socket.rs:94`), which predates this work but becomes more visible once the
random case opens 256 sockets.

**Checked during P4.** An open `UdxStream` holds no socket handle, but udx keeps a socket's
driver running while it has any streams (`async-udx/src/socket.rs:213`), so streams keep
their socket alive without the pool counting them. A connection holds a `SocketRef` only so
the node keeps reading its socket. A half-open stream dropped unconnected used to leak its
socket through a reference cycle; fixed in async-udx `3505b08`, which slice E depends on.

### Slice C: the relay path (done)

Replaced the `todo!()` that `PEER_HOLEPUNCH` used to reach with `on_peer_holepunch`. `onpeerholepunch` (`js/hyperdht/lib/router.js:202`)
has three cases and a node plays a different role in each:

- `FromClient`, as **relay**: forward to `peerAddress` or the routed relay, as `FromRelay`.
- `FromRelay`, as **server**: decrypt, consult the puncher, answer as `FromServer`. Needs
  slices D and E, so for now it is dropped with a warning. JS sends nothing back when it
  cannot answer either, so the client's request simply times out.
- `FromServer`, as **relay**: reply to `peerAddress` as `Reply`.

The two relay-role cases are pure routing with no decryption and no per-connection state, and
they are near-clones of the existing `on_peer_handshake_as_relay` (`src/adht.rs:603`).

Anything else (a message that does not decode, `FromRelay` for a key the node does not listen
on, `FromSecondRelay`, `Reply`, a hop missing the address it needs) is dropped without an
answer, as JS does. Before this, any peer could take a node down with one holepunch message.

Progress: **done.** `Holepunch`'s fields are public (no builder: a struct literal is as
short). Tests: the envelope against golden bytes from the JS encoder (`cenc.rs`); in
`adht.rs`, a `FromClient` round reaches the named server as `FromRelay` with the client's
address and tid, a `FromServer` round reaches the client as a `Reply` with the server's
address, every drop case sends nothing, and a server drops a round it cannot answer yet.
Leaving out either address rewrite, or answering a dropped message, fails its test. The
routed case (no `peerAddress`, forward to the relay the server announced through) shares
`PeerRouter` with the handshake relay and has no test of its own.

### Slice C0: an honest server handshake (done)

A Rust server used to say `Open` in every handshake and advertise the address it bound, so
behind a NAT it told clients to dial an address they could not reach.

- **The firewall check** (`src/firewall_check.rs`), a port of dht-rpc's `_checkIfFirewalled`.
  Once the node has bootstrapped it asks up to 5 nodes, with `PING_NAT`, to reply to a pooled
  socket that has never sent anything, at the node's external host. It is open if 3 of 5
  replies get through (1 if it found fewer than 5 to ask). JS asks for the reply on its silent
  server socket; Rust's main socket does all the talking and has mappings everywhere, so a
  fresh pooled socket stands in. `Dht::firewalled()` reports the verdict, `true` until then.
- **The server's handshake** says `Open` with the node's external address only when the
  check passed and that address's port is the bound port (JS's `remoteAddress()`), and
  `Unknown` otherwise. The bound address goes along unless it is a wildcard.
- rpc's `Rpc::own_address()` exposes where other nodes see the main socket, and a `PING_NAT`
  reply that arrives on the main socket no longer reaches a `todo!()`.

**Left for later, on purpose:**

- **The client's handshake still always says `Open`.** Told `Unknown`, a JS server waits for
  the client to punch or reach it first rather than dialling it, and a Rust client has no
  puncher until slice E; `js_discovers_rust_peers` broke when the client told the truth. Why
  the Rust client's own packets did not get it accepted is not yet known; find out in slice E.
- **No `holepunch` field yet.** A JS client given one starts punching, and the Rust server
  drops holepunch rounds until slice E, so the client would time out where today it dials the
  server directly. It goes in with slice E.
- **The check runs once**, when rpc first reports itself bootstrapped. JS checks again on
  stable ticks, so a fluke failure is not permanent there. (Fixed in E4 part 2.)
- **Firewalled nodes still take up ids.** Whether to keep them ephemeral, as JS does, is a
  separate decision. (Decided and done in E4 part 2: they stay ephemeral.)

Tests: on `tapnat`, a node with a public address is open with its address, and nodes behind a
port-restricted cone and a full cone are firewalled. Both NATs preserve ports, which is where
a reply aimed at the main socket would wrongly get through; making the check do that fails both
tests. Payload tests for firewalled, open, and open but port-remapped. On loopback, a node
stops being firewalled after bootstrapping. In rpc, a `PING_NAT` reply goes to the port asked
for, and one landing on the main socket no longer crashes the node.

### Slice D: the secure payload (done)

`SecurePayload` (`src/secure_payload.rs`, port of `js/hyperdht/lib/secure-payload.js`), which
is what makes the negotiation readable by the two peers and not by the relays carrying it.

- `crypto_secretbox_easy` over the encoded `HolepunchPayload`, laid out as
  `[nonce:24][mac:16][ciphertext]`: libsodium's `_easy` form puts the MAC first. (This plan
  used to say the MAC came last.) A fresh random nonce per seal. Anything too short, altered,
  sealed under another secret, or not decoding opens to `None`, as JS's `null`.
- Keyed by `holepunch_secret(handshake_hash)` = `generichash(input: NS.PEER_HOLEPUNCH, key:
  handshake hash)` (`lib/noise-wrap.js`'s `final()`). `crypto::generic_hash_keyed` is the
  keyed BLAKE2b both derivations needed.
- `token(host)` = `generichash(input: host, key: local secret)`, with the host hashed as
  dotted-decimal text, since JS passes `b4a.from(addr.host)`. This is `HolepunchPayload::token`
  / `remote_token`: how a peer proves it really saw traffic from a host rather than being told
  about it.

Tests: the secret, a token and a seal under a fixed nonce each match bytes from JS's
`sodium-universal`; a JS-sealed payload opens; the failure cases open to `None`. Hashing the
token's host as raw octets, or keying the secret with the wrong namespace, fails them. An
interop test (`rs_and_js_agree_on_the_handshake_hash`, `tests/adht.rs`) checks that both ends
of a real Rust-to-JS connection finish the handshake with the same 64-byte hash, so both
derive the same secret. Nothing uses `SecurePayload` until slice E, so the module keeps
`#![allow(dead_code)]` until then.

### Slice E: the puncher, case Consistent + Consistent

The first strategy that actually punches, and the cheapest: one pooled socket, no birthday
logic. `_consistentProbe` (`holepuncher.js:215`) is a loop that sends at each candidate
address, retrying unverified ones every fourth tick, up to 10 tries a second apart.

**The structural constraint.** JS runs these as detached background loops, commented "never
throws so it is safe to run in the background". This project forbids that
(`../CLAUDE.md`: no `tokio::spawn`; suspend by not polling).

**The design (decided 2026-12-01):**

- **Punches reach a socket's holder directly.** rpc keeps holepunch datagrams in a per-socket
  inbox, and `SocketRef::poll_holepunch` (over `Rpc::poll_holepunch`) takes them, driving the
  node itself as a request future does. This replaced `RpcEvent::HolepunchDatagram`, which
  only the node's own event loop saw: a client punching inside a `connect()` future would
  otherwise hear nothing unless something else happened to be polling the node.
- **The puncher is a state machine its owner polls** (`src/puncher.rs`): it owns its
  `SocketRef` and a `tokio::time::Sleep` for the next probe round, and `poll_next` answers
  punches, sends rounds as they fall due, and reports the first punch that gets through.
  Nothing is spawned.
- **Server side:** the node owns one puncher per pending holepunch in a map keyed by
  holepunch id, polls them from its own `poll_next`, and answers `FROM_RELAY` rounds from
  there once the puncher's NAT analysis is ready, as JS's `await p.analyze()` does.
- **Client side:** the probe and punch rounds are a future that the `connect()` future awaits.
- **The server connects its UDX stream to wherever the client's first UDX packet came
  from,** as JS's server does through libudx's `firewall` hook. async-udx had no equivalent:
  a half-open stream buffered early packets silently. It now has
  `HalfOpenStreamHandle::poll_first_packet_from` (async-udx `901b74d`). The server's puncher therefore only answers punches and reports
  nothing, as in JS. (A first version connected on the client's first *punch* instead, which
  needed the client to answer the punch that reached it, a Rust-only step, and would not
  have worked reliably for a JS client, which goes straight to UDX traffic.)
- **Every interval is injectable** (`PunchTiming`), defaulting to JS's values.

**Sub-slices:**

| | What | Test |
|---|---|---|
| E1 | Per-socket holepunch inbox; `SocketRef::send_holepunch` (low TTL too); the puncher's consistent probe; in async-udx, a half-open stream's first sender | On `tapnat`: two port-restricted cones punch through to each other; two symmetric NATs give up; unverified addresses still get through on rounds 4 and 8. In async-udx: a half-open stream learns its first sender, connects to it, and reads what came before |
| E2 | Server side: a puncher and `SecurePayload` per pending holepunch, the `holepunch` field in the handshake when firewalled, `FROM_RELAY` answered, fast mode, the UDX stream connected on the first punch | Unit tests on the round handling; on `tapnat` with a scripted client |
| E3 | Client side: probe round, punch round, the UDX stream on the puncher's socket; an honest client handshake | On `tapnat`: Rust client and Rust server behind two cones, through a public relay |
| E4 | Interop and leftovers: JS client to Rust server and back; re-running the firewall check; firewalled nodes ephemeral | `rusty_nodejs_repl` tests; loopback re-check test |

Progress: **E1 done.** Negative controls: a server that never probes leaves the client
unreached, never sending to unverified addresses fails the unverified test, and in
async-udx, not waking the waiter fails the first-sender test.

**E2 done** (`src/server_holepunch.rs`). A firewalled server's handshake now carries
`holepunch: { id, relays }`, with the relays its announcer used and where each saw it (the
announcer now records that). When a relayed client is not `Open`, the server keeps a pending
holepunch instead of dialling: a half-open connection on a pooled socket, a responder puncher,
a NAT analysis of that socket, and the sealed payload keyed from the handshake hash. It
answers the client's `FROM_RELAY` rounds once the analysis is in, from the puncher's socket:
its firewall and addresses, a token when the round came through one of its own relays, an
echoed token marking the client's address verified, fast mode's punch, and the consistent
probe once the client is punching. A client error, an unstable socket, or a pair of NATs with
no ported strategy gets an `ABORTED` answer from the main socket. The client's first UDX packet
connects the stream and hands it to the listener.

Tests (loopback, stand-in sockets): a round is answered from the puncher's socket with the
right sealed fields and fast mode's punch; an echoed token verifies the client and punching
starts; a giving-up client gets an abort; the first UDX packet connects; only a client that
is not open is punched to. Five negative controls, one per rule, each fail their test.

Simplified from JS, for now: the 10 s `HANDSHAKE_INITIAL_TIMEOUT` ends the whole pending
holepunch rather than only its puncher; `_reopen` is not ported (an unstable socket aborts);
the random strategies abort until slices F and G; the user `holepunch` policy hook is absent.
Not yet tested end to end: that needs the client side (E3).

**E3 done** (`src/client_holepunch.rs`). The client's handshake now says `OPEN` only when its
firewall check passed. When the server's reply calls for it, the client moves its half-open
connection onto a pooled socket and runs JS's rounds as an `async` block the handshake future
awaits: a probe round through the server's relay (after sampling its socket's NAT), retried
once if the server is not sure of its NAT yet or sent no token, then a punch round through
its own relay carrying its token and echoing the server's, then the consistent probe. It
connects to wherever the server's punch came from. On failure it sends an `ABORTED` round.

**When each side punches: as JS.** The server punches when it is firewalled, the client is not
`OPEN`, and the handshake was relayed (`server.js:376-417`); the client when the server is not
`OPEN` and offered relays and the client is not `OPEN` itself (`connect.js:201-275`). Otherwise
the server dials the client, and the client dials the server. Two small differences remain:
an `OPEN` JS client waits for the server to dial it where a Rust one dials too, and JS gives up
on a server it can neither reach nor punch to (`CANNOT_HOLEPUNCH`) where Rust dials anyway.
Before punching, a client takes JS's LAN shortcut (`hdht/src/lan.rs`): both sides share their
private addresses in the handshake, and a client whose relayed handshake shows the server at
its own public host pings the server's private address on its subnet and connects there. The
server needs nothing extra, since its pending holepunch already takes a client's first packet
on its main socket. `DhtConfig::no_local_connection()` turns it off, as JS's
`localConnection: false` does.

These rules only work because a connection waiting on one socket still hears traffic on
another. libudx gives every socket of a udx instance one stream table (`udx.c:1928`,
`socket->streams_by_id = &(udx->streams_by_id)`): a packet arriving on any socket finds its
stream by id, and the stream's `firewall` hook decides whether to take a packet that came in
on a socket other than its own (`udx.c:1043-1056`). So a JS server punching from a pooled
socket still hears a client that dialled its main socket, and a JS client mid-punch still
hears a server that dialled it directly. async-udx kept a table per socket, so E3 first
narrowed the rules (punch only with relays offered and a relayed handshake) after JS's rules
hung `rsrsrs_relay_connection_flow`. async-udx branch `shared-stream-table` added a shared
table for half-open streams (`UdxSocket::share_streams_with`), the socket a first packet
arrived on (`FirstPacket::arrived_on`), and `HalfOpenStreamHandle::connect_on`. Every pooled
socket shares the main socket's table. A server connects on whichever socket the client's
first packet arrived on, and a punching client also connects if the server's traffic reaches
it first, as JS's client does through its `firewall` hook. Only half-open streams are shared;
a connected stream takes packets on its own socket alone, which is all JS's punching needs.

**A stream sends its setup message as it connects.** A JS secret stream writes its header the
moment it connects; a Rust connection used to send nothing until the application polled it.
A peer that waits for our first packet (a reachable JS server, or either side of a
holepunch) then never heard from a client that awaited the server before talking. That hung
`rsrsrs_relay_connection_flow` again under JS's rules, and two tests had been working around
it. `Connection::connect_on` now flushes once with a no-op waker as it connects, which only
queues anything incoming, and the tests are back to their natural order: the original
`js_discovers_rust_peers`, which drops its connections unread, passes again.

Tests (`tapnat`, five public hyperdht nodes): two peers behind port-restricted cones connect
by punching and exchange data both ways, the server accepting before the client says anything
(about 7 s with JS's 1 s intervals); behind two symmetric NATs `connect` fails rather than
hanging. Making the client dial instead of punch fails both; dropping the flush on connect
fails the first, `js_discovers_rust_peers` and `rsrsrs_relay_connection_flow`. At the
handlers, a client that dials the main socket still reaches a connection waiting on the
puncher's. Making the client skip its probe does not: its low-TTL session toward the
server's puncher already opens its NAT for the server's probe, so the two probes are
redundant in this case, as in JS.

**E4, part 1: holepunching against JS** (`tests/adht.rs`). `DhtConfig::assume_firewalled()`
keeps a Rust node firewalled by skipping its firewall check; a JS node gets the same from
`ephemeral: true, quickFirewall: false`. With both sides firewalled on loopback, connections
go through every holepunch round even though nothing filters packets:

- `rs_client_punches_through_to_js_server`: Rust's rounds against JS's `_onpeerholepunch`,
  with the Rust client's LAN shortcut off (`no_local_connection()`). Evidence: the JS server's `stats.punches.consistent`, which only goes up once the client's
  round says it is punching.
- `js_client_punches_through_to_rs_server`: JS's rounds against Rust's server side, with JS's
  LAN shortcut off (`localConnection: false`), since on loopback it would otherwise connect
  directly. Evidence: the JS client's stream rides a pooled puncher socket and it never
  dialled directly. JS's punch counter is no evidence for a client: on loopback the Rust
  server's fast-mode punch reaches the client during the probe round, and JS connects
  without ever calling `punch()`.
- `rs_client_takes_the_lan_shortcut_to_js_server` and `js_client_takes_the_lan_shortcut_to_rs_server`:
  each client, with its shortcut on, connects over the other's private address. Evidence: no
  punches on the JS side, and a JS client's stream on its node's main socket.

Each check fails when the Rust side does not punch (server offers no holepunch; client never
punches). Both connect in about half a second.

Found along the way: a firewalled JS server answers the handshake from its puncher's socket
(`server.js`, `{ socket: h.puncher && h.puncher.socket, noise }`), so the relay reports, and a
dialling client reaches, the puncher's address. A Rust server answers from the socket the
handshake arrived on. With the shared stream table both work; it is a difference, not a bug.

The async-udx change is async-udx `901b74d`, on its `main`, which swarm builds against through
`[patch.crates-io]`. (While it was on a branch, a local, uncommitted `.cargo/config.toml` with
`paths = [..]` pointed both this workspace's `udx` and `tapnat`'s at that worktree, since
`[patch]` cannot reach `tapnat`'s path dependency. Worth knowing for the next async-udx change.) Not yet
ported: JS's `_reopen` (re-rolling an unstable socket, mostly for mobile networks).

**E4, part 2: firewalled nodes stay ephemeral, and check again.** In JS (`dht-rpc`'s
`_updateNetworkState`) an adaptive node becomes persistent, taking up an id, only once a
firewall check passes; a firewalled node stays ephemeral, and other nodes keep it out of
their routing tables, where it would be a dead entry. Now the same here:

- **rpc holds `firewalled`** (`DhtConfig::firewalled`, `Rpc::is_firewalled`,
  `Rpc::clear_firewalled`), because it decides whether the node may settle on an id. It
  defaults to `true`, as JS's does. rpc cannot check it itself, since the check needs a socket
  that never sends, so hyperdht checks and clears it. A bootstrap node, or any node on a test
  network known to be reachable, says so with `set_firewalled(false)`, as JS's bootstrapper and
  testnet nodes pass `firewalled: false`. Like JS, a node never becomes firewalled again.
- **A firewalled node checks again** (`DhtInner::poll_firewall_check`): after
  `DhtConfig::firewall_recheck_interval` (20 minutes, JS's `STABLE_TICKS`), then three times
  that (`MORE_STABLE_TICKS`), skipping a check while its external host is the one it last
  checked from (JS's `_lastHost`).
- **The check tops up its list with the bootstrap nodes** when it knows fewer than 5, as JS's
  `_checkIfFirewalled` does. Without that, a node whose pings went unanswered had dropped
  those nodes from its table and had nobody left to ask. Unlike JS, it skips a bootstrap node
  already on the list, which JS would ask twice and count twice.

Test: on loopback, a node whose bootstrap node goes quiet during its first check is left
firewalled and ephemeral; with the bootstrap node answering again, the timer's check clears
`firewalled` and the node settles. A timer that fires without starting a check fails it, and
so did the check before the bootstrap top-up. In rpc, a firewalled node stays ephemeral until
`clear_firewalled`.

Still different from JS:
- **A reachable node settles as soon as its check passes.** JS's adaptive node stays
  ephemeral for `STABLE_TICKS` (about 20 minutes) even when reachable, "if nothing major bad
  happens"; Rust settles at once, as it did before this slice. Open question whether to add
  the wait.
- **No wakeup handling.** JS notices the machine slept (a tick far later than expected),
  forgets `_lastHost` and pings everything; Rust has no equivalent yet.

### Slice F: cases Consistent + Random both ways

Builds on slice P's pool. 256 sockets is `sqrt(65536)`, the birthday square root. The probe budget is
what buys the reliability: `randomPort()` draws from 64536 candidates, so 1750 probes at 20ms
gives about 99.9%, with a median first hit around 3.5 seconds.

JS's approach (`holepuncher.js`): the random side opens 256 pooled sockets, each sending a
low-TTL punch at the consistent side's verified address, so its NAT holds 256 mappings toward
it; after 100 ms it keeps them alive, cycling through the sockets every 20 ms (the first pass at
low TTL). The consistent side sends at a random port in `1000..65536` on the random side's host
every 20 ms. Both stop after 1750 sends. A node runs one random punch at a time
(`_randomPunchLimit`), at least 20 s apart (`randomPunchInterval`); a client that has to wait
says so (`punching: false`) and punches later through the server's relay, and a server can
answer `tryLater`.

**Sub-slices:**

| | What | Test |
|---|---|---|
| F1 | The puncher's two random strategies: random-port guesses (consistent side), birthday sockets and keep-alive (random side); injectable timing and a seedable port guesser | On `tapnat`: through in both directions; a tiny budget gives up |
| F2 | Wiring both ends: the client and server rounds' random branches, the one-at-a-time limit and 20 s spacing; busy gives up (`HOLEPUNCH_ABORTED` / `TRY_LATER`), since the waiting path needs blind relays | On `tapnat`, end to end through a public relay, both directions; a busy client or server gives up |
| F3 | Slice G's refusal made explicit: a named error, no probing first | The symmetric + symmetric test, checking the error and that it fails fast |

**F1 done** (`src/puncher.rs`). `Puncher::start_random_probes(host)` guesses ports;
`Puncher::start_birthday(pool, remote)` opens up to `BIRTHDAY_SOCKETS` sockets (fewer, with a
warning, if the pool runs out) and keeps them alive. The puncher listens on every socket. A
responder answers from the socket a punch came in on. An initiator keeps only the socket it
was reached on, which `Puncher::socket` then returns, as JS's `onconnect(ref.socket, ..)`
does; `Puncher::sockets` lists them all, for a server connecting on whichever one the client's
first packet reached. `PunchTiming` gained `random_interval`, `random_tries` and
`birthday_pause` (JS's 20 ms, 1750, 100 ms); tests run at 1 ms.

Tests, on `tapnat` with a port-restricted cone facing a symmetric NAT: a consistent client
guesses its way through to a random server; a random client is reached on one of its birthday
sockets and switches to it; five guesses give up. About 1 s each at 1 ms per send. Negative
controls: guessing one fixed port fails both success tests, and so does punching with no
birthday sockets. Making the responder never answer does not: the hit gets through either way.
The consistent side's guess reaches a random client directly, and a random server's keep-alive
from the socket that was hit reaches the client, whose NAT the matching guess just opened. The
same holds in JS.

**F2 done.** Both ends' rounds take the random branches:

- **`Puncher::punch(local, remote, pool)`** is JS's `_punch`, shared by client and server: both
  consistent probes; one random needs a verified address and then guesses ports or opens
  birthday sockets; anything else has no strategy (`REMOTE_NOT_HOLEPUNCHABLE`).
- **`RandomPunches`** is the node-wide count (JS's `_randomPunches`, `_randomPunchLimit` = 1,
  `_lastRandomPunch`, `randomPunchInterval` = 20 s, now `PunchTiming::random_punch_interval`).
  A `RandomPunchPermit` counts one punch until it is dropped, and dropping it starts the
  interval. The client holds one from its punch round until the punch ends; the server from
  the round that starts its punch until the pending holepunch ends.
- **Busy means give up.** JS waits its turn and punches later through the server's relay
  (the client's `punching: false` round, the server's `TRY_LATER` answer) only when a blind
  relay holds the connection meanwhile (`relayToken`, from `relayThrough`). Without one JS
  gives up: the client with `HOLEPUNCH_ABORTED`, the server answering error `TRY_LATER` (3).
  Rust has no blind relays, so it does the same; the waiting path comes with them.
- **The client connects on the socket it was reached on**, which may be a birthday socket:
  `ClientHolepunch::run` now resolves to the socket and the address. A server packet arriving
  first on a birthday socket is left to the punch (the rounds hold those sockets); a server
  waits for the client to speak first anyway. The server connects on whichever of the
  puncher's sockets the client's first packet reached.
- **The client skips the "shaves off a roundtrip" session toward a random server**, as JS's
  `probeRound` does: a random server's port toward the relay is not its port toward us.
- **`connect` now says why it failed**: the last handshake's error, where it used to drop every
  handshake error and return `ConnectionFailed`.

Tests, end to end on `tapnat` through a public relay: a client behind a symmetric NAT reaches a
server behind a port-restricted cone, and the reverse; a client busy with another random punch
gives up (`HOLEPUNCH_ABORTED`), and a busy server turns the client away (`TRY_LATER`). In the
puncher, the limit and the spacing. The end-to-end tests set the spacing to zero, because
`connect` tries each peer the lookup finds and the spacing would turn away all but the first,
hiding why the first failed. Negative controls: no random strategy fails both connection tests;
either side ignoring the limit fails its busy test; a server connecting only on its first
socket fails the random-server test.

Not ported: JS's `dht.stats` (the `punches.consistent` / `punches.random` counters); Rust has
no stats object at all yet.

**F3 done: two random NATs.** There is no strategy, and both ends learn it from the probe
round. As in JS, the server says so first: told the client is random too, it counts its own
socket as unstable (JS's `_unstable`) and aborts the round, so the client fails with
`REMOTE_ABORTED`. The client's own check (`HOLEPUNCH_DOUBLE_RANDOMIZED_NATS`, sent to the server
as an abort) is the backstop for a server that does not refuse. Errors from the rounds now carry
JS's names (`REMOTE_ABORTED`, `HOLEPUNCH_PROBE_TIMEOUT`, `HOLEPUNCH_DOUBLE_RANDOMIZED_NATS`,
`HOLEPUNCH_ABORTED`, `REMOTE_NOT_HOLEPUNCHING`, `REMOTE_NOT_HOLEPUNCHABLE`), and the server's log
says when both NATs are random. Not ported: JS's server first re-rolls its socket
(`analyze(true)`, `_reopen`) in the hope of a better mapping.

Test, on `tapnat`: two symmetric NATs give up with `REMOTE_ABORTED` within half a second.
Control: a server that does not refuse leaves the client to give up with
`HOLEPUNCH_DOUBLE_RANDOMIZED_NATS`, which fails the test.

### Slice G: case Random + Random

Refuse, and relay instead. The refusal is done (F3, above). Relaying instead needs blind relays
(`relayThrough`), which Rust does not have; see `../../TODO.md`.

## Testing

Four levels, cheapest first. The first three are all deterministic and offline.

### 1. Unit, on pure state machines

Everything with no I/O in it: the classifier (done, 12 tests), the strategy table, the round
sequencing, the puncher's deadline arithmetic. The reason slice A carved I/O out of `nat.js`
was to make this possible, and the same carve should apply to the puncher.

### 2. Wire format, against golden bytes from the real JS encoder

The technique slice B established: generate expected bytes with `node -e` against
`../test_utils/js/hyperdht`, and pin the Rust encoder to them. A Rust-only round trip passes
just as happily when encode and decode are wrong in the same way, so this is worth the
awkwardness. Still to do for the `Holepunch` envelope. Verify each new golden test is
non-vacuous by flipping a byte.

### 3. Behaviour, on `tapnat`

The core of the plan, and one test per row of the strategy table:

| case | assertion | control |
|---|---|---|
| Consistent + Consistent | a path opens that was blocked moments earlier | already exists as `tapnat/tests/topology.rs`'s `mutual_punching_opens_a_path_that_was_previously_blocked` |
| Consistent + Random | the random-port probing finds the mapping | assert it fails with the probe loop disabled |
| Random + Consistent | the 256 sockets get hit | assert the specific socket that was hit had a mapping |
| Random + Random | no punch is attempted at all | assert the refusal, not merely a timeout |

Negative controls matter more than the happy paths here, because a punch test that passes for
the wrong reason is the default failure mode. `tapnat`'s `Network::dropped()` gives a
`DropReason` per discarded datagram, so a test can assert *why* something did not arrive:
`TtlExpired` for a low-TTL punch that correctly died in transit, `Nat(Filtered)` for one the
peer's NAT correctly rejected.

Gaps to fill in `tapnat` first:
- A mixed topology helper. `topology()` currently gives both peers the same `NatConfig`, and
  rows 2 and 3 need one of each.
- Nothing yet asserts *which* of 256 sockets received a datagram, which row 3 needs.

### 4. Interop, against a real JS node

The acid test, using the existing `rusty_nodejs_repl` harness (`../test_utils`, pattern in
`hdht/tests/adht.rs`). A Rust node punching to a JS node and back. This is what catches a
faithful-looking port that disagrees with the real implementation on timing or on a flag.

Cannot run behind simulated NATs, since the JS side uses real sockets, so it verifies the
protocol exchange rather than the traversal. Both halves are needed: level 3 proves the
traversal works, level 4 proves we are speaking the same protocol while doing it.

### The timing problem

The puncher is full of real durations: 1s between consistent probes, 20ms between random
ones, 35s budgets, and hyperdht's ~20s random punch interval. Tests that wait these out are
useless.

Virtual time via `tokio::time` auto-advance is the obvious answer and is **blocked**:
the in-flight request future in `rpc/src/lib.rs:668` checks its timeout by calling
`cx.waker().wake_by_ref()` on `Pending` rather than parking until a deadline (its own
`TODO basically a busy loop`). Auto-advance only fires when the runtime goes idle, so nothing
advances while any request is outstanding. The original blocker, `MessageDataStream`'s busy
loop in `rpc/src/stream.rs`, was removed in `5aa9e03`; this is the one left. Not yet verified
by actually trying auto-advance under `tapnat`.

**Do not wait for it.** Make every interval and budget injectable, defaulting to the JS
values. Then most tests shrink them to milliseconds and run in real time, and the intervals
being configurable is independently worth having. Reserve virtual time for the cases where
the real duration is the thing under test.

## Risks

- **Structured concurrency versus a source written around background loops.** Slice E's
  constraint, restated here because it is the one that could force a redesign if discovered
  late rather than decided early.
- **Interop drift.** The JS is a moving target and this tree tracks a snapshot. Golden-byte
  tests pin the formats; nothing pins the timing behaviour except level 4.
- **`[patch.crates-io]`.** `../Cargo.toml` points `udx` at the local checkout because
  `Transport` is unreleased, and `tapnat` depends on `udx` by path for the same reason. Both
  come out once `udx` is released. Until then a checkout without `../../async-udx` alongside
  it will not build.
