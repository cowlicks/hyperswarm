# How holepunching works

What happens when two peers connect through the DHT, and what the words around it mean. This
describes the JavaScript implementation, which is the reference: Rust is ported from it and
has to interoperate with it. Where Rust stands today is the last section; the plan for closing
the gap is [`HOLEPUNCHING.md`](HOLEPUNCHING.md).

Source references are to the JS packages under `../test_utils/js/`: `hyperdht/lib/` for
hyperdht and `rpc/` for dht-rpc.

## The problem

A NAT lets traffic out and only lets in replies to it. When a host behind one sends a packet,
the NAT creates a *mapping*: it picks an external port, rewrites the packet to come from its
own public address and that port, and remembers the pair so it can forward the replies back.
Packets that arrive for a port with no mapping, or from someone the mapping was not made for,
are dropped.

So when two peers are both behind NATs, neither can start a conversation: each one's first
packet is dropped by the other's NAT. Holepunching gets round this by having both send at the
same time, to the address the other's NAT will use. Each NAT then sees its own host send first
and treats the other's packets as replies. For that to work, each side has to know where to
aim, and that is only predictable for some NATs.

Two peers that cannot reach each other directly still need some way to talk while they set
this up. They use the DHT nodes in between as *relays*, forwarding small messages, and only the
finished connection goes direct.

## Words

### About a node (dht-rpc)

**Firewalled.** A node is firewalled if other nodes cannot reach it unsolicited, at the port
it bound. Being behind a NAT almost always means firewalled. A host with a public address can
also be firewalled by an ordinary firewall. This is `dht.firewalled` in dht-rpc.

Every node starts out assuming it is firewalled, and only stops after passing a test
(`_checkIfFirewalled`, `rpc/index.js:717`):

1. It picks up to 5 nodes it knows and sends each a `PING_NAT` request.
2. A `PING_NAT` asks the receiver to reply to a *different* port of the sender's: the port of
   the sender's *server socket*, which has never sent anything to that receiver. The reply is
   therefore unsolicited traffic as far as any NAT or firewall is concerned.
3. The node counts the replies that actually arrive on its server socket. It passes only if
   enough arrive (3 of 5, or 1 if it knows fewer than 5 nodes), if they all report the same
   host it already believed was its own, and if the port they report is the same as the port
   it bound. A NAT that rewrites the port fails that last check even when it forwards the
   packets, because the port it advertises would not be the one peers can use.

A node runs this test once early, during its first bootstrap, if one quick `PING_NAT` to the
first node that answers gets a reply (`rpc/index.js:256`). After that an *adaptive* node runs
it again roughly every 20 minutes while it is still firewalled (`STABLE_TICKS`), unless its
network has not changed.

**Server socket and client socket.** A JS dht-rpc node has two sockets. The server socket is
the one other nodes are told about and send requests to. While a node is firewalled it sends
its own requests from the client socket instead, which keeps the server socket untouched so
the `PING_NAT` test above means something. Rust has one socket where JS has these two.

**Ephemeral.** An ephemeral node takes part in queries but claims no node id, so no other node
keeps it in its routing table. In JS a node only stops being ephemeral once it has passed the
firewall test: a node that strangers cannot reach is no use in anyone's routing table, since
being in a routing table means being handed to strangers.

**Remote address.** `dht.remoteAddress()` (`rpc/index.js:156`): the node's public host and
port, but only when it is not firewalled and its public port is its bound port. Otherwise it
is `null`. This is what a node advertises as somewhere peers can reach it.

**`PING_NAT`.** The dht-rpc request used in the firewall test. Its value is a port number, and
the receiver replies to the sender's host at that port instead of the port the request came
from.

### The firewall values (hyperdht)

hyperdht describes reachability with one of four values, `FIREWALL` in `lib/constants.js`:

| Value | Number | Meaning |
|---|---|---|
| `UNKNOWN` | 0 | Not worked out yet. Also used to mean "firewalled, details to follow". |
| `OPEN` | 1 | Reachable unsolicited. No punching needed to reach it. |
| `CONSISTENT` | 2 | Behind a NAT that keeps one external port per socket whoever it talks to. Where other nodes see it is where everyone will see it, so it can be aimed at. |
| `RANDOM` | 3 | Behind a NAT that picks a fresh external port for each destination. Where other nodes see it says nothing about the port the next peer will see, so it cannot be aimed at. |

The same values mean different things depending on where they appear:

- **In the handshake** (`NoisePayload.firewall`), a peer only ever says `OPEN` or `UNKNOWN`
  (`server.js:339`, `connect.js:364`). `OPEN` means it has a remote address. `UNKNOWN` means
  it does not: it is firewalled, and whether it is consistent or random is worked out later,
  for this connection, if it comes to punching. `UNKNOWN` here does not mean "cannot punch".
- **In a socket's NAT analysis** (`lib/nat.js`), a value describes one socket. It starts as
  `UNKNOWN` if the node is firewalled and `OPEN` if not. Once enough DHT nodes have said where
  they see that socket, it becomes `CONSISTENT` or `RANDOM`. This is what goes in a
  `HolepunchPayload`, and what decides how to punch.

The numbers are not a ranking. JS writes `firewall >= FIREWALL.RANDOM`, but that only works
because `RANDOM` is the largest and means `== RANDOM`. `UNKNOWN` is the worst case for
punching and has the lowest number. When choosing a strategy JS treats `OPEN` as `CONSISTENT`
(`coerceFirewall`, `holepuncher.js:329`): an open peer is the easiest kind of predictable one.

**How a socket is classified** (`_updateFirewall`, `nat.js:96`). The socket pings up to 4 DHT
nodes, and each reply says where that node saw it. With 3 or more answers:

- three agreeing on one host and port: `CONSISTENT`;
- every answer a different port: `RANDOM`;
- exactly two agreeing: `RANDOM` if all answers share one host and some disagree, `CONSISTENT`
  if two different addresses were each seen twice, and otherwise undecided until all the
  answers are in, then `RANDOM`.

**How these map onto NAT terminology.** In RFC 4787's terms, `CONSISTENT` is endpoint-independent
mapping, and `RANDOM` is address-dependent or address-and-port-dependent mapping. Filtering is
never measured. A "port-restricted cone" NAT (endpoint-independent mapping, strict filtering)
is `CONSISTENT`, and punchable, because the punch itself satisfies its filter. A "symmetric"
NAT is `RANDOM`.

### About one connection (hyperdht)

**Client and server.** The client is the peer that connects; the server is the peer that was
listening on a key. Either may be behind a NAT.

**Relay.** A DHT node that forwards a message between two peers that cannot reach each other
yet. A listening server announces itself to the DHT nodes closest to its key, and those nodes
become its relays: they keep a route back to it and forward handshakes to it. The server lists
some of them in the handshake (`holepunch.relays`, each a relay's address and the server's
address as that relay sees it), and the holepunch negotiation goes through one of them.

**Puncher** (`lib/holepuncher.js`). The object that runs one connection's punch, on each side.
It owns a socket taken from the *socket pool* (`lib/socket-pool.js`): a fresh socket per
connection, because each socket gets its own NAT mapping and the punch has to work with the
mapping of the socket the connection will use. It analyses that socket's NAT as above.

**`Holepunch` and `HolepunchPayload`** (`lib/messages.js`). Holepunch messages travel as
`PEER_HOLEPUNCH` requests. The outer `Holepunch` is the envelope the relays read to route it:
the step, the server's holepunch id, the peer address. Its payload is a `HolepunchPayload`,
encrypted so only the two peers can read it (`lib/secure-payload.js`, keyed by a secret both
derive from the handshake hash; laid out as nonce, MAC, ciphertext). It carries:

- `firewall` and `addresses`: the sender's socket analysis. For a `CONSISTENT` socket the
  addresses are full host and port; for a `RANDOM` one they are the host with port 0, since no
  port is worth naming.
- `remoteAddress`: where the sender is sending to the receiver, so the receiver knows a
  mapping towards it is open.
- `round`: which exchange this is, so both sides stay in step.
- `punching`: the sender is punching now, which is the receiver's cue to punch back.
- `connected`: the sender already has a working connection.
- `token` and `remoteToken`: see below.
- `error`: nonzero means the sender is giving up, and why; `TRY_LATER` means it is willing
  but has hit its limit on concurrent random punches.

**Tokens and verified addresses.** A peer's token for an address is a keyed hash of that
address's host, with a secret only that peer knows. When the server receives a holepunch
through one of its own relays, it sends back its token for the address the client's message
came from. If the client's next message echoes it as `remoteToken`, the server knows that
address really is where the client is, and not just what the client claims. The client does
the same for the server's address in the punch round (`connect.js:493`). An address confirmed
this way is *verified*. The random-port
strategies only aim at a verified address, so a peer cannot use the punch to make someone fire
packets at a third party.

**Stable.** A socket whose analysis did not end in `UNKNOWN`, and that is not random on both
ends. An unstable socket can be swapped for a fresh one from the pool and analysed again, up
to 3 times (`_reopen`), which helps on mobile networks.

**Frozen.** Once a peer has told the other its analysis for the punch, it stops updating it
(`nat.freeze()`), so the plan both sides agreed on does not change underneath them.

**Low TTL.** Some punch packets are sent with a time-to-live of 5 hops instead of 64. They go
far enough to open the sender's own NAT mapping but expire before reaching the other peer,
whose NAT might otherwise treat a stream of unexpected packets as an attack and block the
sender.

**Holepunch datagram.** The punch packets themselves are a single byte. A socket receiving a
datagram of one byte or less treats it as a punch (`socket-pool.js`); anything longer is
dht-rpc traffic.

## A connection, step by step

### 1. Find the server

The client looks up the server's key (`FIND_PEER`) and finds the relays holding its
announcement.

### 2. Handshake

The client sends `PEER_HANDSHAKE` to a relay, which forwards it to the server; the reply comes
back the same way (`lib/router.js`). Inside is a Noise handshake whose payload
(`NoisePayload`) says, for each side:

- `firewall`: `OPEN` if it has a remote address, otherwise `UNKNOWN`;
- `addresses4`: its remote address, if it has one, and optionally its local network addresses;
- `holepunch`: from the server only, and only when it is not open: an id for this connection
  and its list of relays;
- `udx`: the id of the stream it will accept the connection on.

### 3. Decide whether to punch

The client goes down this list and takes the first that applies (`holepunch()`,
`connect.js:201`):

1. The server is `OPEN`, or the handshake was relayed and the server gave no holepunch info:
   connect straight to the server's first public address.
2. The client itself is `OPEN`: wait up to 10 s for the server to connect to it.
3. Both are on the same local network (same public host, and local connections allowed):
   connect over the local network.
4. The server gave no holepunch info: fail with `CANNOT_HOLEPUNCH`.
5. Otherwise: punch.

The server makes the mirror decision when it answers the handshake (`server.js:377`): connect
straight to an `OPEN` client; wait if they share a local network; wait to be connected to if
it is open itself; otherwise create a puncher and wait for the client's holepunch messages.

### 4. Probe round

The client creates its puncher and runs one exchange to learn about the server
(`probeRound`, `connect.js:504`):

1. It fires a low-TTL packet at the server's address, opening its own mapping towards it
   ("fast open").
2. It sends a `HolepunchPayload` through the server's relay: round 0, not punching, its own
   firewall and addresses, and the address it just fired at as `remoteAddress`.
3. The server (`_onpeerholepunch`, `server.js:457`) records where the relay saw it, waits for
   its own socket analysis, and, if it is consistent and the client's `remoteAddress` is one of
   its addresses, pings the client straight away: the fast-open punch back. It replies with
   its firewall, addresses and token.
4. The client records where the relay saw it, fires a low-TTL packet at the server's reported
   address, gives a server that said `UNKNOWN` a second to finish its analysis, and makes sure
   its own socket is stable, reopening it if not.
5. It repeats the round once if the server is still `UNKNOWN` or sent no token. It gives up if
   either side is still `UNKNOWN`, or if both are `RANDOM`, which cannot be punched.

### 5. Punch round

The client freezes its analysis and sends one more `HolepunchPayload` with `punching` set and
the server's token echoed (`roundPunch`, `connect.js:571`). If either side is random it first
waits for a free slot under the node's limit on concurrent random punches; the server can also
answer `TRY_LATER` for the same reason. When the server sees `punching` it starts punching and
answers, and the client starts too. Both now run the strategy in the next section.

### 6. Connected

The first punch packet the client receives is the connection: its puncher hands its socket and
that packet's source address to the connection, and the UDX stream runs over them. The server
side answers each punch packet it gets with one of its own, and accepts the client's first UDX
packet as the connection, from whatever address it comes from.

## Strategies

Which strategy runs depends on the two sides' socket analyses, with `OPEN` treated as
`CONSISTENT` (`_punch`, `holepuncher.js:162`):

| This side | Other side | What this side does |
|---|---|---|
| Consistent | Consistent | Send to each of the other's addresses, retrying unverified ones every fourth try, up to 10 tries 1 s apart (`_consistentProbe`). |
| Consistent | Random | Send to random ports on the other's verified host, about 1750 tries 20 ms apart, about 35 s (`_randomProbes`). |
| Random | Consistent | Open up to 256 sockets and send from each to the other's verified address, then keep them all sending (`_openBirthdaySockets`, `_keepAliveRandomNat`). |
| Random | Random | Nothing. Refused during the probe round. |

The middle two rows are the two ends of one connection, running at the same time. 256 is the
square root of the port space: with 256 mappings open on one side and probes landing on random
ports from the other, a hit is very likely within the probe budget. The bottom row is a real
limit, not a gap: neither side knows where to aim and neither can make itself predictable.

## Where Rust stands

As of 2026-12-01 (see [`HOLEPUNCHING.md`](HOLEPUNCHING.md) for the plan):

**Done.** The socket analysis (`src/nat.rs`) and its sampler (`src/nat_sampler.rs`), the socket
pool (`src/socket_pool.rs`), sending and receiving rpc traffic on pooled sockets, routing
holepunch datagrams to their socket, the `HolepunchPayload` wire format, relaying holepunch
rounds, the firewall check (`src/firewall_check.rs`), whose verdict both ends' handshakes
report as `OPEN` or `UNKNOWN`, sealing the `HolepunchPayload` (`src/secure_payload.rs`), and
punching itself for **Consistent + Consistent**: the puncher (`src/puncher.rs`), the server's
side (`src/server_holepunch.rs`) and the client's (`src/client_holepunch.rs`). Two Rust
peers behind port-restricted cone NATs connect on `tapnat`.

**Different from JS, and why it matters:**

- Random NATs are not handled: a pair with a random NAT on either side gives up (slices F
  and G). Neither is `_reopen`, which swaps an unstable socket for another.
- **The two sides agree on when to punch more narrowly than JS.** A Rust server punches only
  when it offered relays, the client is not `OPEN`, and the handshake came through a relay;
  a Rust client punches only in the mirror-image case, and dials otherwise. JS's server also
  punches with no relays to offer, and still hears a client that dials its main socket,
  because libudx routes a stream's packets by id on every socket. Ours waits on the
  puncher's socket alone. The table and the libudx references are in `HOLEPUNCHING.md`,
  slice E3.
- **Nothing is sent on a connection until something polls it.** A JS secret stream writes its
  header as soon as it connects. A JS server that is `OPEN`, or a Rust server that punched,
  waits for the client's first packet, so a Rust client must use (poll) its connection for
  it to be accepted. Every real application does.
- The firewall check asks for its replies on a fresh pooled socket rather than on the main
  socket, which has mappings everywhere. See the next point. It runs once, after
  bootstrapping, where JS checks again from time to time.
- A Rust node behind a NAT takes up a node id as soon as other nodes agree on where they see
  it, so it enters routing tables. A JS node stays ephemeral until it passes the firewall
  test.
- Rust has one main socket where JS has a server socket and a client socket. For the
  firewall test, a pooled socket that has never sent anything stands in for JS's silent
  server socket.
