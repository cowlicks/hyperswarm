//! The client's side of a holepunch: the rounds it sends through relays to agree with the
//! server on where to aim, then the punch itself.
//!
//! Port of the punching half of `js/hyperdht/lib/connect.js`: `holepunch`, `probeRound`,
//! `roundPunch` and `updateHolepunch`. JS runs these as
//! an `async` function hung off the connect call; here they are an `async` block the
//! handshake future awaits, so they make progress exactly while the caller waits on
//! `connect()`, and nothing runs in the background.

use std::net::{SocketAddr, SocketAddrV4};

use compact_encoding::CompactEncoding;
use dht_rpc::{IdBytes, InResponse, OutRequestBuilder, Peer, Rpc};
use tracing::{debug, info};

use crate::{
    Error, Result,
    cenc::{
        Firewall, HandshakeSteps, Holepunch, HolepunchInfo, HolepunchPayload,
        HolepunchPayloadBuilder, RelayInfo, holepunch_error,
    },
    commands,
    nat::Nat,
    nat_sampler::NatSampler,
    puncher::{PunchTiming, Puncher, RandomPunches, RemoteAddress, Role, is_random_punch},
    secure_payload::SecurePayload,
    socket_pool::{SocketPool, SocketRef},
};

/// Everything the rounds need, gathered when the server's handshake reply says to punch.
pub(crate) struct ClientHolepunch {
    pub rpc: Rpc,
    /// The pooled socket the connection now waits on, and the punch goes from.
    pub socket: SocketRef,
    pub payload: SecurePayload,
    /// The server's `holepunch` field.
    pub info: HolepunchInfo,
    /// The hash of the server's key: the target of every round.
    pub target: IdBytes,
    /// Where the relay saw the server, from the handshake reply.
    pub server_address: SocketAddrV4,
    /// The node our handshake went through.
    pub client_relay: SocketAddrV4,
    /// Whether our node is firewalled, for the NAT analysis.
    pub firewalled: bool,
    pub timing: PunchTiming,
    /// For the birthday sockets, if our NAT turns out random.
    pub pool: SocketPool,
    /// The node's random punches, which this one has to fit in with.
    pub random_punches: RandomPunches,
}

/// What the server last told us, and what came with it.
struct RoundReply {
    remote: HolepunchPayload,
    /// Where the relay saw the server, if it said; JS's `peerAddress`.
    server_address: Option<SocketAddrV4>,
}

struct Rounds {
    hp: ClientHolepunch,
    puncher: Puncher,
    analysis: Nat,
    round: usize,
    remote_firewall: Firewall,
    remote_punching: bool,
}

impl ClientHolepunch {
    /// Run the rounds and the punch. Resolves to the socket the server's punch came in on and
    /// where it came from: where to connect the stream, and from which socket. Our own
    /// socket, unless we punched from birthday sockets and one of those was reached.
    pub async fn run(self) -> Result<(SocketRef, SocketAddr)> {
        let puncher = Puncher::new(self.socket.clone(), Role::Initiator, self.timing);
        // JS starts sampling as it starts the probe round and waits on it before deciding
        // anything; sampling first sends the probe round a real analysis.
        let analysis =
            NatSampler::new(self.rpc.clone(), self.socket.clone(), self.firewalled).await;
        debug!(firewall = ?analysis.firewall(), addresses = ?analysis.addresses(), "client puncher: analysis ready");
        let mut rounds = Rounds {
            hp: self,
            puncher,
            analysis,
            round: 0,
            remote_firewall: Firewall::Unknown,
            remote_punching: false,
        };
        let server_relay = pick_server_relay(&rounds.hp.info.relays, rounds.hp.client_relay)
            .ok_or_else(|| Error::HolepunchFailed("the server offered no relays".into()))?;
        let outcome = rounds.punch(server_relay).await;
        if let Err(error) = &outcome {
            debug!(%error, "client puncher: giving up");
            rounds.abort(server_relay);
        }
        outcome
    }
}

impl Rounds {
    async fn punch(&mut self, server_relay: RelayInfo) -> Result<(SocketRef, SocketAddr)> {
        let mut server_address = self.hp.server_address;

        let (token, probe_server_address) = self.probe_round(server_address, server_relay).await?;
        // The same relay carried the server's answer, so it saw the server's puncher socket:
        // aim there. JS's "shaves off a roundtrip" shortcut. Not at a random server, whose
        // puncher socket the relay saw from a port nobody else will.
        if server_relay.relay_address == self.hp.client_relay
            && self.remote_firewall != Firewall::Random
            && let Some(probe_server_address) = probe_server_address
            && probe_server_address != server_address
        {
            server_address = probe_server_address;
            self.puncher.open_session(SocketAddr::V4(server_address));
        }

        self.analysis.freeze();
        // Held until the punch ends, either way. JS would wait its turn and punch through the
        // server's relay later, but only with a blind relay to fall back on (`relayToken`),
        // which Rust does not have yet; without one, JS gives up too.
        let _random_punch = if is_random_punch(self.analysis.firewall(), self.remote_firewall) {
            Some(self.hp.random_punches.try_begin().ok_or_else(|| {
                Error::HolepunchFailed(
                    "HOLEPUNCH_ABORTED: another random punch is running, or ended too recently"
                        .into(),
                )
            })?)
        } else {
            None
        };

        let our_token = self.hp.payload.token(*server_address.ip());
        let punch = self
            .payload(true)
            .token(Some(our_token))
            .remote_token(token)
            .build()
            .expect("every field has a default");
        self.update_holepunch(
            server_address,
            self.hp.client_relay,
            &punch,
            Some(our_token),
        )
        .await?;

        if !self.remote_punching {
            return Err(Error::HolepunchFailed(
                "REMOTE_NOT_HOLEPUNCHING: the server is not punching".into(),
            ));
        }
        if !self.puncher.punch(
            self.analysis.firewall(),
            self.remote_firewall,
            &self.hp.pool,
        ) {
            return Err(Error::HolepunchFailed(
                "REMOTE_NOT_HOLEPUNCHABLE: no strategy for these NATs".into(),
            ));
        }
        let reached = std::future::poll_fn(|cx| self.puncher.poll_next(cx))
            .await
            .ok_or_else(|| Error::HolepunchFailed("no punch got through".into()))?;
        let socket = self.puncher.socket().clone();
        info!(%reached, socket = ?socket.local_addr().ok(), "client puncher: through to the server");
        Ok((socket, reached))
    }

    /// JS's `probeRound`: tell the server about our NAT, learn about its, and pick up its
    /// token. Retried once if the server is not sure of its NAT yet or sent no token.
    async fn probe_round(
        &mut self,
        server_address: SocketAddrV4,
        server_relay: RelayInfo,
    ) -> Result<(Option<[u8; 32]>, Option<SocketAddrV4>)> {
        let mut retry = true;
        loop {
            // A low-TTL session toward the server opens our NAT for its answer punches.
            self.puncher.open_session(SocketAddr::V4(server_address));
            let probe = self
                .payload(false)
                .remote_address(Some(server_address))
                .build()
                .expect("every field has a default");
            let reply = self
                .update_holepunch(
                    server_relay.peer_address,
                    server_relay.relay_address,
                    &probe,
                    None,
                )
                .await?;

            if self.remote_firewall == Firewall::Unknown {
                // Give the server a chance to finish its own analysis.
                tokio::time::sleep(self.hp.timing.probe_interval).await;
            }
            if (self.remote_firewall == Firewall::Unknown || reply.remote.token.is_none()) && retry
            {
                retry = false;
                continue;
            }
            if self.remote_firewall == Firewall::Unknown
                || self.analysis.firewall() == Firewall::Unknown
            {
                return Err(Error::HolepunchFailed(
                    "HOLEPUNCH_PROBE_TIMEOUT: a NAT is still unknown".into(),
                ));
            }
            if self.remote_firewall == Firewall::Random
                && self.analysis.firewall() == Firewall::Random
            {
                // No strategy: guessing a port on each side at once is hopeless. JS gives up
                // here too, once the probe round has told it the server's NAT.
                return Err(Error::HolepunchFailed(
                    "HOLEPUNCH_DOUBLE_RANDOMIZED_NATS: both NATs are random".into(),
                ));
            }
            return Ok((reply.remote.token, reply.server_address));
        }
    }

    /// A payload carrying our current view, with the next round number.
    fn payload(&mut self, punching: bool) -> HolepunchPayloadBuilder {
        let round = self.round;
        self.round += 1;
        HolepunchPayloadBuilder::default()
            .firewall(self.analysis.firewall())
            .round(round)
            .punching(punching)
            .addresses(Some(self.analysis.addresses().to_vec()))
    }

    /// JS's `updateHolepunch`: send a round through `relay` to `server`, from the puncher's
    /// socket, and take in the server's answer. `our_token` is the token we sent, if any:
    /// echoed back, it verifies the server's address.
    async fn update_holepunch(
        &mut self,
        server: SocketAddrV4,
        relay: SocketAddrV4,
        payload: &HolepunchPayload,
        our_token: Option<[u8; 32]>,
    ) -> Result<RoundReply> {
        let envelope = Holepunch {
            mode: HandshakeSteps::FromClient,
            id: self.hp.info.id,
            payload: self.hp.payload.encrypt(payload)?,
            peer_address: Some(server),
        };
        let response = self
            .hp
            .rpc
            .request_from_builder(
                OutRequestBuilder::new(Peer::new(SocketAddr::V4(relay)), commands::PEER_HOLEPUNCH)
                    .target(self.hp.target)
                    .value(envelope.to_encoded_bytes()?.to_vec())
                    .socket(self.hp.socket.id()),
            )
            .await?;
        let reply = decode_reply(&response, relay)?;
        let remote = self
            .hp
            .payload
            .decrypt(&reply.payload)
            .ok_or_else(|| Error::HolepunchFailed("the server's answer did not open".into()))?;
        if remote.error != holepunch_error::NONE {
            return Err(Error::HolepunchFailed(format!(
                "REMOTE_ABORTED: the server gave up with error {}",
                remote.error
            )));
        }

        // The relay's view of our puncher socket is one more sample of its NAT.
        if let (SocketAddr::V4(observed), SocketAddr::V4(reporter)) =
            (response.response.to.addr, response.peer.addr)
        {
            self.analysis.add(observed, reporter);
        }

        let echoed = our_token.is_some() && remote.remote_token == our_token;
        let server_address = reply.peer_address;
        let verified_host = echoed
            .then_some(server_address)
            .flatten()
            .map(|addr| *addr.ip());
        self.remote_firewall = remote.firewall;
        self.remote_punching = remote.punching;
        let remote_addresses = remote
            .addresses
            .iter()
            .flatten()
            .map(|addr| RemoteAddress {
                addr: SocketAddr::V4(*addr),
                verified: verified_host == Some(*addr.ip())
                    || self.puncher.is_verified((*addr.ip()).into()),
            })
            .collect();
        self.puncher.update_remote(remote_addresses);
        Ok(RoundReply {
            remote,
            server_address,
        })
    }

    /// Tell the server we are giving up, through its relay. Best effort: nobody waits for an
    /// answer. JS's `abort`.
    fn abort(&self, server_relay: RelayInfo) {
        let aborted = HolepunchPayloadBuilder::default()
            .error(holepunch_error::ABORTED)
            .round(self.round)
            .build()
            .expect("every field has a default");
        let Ok(sealed) = self.hp.payload.encrypt(&aborted) else {
            return;
        };
        let envelope = Holepunch {
            mode: HandshakeSteps::FromClient,
            id: self.hp.info.id,
            payload: sealed,
            peer_address: Some(server_relay.peer_address),
        };
        if let Ok(value) = envelope.to_encoded_bytes() {
            // Queued as it is built; dropping the future only stops us hearing the answer.
            drop(
                self.hp.rpc.request_from_builder(
                    OutRequestBuilder::new(
                        Peer::new(SocketAddr::V4(server_relay.relay_address)),
                        commands::PEER_HOLEPUNCH,
                    )
                    .target(self.hp.target)
                    .value(value.to_vec())
                    .send_once(),
                ),
            );
        }
    }
}

/// The relay's REPLY to a round: it must come from the relay we sent it to.
fn decode_reply(response: &InResponse, relay: SocketAddrV4) -> Result<Holepunch> {
    let bad = || Error::HolepunchFailed("bad holepunch reply".into());
    let value = response.response.value.as_ref().ok_or_else(bad)?;
    let (reply, _rest) = Holepunch::decode(value).map_err(|_| bad())?;
    if reply.mode != HandshakeSteps::Reply || response.peer.addr != SocketAddr::V4(relay) {
        return Err(bad());
    }
    Ok(reply)
}

/// The server relay that is also ours, if there is one, else the first. JS's
/// `pickServerRelay`.
fn pick_server_relay(relays: &[RelayInfo], client_relay: SocketAddrV4) -> Option<RelayInfo> {
    relays
        .iter()
        .find(|relay| relay.relay_address == client_relay)
        .or_else(|| relays.first())
        .copied()
}

#[cfg(test)]
mod test {
    use std::{
        net::{SocketAddr, SocketAddrV4},
        sync::{
            Arc,
            atomic::{AtomicU16, Ordering},
        },
        time::Duration,
    };

    use dht_rpc::{DhtConfig, MessageDataStream, SocketFactory};
    use futures::{SinkExt, StreamExt};
    use hypercore_handshake::CipherEvent;
    use tapnat::{NatConfig, NatId, Network};
    use udx::UdxSocket;

    use crate::{Keypair, adht::Dht, puncher::PunchTiming};

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const PUBLIC_NODES: u8 = 5;

    /// The whole thing: a client and a server, each behind a NAT that only lets in hosts it
    /// has sent to, neither reachable by the other. The client finds the server through the
    /// DHT, the two agree through relays where to aim, punch, and talk directly.
    /// Behind two NATs that each pick a fresh port per destination there is nothing to aim
    /// at, and both sides know it after the probe round. The server says so first: told the
    /// client is random too, it aborts the round, as JS's does, and the client gives up with
    /// `REMOTE_ABORTED` rather than punching hopelessly or hanging. (A blind relay could carry
    /// the connection instead; Rust has none yet.)
    #[tokio::test]
    async fn two_peers_behind_symmetric_nats_give_up_after_the_probe_round() -> Result<()> {
        let (_public, server, client) =
            natted_pair(NatConfig::symmetric(), NatConfig::symmetric()).await?;
        let started = tokio::time::Instant::now();
        let outcome = try_to_connect(&server, &client).await?;
        let Err(crate::Error::HolepunchFailed(reason)) = outcome else {
            panic!("expected the holepunch to give up: {outcome:?}");
        };
        assert_eq!(
            reason,
            format!(
                "REMOTE_ABORTED: the server gave up with error {}",
                crate::cenc::holepunch_error::ABORTED
            )
        );
        // Each peer the lookup finds gets a probe round and no punch. A punch would take
        // `fast()`'s 5000 guesses, about 5 s, per peer.
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}",
            started.elapsed()
        );
        Ok(())
    }

    /// A client behind a NAT that picks a new port per destination, a server behind one that
    /// keeps its port: the client opens birthday sockets, the server guesses ports, and they
    /// talk directly.
    #[tokio::test]
    async fn a_client_behind_a_symmetric_nat_reaches_a_server_behind_a_cone() -> Result<()> {
        let (_public, server, client) =
            natted_pair(NatConfig::port_restricted_cone(), NatConfig::symmetric()).await?;
        connect_and_talk(&server, &client).await
    }

    /// The other way round: the server opens birthday sockets and the client guesses.
    #[tokio::test]
    async fn a_client_behind_a_cone_reaches_a_server_behind_a_symmetric_nat() -> Result<()> {
        let (_public, server, client) =
            natted_pair(NatConfig::symmetric(), NatConfig::port_restricted_cone()).await?;
        connect_and_talk(&server, &client).await
    }

    /// A node runs one random punch at a time. A client already running one gives up on the
    /// next rather than waiting, as JS's does without a blind relay to wait on.
    #[tokio::test]
    async fn a_client_busy_with_a_random_punch_gives_up_on_another() -> Result<()> {
        let (_public, server, client) =
            natted_pair(NatConfig::port_restricted_cone(), NatConfig::symmetric()).await?;
        let _busy = client
            .random_punches()
            .try_begin()
            .expect("nothing else is punching");
        let outcome = try_to_connect(&server, &client).await?;
        let Err(crate::Error::HolepunchFailed(reason)) = outcome else {
            panic!("expected the punch to be refused: {outcome:?}");
        };
        assert!(reason.contains("HOLEPUNCH_ABORTED"), "{reason}");
        Ok(())
    }

    /// The same on the server: busy with another random punch, it turns the client away.
    #[tokio::test]
    async fn a_server_busy_with_a_random_punch_turns_the_client_away() -> Result<()> {
        let (_public, server, client) =
            natted_pair(NatConfig::port_restricted_cone(), NatConfig::symmetric()).await?;
        let _busy = server
            .random_punches()
            .try_begin()
            .expect("nothing else is punching");
        let outcome = try_to_connect(&server, &client).await?;
        let Err(crate::Error::HolepunchFailed(reason)) = outcome else {
            panic!("expected the server to refuse: {outcome:?}");
        };
        assert!(
            reason.contains(&format!(
                "error {}",
                crate::cenc::holepunch_error::TRY_LATER
            )),
            "{reason}"
        );
        Ok(())
    }

    /// The client connects to a server listening on a fresh key, with the server's listener
    /// driven meanwhile. Times out rather than hanging.
    async fn try_to_connect(
        server: &Dht,
        client: &Dht,
    ) -> Result<crate::Result<crate::Connection>> {
        let server_keypair = Keypair::default();
        let mut listener = server.listen(server_keypair.clone());
        wait_for_relays(&mut listener).await?;

        let connect = client.connect(server_keypair.public.clone(), None);
        Ok(tokio::time::timeout(Duration::from_secs(30), async {
            let mut connect = std::pin::pin!(connect);
            loop {
                tokio::select! {
                    outcome = &mut connect => return outcome,
                    _ = listener.next() => {}
                }
            }
        })
        .await?)
    }

    /// Fast enough for a test, and with ample guesses for a random punch: 5000 instead of
    /// JS's 1750 makes a miss about one in a billion rather than one in a thousand, since
    /// these guesses are not seeded. No spacing between random punches: `connect` tries every
    /// peer the lookup finds, and the spacing would turn away all but the first, hiding why
    /// the first failed. The spacing has tests of its own in `puncher`.
    fn fast() -> PunchTiming {
        PunchTiming {
            random_interval: Duration::from_millis(1),
            random_tries: 5000,
            birthday_pause: Duration::from_millis(5),
            random_punch_interval: Duration::ZERO,
            ..PunchTiming::default()
        }
    }

    /// A public network of [`PUBLIC_NODES`] hyperdht nodes, and a server and a client, each
    /// behind a NAT of its own configured as given, all bootstrapped and driven, punching on
    /// [`fast`] timing.
    async fn natted_pair(
        server_nat_config: NatConfig,
        client_nat_config: NatConfig,
    ) -> Result<(Vec<Dht>, Dht, Dht)> {
        let net = Network::new();
        let bootstrap_addr = public_addr(0);
        let mut public = Vec::new();
        for i in 0..PUBLIC_NODES {
            let mut config = if i == 0 {
                DhtConfig::default()
                    .set_firewalled(false)
                    .empty_bootstrap_nodes()
            } else {
                DhtConfig::default()
                    .set_firewalled(false)
                    .add_bootstrap_node(bootstrap_addr)
            };
            config.socket = Some(on(net.bind(public_addr(i))?));
            let mut node = Dht::with_config(config).await?;
            if i == 0 {
                node.set_address(v4(bootstrap_addr));
            }
            node.bootstrap().await?;
            node.drive();
            public.push(node);
        }
        let server_nat = net.add_nat("203.0.113.1".parse()?, server_nat_config, 1);
        let client_nat = net.add_nat("203.0.113.2".parse()?, client_nat_config, 2);
        let mut server = natted_dht(&net, server_nat, bootstrap_addr).await?;
        let mut client = natted_dht(&net, client_nat, bootstrap_addr).await?;
        server.set_punch_timing(fast());
        client.set_punch_timing(fast());
        server.bootstrap().await?;
        client.bootstrap().await?;
        server.drive();
        client.drive();
        Ok((public, server, client))
    }

    /// A server's handshakes only offer to punch once it has relays to offer.
    async fn wait_for_relays(listener: &mut crate::Server) -> Result<()> {
        let announced = async {
            while listener.relay_addresses().is_empty() {
                tokio::select! {
                    _ = listener.next() => {}
                    () = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
        };
        Ok(tokio::time::timeout(Duration::from_secs(10), announced).await?)
    }

    #[tokio::test]
    async fn two_peers_behind_port_restricted_cones_connect() -> Result<()> {
        let (_public, server, client) = natted_pair(
            NatConfig::port_restricted_cone(),
            NatConfig::port_restricted_cone(),
        )
        .await?;
        connect_and_talk(&server, &client).await
    }

    /// The client connects to a server listening on a fresh key, and the two exchange a
    /// message each way.
    async fn connect_and_talk(server: &Dht, client: &Dht) -> Result<()> {
        let server_keypair = Keypair::default();
        let mut listener = server.listen(server_keypair.clone());
        wait_for_relays(&mut listener).await?;
        assert!(
            server.firewalled() && client.firewalled(),
            "precondition: neither is reachable"
        );

        // The server accepts before the client says anything: the client's stream sends its
        // setup message as it connects, as JS's does, and that first packet is what tells the
        // server where the client is.
        let mut client_conn = tokio::time::timeout(
            Duration::from_secs(30),
            client.connect(server_keypair.public.clone(), None),
        )
        .await??;
        let mut server_conn = tokio::time::timeout(Duration::from_secs(30), listener.next())
            .await?
            .expect("the listener is open")?;
        client_conn.send(b"hello from behind a NAT".into()).await?;
        let Some(CipherEvent::Message(msg)) = server_conn.next().await else {
            panic!("the server should hear the client");
        };
        assert_eq!(msg.as_slice(), b"hello from behind a NAT");
        server_conn.send(b"and back".into()).await?;
        let Some(CipherEvent::Message(msg)) = client_conn.next().await else {
            panic!("the client should hear the server");
        };
        assert_eq!(msg.as_slice(), b"and back");
        Ok(())
    }

    /// A hyperdht node behind `nat`, with a socket pool behind it too.
    async fn natted_dht(net: &Network, nat: NatId, bootstrap_addr: SocketAddr) -> Result<Dht> {
        let host = [192, 168, 1, 5];
        let mut config = DhtConfig::default().add_bootstrap_node(bootstrap_addr);
        config.socket = Some(on(net.bind_behind(nat, SocketAddr::from((host, 1234)))?));
        let next_port = Arc::new(AtomicU16::new(2000));
        config.socket_factory = SocketFactory::new({
            let net = net.clone();
            move || {
                let port = next_port.fetch_add(1, Ordering::SeqCst);
                Ok(UdxSocket::with_transport(
                    net.bind_behind(nat, SocketAddr::from((host, port)))?,
                ))
            }
        });
        Ok(Dht::with_config(config).await?)
    }

    fn public_addr(i: u8) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 10 + i], 49737))
    }

    fn on(transport: tapnat::HostTransport) -> MessageDataStream {
        MessageDataStream::new(UdxSocket::with_transport(transport))
    }

    fn v4(addr: SocketAddr) -> SocketAddrV4 {
        match addr {
            SocketAddr::V4(addr) => addr,
            SocketAddr::V6(addr) => panic!("a v6 address in a v4 test: {addr}"),
        }
    }
}
