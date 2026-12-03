//! Punching a hole through two NATs from one connection's socket.
//!
//! Port of the Consistent + Consistent half of `js/hyperdht/lib/holepuncher.js`. Each side
//! sends one-byte datagrams from its pooled socket at the addresses the other side's NAT
//! analysis gave. A datagram going out opens a mapping in the sender's own NAT; once both
//! sides have sent, each NAT has a mapping that lets the other side's datagrams in, and the
//! first one to arrive is the hole.
//!
//! JS runs the probe as a background loop that sleeps between rounds. Here it is a state
//! machine its owner polls, with the next round as a timer it checks rather than a sleep it
//! awaits, so nothing runs unless something is waiting on it.
// Nothing punches until the server and client sides land. `allow` rather than `expect`
// because the tests below use it under `--all-targets`, which a plain lib build does not.
#![allow(dead_code)]

use std::{
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::time::{Instant, Sleep};

use crate::socket_pool::SocketRef;

/// How often and how long to probe. Defaults are JS's; tests shrink them.
#[derive(Debug, Clone, Copy)]
pub struct PunchTiming {
    /// Between probe rounds. JS sleeps 1 s.
    pub probe_interval: Duration,
    /// Rounds before giving up. JS tries 10.
    pub probe_rounds: u32,
}

impl Default for PunchTiming {
    fn default() -> Self {
        Self {
            probe_interval: Duration::from_secs(1),
            probe_rounds: 10,
        }
    }
}

/// An address the other side's NAT analysis says to aim at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteAddress {
    pub addr: SocketAddr,
    /// Confirmed by a token echo: the other side really did hear from this host. An
    /// unverified address is still tried, but only every fourth round.
    pub verified: bool,
}

/// Which end of the connection this is. JS's `isInitiator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The client. Stops at the first punch that gets through and reports it: its sender is
    /// where to connect.
    Initiator,
    /// The server. Answers every punch, since it cannot know which of its answers got
    /// through, and reports none: it learns where the client is from the client's first UDX
    /// packet (`HalfOpenStreamHandle::poll_first_packet_from`), as JS's server does through
    /// libudx's `firewall` hook.
    Responder,
}

pub struct Puncher {
    socket: SocketRef,
    role: Role,
    timing: PunchTiming,
    remote_addresses: Vec<RemoteAddress>,
    probe: Option<Probe>,
    /// Where the first punch that got through came from. Only an initiator records it.
    reached: Option<SocketAddr>,
}

struct Probe {
    /// Rounds sent so far.
    rounds: u32,
    next_round: Pin<Box<Sleep>>,
}

impl Puncher {
    pub fn new(socket: SocketRef, role: Role, timing: PunchTiming) -> Self {
        Self {
            socket,
            role,
            timing,
            remote_addresses: Vec::new(),
            probe: None,
            reached: None,
        }
    }

    pub fn socket(&self) -> &SocketRef {
        &self.socket
    }

    /// The addresses to aim at, from the other side's latest holepunch payload.
    pub fn update_remote(&mut self, remote_addresses: Vec<RemoteAddress>) {
        self.remote_addresses = remote_addresses;
    }

    pub fn remote_addresses(&self) -> &[RemoteAddress] {
        &self.remote_addresses
    }

    /// Whether `host` is among the remote addresses already verified. JS's `_isVerified`.
    pub fn is_verified(&self, host: std::net::IpAddr) -> bool {
        self.remote_addresses
            .iter()
            .any(|remote| remote.verified && remote.addr.ip() == host)
    }

    /// A full-TTL punch at `addr`: it opens our mapping and may get through.
    pub fn ping(&self, addr: SocketAddr) {
        self.socket.send_holepunch(addr, false);
    }

    /// A low-TTL punch at `addr`, which only opens our own mapping.
    pub fn open_session(&self, addr: SocketAddr) {
        self.socket.send_holepunch(addr, true);
    }

    /// Start probing the remote addresses, if not already. JS's `_consistentProbe`.
    ///
    /// The responder waits one interval first: it has just answered the probe round with a
    /// quick ping of its own (JS's "fast mode"), so the initiator's first round may already
    /// get through without it.
    pub fn start_consistent_probe(&mut self) {
        if self.probe.is_some() || self.reached.is_some() {
            return;
        }
        let first_round_at = match self.role {
            Role::Initiator => Instant::now(),
            Role::Responder => Instant::now() + self.timing.probe_interval,
        };
        self.probe = Some(Probe {
            rounds: 0,
            next_round: Box::pin(tokio::time::sleep_until(first_round_at)),
        });
    }

    pub fn is_probing(&self) -> bool {
        self.probe.is_some()
    }

    pub fn reached(&self) -> Option<SocketAddr> {
        self.reached
    }

    /// Answer punches and send probe rounds as they fall due.
    ///
    /// For an initiator, `Ready(Some(addr))` the first time a punch gets through, with where
    /// it came from: the hole. A responder never reports one. `Ready(None)` once the probe has
    /// run out of rounds, or the socket is gone. `Pending` otherwise.
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<SocketAddr>> {
        loop {
            match self.socket.poll_holepunch(cx) {
                Poll::Ready(Some(from)) => {
                    if let Some(reached) = self.on_punch(from) {
                        return Poll::Ready(Some(reached));
                    }
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => break,
            }
        }

        let Some(probe) = self.probe.as_mut() else {
            // Not probing: nothing ends this but its owner.
            return Poll::Pending;
        };
        while probe.next_round.as_mut().poll(cx).is_ready() {
            if probe.rounds == self.timing.probe_rounds {
                // The last round has had its interval to get an answer.
                self.probe = None;
                return Poll::Ready(None);
            }
            probe.rounds += 1;
            for remote in &self.remote_addresses {
                // JS's `(tries & 3) !== 0`: unverified addresses only on rounds 4, 8, ...
                if remote.verified || probe.rounds.is_multiple_of(4) {
                    self.socket.send_holepunch(remote.addr, false);
                }
            }
            let next_round_at = Instant::now() + self.timing.probe_interval;
            probe.next_round.as_mut().reset(next_round_at);
        }
        Poll::Pending
    }

    /// A punch from `from` got through. Returns `from` if this initiator has just been
    /// reached. JS's `_onholepunchmessage`.
    fn on_punch(&mut self, from: SocketAddr) -> Option<SocketAddr> {
        match self.role {
            Role::Responder => {
                // JS answers every one: the initiator stops at the first answer it gets.
                self.ping(from);
                None
            }
            Role::Initiator => {
                if self.reached.is_some() {
                    return None;
                }
                self.reached = Some(from);
                self.probe = None;
                Some(from)
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::{
        future::poll_fn,
        net::SocketAddrV4,
        sync::{
            Arc,
            atomic::{AtomicU16, Ordering},
        },
    };

    use dht_rpc::{DhtConfig, MessageDataStream, Rpc, SocketFactory};
    use futures::StreamExt;
    use tapnat::{NatConfig, Network};
    use udx::UdxSocket;

    use super::*;
    use crate::{cenc::Firewall, nat_sampler::NatSampler, socket_pool::SocketPool};

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const PUBLIC_NODES: u8 = 5;

    fn fast() -> PunchTiming {
        PunchTiming {
            probe_interval: Duration::from_millis(50),
            probe_rounds: 10,
        }
    }

    /// Two hosts, each behind a NAT that only lets in hosts it has sent to. Each knows the
    /// other's external address from sampling, as the holepunch rounds would tell it. Probing
    /// at each other opens both NATs, and the client hears the server from that address.
    #[tokio::test]
    async fn two_consistent_nats_punch_through_to_each_other() -> Result<()> {
        let outcome = punch_between(NatConfig::port_restricted_cone(), true).await?;
        assert_eq!(outcome.client_reached, Some(outcome.server_external));
        Ok(())
    }

    /// A NAT that picks a new port per destination sends the probes from ports the other side
    /// never aimed at, so nothing gets through and both give up when the rounds run out. Each
    /// aims at a real mapping of the other's, the one toward the bootstrap node, which a
    /// port-restricted cone would have let it use.
    #[tokio::test]
    async fn two_symmetric_nats_give_up() -> Result<()> {
        let outcome = punch_between(NatConfig::symmetric(), true).await?;
        assert_eq!(outcome.client_reached, None);
        Ok(())
    }

    /// Unverified addresses go out only every fourth round, so with ten rounds they still get
    /// two chances.
    #[tokio::test]
    async fn unverified_addresses_still_get_through() -> Result<()> {
        let outcome = punch_between(NatConfig::port_restricted_cone(), false).await?;
        assert_eq!(outcome.client_reached, Some(outcome.server_external));
        Ok(())
    }

    struct Outcome {
        client_reached: Option<SocketAddr>,
        server_external: SocketAddr,
    }

    /// A public network, and two nodes each behind a NAT of its own configured as
    /// `nat_config`. Each samples a pooled socket, then the two punch at each other's sampled
    /// address, with `verified` as given.
    async fn punch_between(nat_config: NatConfig, verified: bool) -> Result<Outcome> {
        let net = Network::new();
        let bootstrap_addr = public_addr(0);
        let mut config = DhtConfig::default()
            .empty_bootstrap_nodes()
            .set_address(v4(bootstrap_addr));
        config.socket = Some(on(net.bind(bootstrap_addr)?));
        let mut public = vec![Rpc::with_config(config).await?];
        for i in 1..PUBLIC_NODES {
            let mut config = DhtConfig::default()
                .set_firewalled(false)
                .add_bootstrap_node(bootstrap_addr);
            config.socket = Some(on(net.bind(public_addr(i))?));
            public.push(Rpc::with_config(config).await?);
        }

        tokio::select! {
            _ = futures::future::join_all(public.iter().cloned().map(drive)) => {
                unreachable!("a node's event loop never finishes")
            }
            result = async {
                futures::future::try_join_all(public[1..].iter().map(Rpc::bootstrap)).await?;
                let client = natted_node(&net, bootstrap_addr, nat_config, "203.0.113.1", 1).await?;
                let server = natted_node(&net, bootstrap_addr, nat_config, "203.0.113.2", 2).await?;
                let client_external = client.sampled_address();
                let server_external = server.sampled_address();

                let mut client_puncher = Puncher::new(client.socket, Role::Initiator, fast());
                let mut server_puncher = Puncher::new(server.socket, Role::Responder, fast());
                client_puncher.update_remote(vec![RemoteAddress { addr: server_external, verified }]);
                server_puncher.update_remote(vec![RemoteAddress { addr: client_external, verified }]);
                client_puncher.start_consistent_probe();
                server_puncher.start_consistent_probe();

                // The server answers until the client is done, one way or the other.
                let server_answering = async {
                    poll_fn(|cx| server_puncher.poll_next(cx)).await;
                    std::future::pending::<()>().await
                };
                let client_reached = tokio::select! {
                    reached = poll_fn(|cx| client_puncher.poll_next(cx)) => reached,
                    () = server_answering => unreachable!("the server answering never finishes"),
                };
                Ok::<_, Box<dyn std::error::Error>>(Outcome { client_reached, server_external })
            } => result,
        }
    }

    struct NattedNode {
        _node: Rpc,
        socket: SocketRef,
        nat: crate::nat::Nat,
        /// Where the bootstrap node sees the pooled socket.
        mapping_toward_bootstrap: SocketAddr,
    }

    impl NattedNode {
        /// The address the NAT analysis says to aim at. A random NAT's analysis gives only
        /// its host, so aim at the socket's real mapping toward the bootstrap node instead.
        fn sampled_address(&self) -> SocketAddr {
            if self.nat.firewall() == Firewall::Random {
                return self.mapping_toward_bootstrap;
            }
            let addresses = self.nat.addresses();
            SocketAddr::V4(*addresses.first().expect("sampling produced an address"))
        }
    }

    /// A node behind a NAT of its own at `external_ip`, bootstrapped, with one pooled socket
    /// whose NAT has been sampled.
    async fn natted_node(
        net: &Network,
        bootstrap_addr: SocketAddr,
        nat_config: NatConfig,
        external_ip: &str,
        seed: u64,
    ) -> Result<NattedNode> {
        let nat = net.add_nat(external_ip.parse()?, nat_config, seed);
        let private_host = [192, 168, 1, 5];
        let mut config = DhtConfig::default().add_bootstrap_node(bootstrap_addr);
        config.socket = Some(on(
            net.bind_behind(nat, SocketAddr::from((private_host, 1234)))?
        ));
        let next_port = Arc::new(AtomicU16::new(2000));
        config.socket_factory = SocketFactory::new({
            let net = net.clone();
            move || {
                let port = next_port.fetch_add(1, Ordering::SeqCst);
                Ok(UdxSocket::with_transport(net.bind_behind(
                    nat,
                    SocketAddr::from((private_host, port)),
                )?))
            }
        });
        let socket_factory = config.socket_factory.clone();
        let node = Rpc::with_config(config).await?;
        node.bootstrap().await?;
        let socket = SocketPool::new(node.clone(), socket_factory).acquire()?;
        let analysis = NatSampler::new(node.clone(), socket.clone(), true).await;
        let mapping_toward_bootstrap = net
            .external_addr_for(nat, socket.local_addr()?, bootstrap_addr)
            .expect("sampling sent through the NAT");
        Ok(NattedNode {
            _node: node,
            socket,
            nat: analysis,
            mapping_toward_bootstrap,
        })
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

    async fn drive(mut rpc: Rpc) {
        while rpc.next().await.is_some() {}
    }
}
