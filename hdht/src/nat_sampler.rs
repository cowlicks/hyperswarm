//! Working out what kind of NAT a socket is behind, by asking DHT nodes where they see it.
//!
//! The sampling half of `js/hyperdht/lib/nat.js` (`autoSample`); the tally and the decision
//! rules are [`Nat`]. It pings a handful of nodes from the socket being classified, and
//! each reply's `to` is where that node saw the socket. Those have to come from the socket
//! itself: a NAT may hand every socket a mapping of its own, so another socket's reports say
//! nothing about this one.
//!
//! A future rather than JS's fire-and-forget pings, so it only makes progress while polled.
// Nothing samples a socket until the puncher lands. `allow` rather than `expect` for the
// same reason as `nat.rs`: the tests below use it under `--all-targets`, a plain lib build
// does not.
#![allow(dead_code)]

use std::{
    collections::HashSet,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use dht_rpc::{OutRequestBuilder, Peer, Rpc, RpcDhtRequestFuture, commands};
use futures::{Stream, stream::FuturesUnordered};

use crate::{nat::Nat, socket_pool::SocketRef};

/// How many nodes to ask per round. Matches JS's `_minSamples`.
const PINGS_PER_ROUND: usize = 4;
/// With a routing table at least this big, the most recently seen nodes are skipped...
const SKIP_WHEN_AT_LEAST: usize = 8;
/// ...this many of them. JS gives no reason; spreading the load off the nodes every
/// connection would otherwise ask is the plausible one.
const SKIPPED_MOST_RECENT: usize = 5;

/// Resolves to `socket`'s [`Nat`] once it has a verdict, or once a second round of asking has
/// still not produced enough answers for one, in which case it may still say
/// [`crate::cenc::Firewall::Unknown`].
pub struct NatSampler {
    rpc: Rpc,
    socket: SocketRef,
    /// `None` once handed out.
    nat: Option<Nat>,
    /// Nodes already asked, so a second round asks different ones.
    asked: HashSet<SocketAddr>,
    pings: FuturesUnordered<RpcDhtRequestFuture>,
    /// Whether the second and last round has been started.
    retried: bool,
}

impl NatSampler {
    /// Start asking. `firewalled` is the node's belief about whether it is behind anything at
    /// all; see [`Nat::new`].
    pub fn new(rpc: Rpc, socket: SocketRef, firewalled: bool) -> Self {
        let mut sampler = Self {
            rpc,
            socket,
            nat: Some(Nat::new(firewalled)),
            asked: HashSet::new(),
            pings: FuturesUnordered::new(),
            retried: false,
        };
        sampler.ask_another_round();
        sampler
    }

    /// Ping nodes not asked yet, the most recently seen first, until enough are either
    /// answered or waiting to be.
    fn ask_another_round(&mut self) {
        let sampled = self.nat.as_ref().map_or(0, Nat::sampled);
        let nodes = self.rpc.nodes_by_recency();
        let skip = if nodes.len() >= SKIP_WHEN_AT_LEAST {
            SKIPPED_MOST_RECENT
        } else {
            0
        };
        for node in nodes.into_iter().skip(skip) {
            if sampled + self.pings.len() >= PINGS_PER_ROUND {
                break;
            }
            if !self.asked.insert(node.addr) {
                continue;
            }
            self.pings.push(
                self.rpc.request_from_builder(
                    // Sent once, as JS does (`retry: false`): a node that does not answer
                    // straight away costs one resend interval, not three.
                    OutRequestBuilder::new(Peer::new(node.addr), commands::PING)
                        .socket(self.socket.id())
                        .send_once(),
                ),
            );
        }
    }
}

impl Future for NatSampler {
    type Output = Nat;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Nat> {
        // Every field is `Unpin`, so the fields can be borrowed separately.
        let this = self.get_mut();
        loop {
            let nat = this.nat.as_mut().expect("polled after it resolved");
            if nat.is_settled() {
                return Poll::Ready(this.nat.take().expect("checked above"));
            }
            match Pin::new(&mut this.pings).poll_next(cx) {
                Poll::Ready(Some(Ok(reply))) => {
                    if let (SocketAddr::V4(observed), SocketAddr::V4(reporter)) =
                        (reply.response.to.addr, reply.peer.addr)
                    {
                        nat.add(observed, reporter);
                    }
                }
                // A node that does not answer simply contributes nothing.
                Poll::Ready(Some(Err(_))) => {}
                Poll::Ready(None) => {
                    if this.retried {
                        return Poll::Ready(this.nat.take().expect("checked above"));
                    }
                    this.retried = true;
                    this.ask_another_round();
                    if this.pings.is_empty() {
                        return Poll::Ready(this.nat.take().expect("checked above"));
                    }
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::{
        net::SocketAddrV4,
        sync::{
            Arc,
            atomic::{AtomicU16, Ordering},
        },
    };

    use dht_rpc::{DhtConfig, MessageDataStream, SocketFactory};
    use futures::StreamExt;
    use tapnat::{NatConfig, Network};
    use udx::UdxSocket;

    use super::*;
    use crate::{cenc::Firewall, socket_pool::SocketPool};

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const PUBLIC_NODES: u8 = 5;
    const NAT_EXTERNAL_IP: &str = "203.0.113.1";
    const PRIVATE_HOST: [u8; 4] = [192, 168, 1, 5];

    /// Behind a NAT that keeps one external port per socket, whoever it talks to, every node
    /// reports the same address, and that address is worth telling peers to aim at.
    #[tokio::test]
    async fn a_pooled_socket_behind_a_consistent_nat_samples_as_consistent() -> Result<()> {
        let outcome = sample_a_pooled_socket_behind(NatConfig::port_restricted_cone()).await?;

        assert_eq!(outcome.nat.firewall(), Firewall::Consistent);
        assert!(
            outcome
                .nat
                .addresses()
                .contains(&outcome.pooled_external_addr),
            "the pooled socket's own external address {} should be advertised, got {:?}",
            outcome.pooled_external_addr,
            outcome.nat.addresses()
        );
        assert_ne!(
            outcome.pooled_external_addr, outcome.main_external_addr,
            "precondition: the NAT gives the pooled socket a mapping of its own"
        );
        outcome.assert_own_address_untouched()
    }

    /// Behind a NAT that picks a fresh port per destination, every node reports a different
    /// port, so only the host is worth advertising.
    #[tokio::test]
    async fn a_pooled_socket_behind_a_symmetric_nat_samples_as_random() -> Result<()> {
        let outcome = sample_a_pooled_socket_behind(NatConfig::symmetric()).await?;

        assert_eq!(outcome.nat.firewall(), Firewall::Random);
        assert_eq!(
            outcome.nat.addresses(),
            [SocketAddrV4::new(NAT_EXTERNAL_IP.parse()?, 0)],
            "a random NAT should advertise its host with no port"
        );
        outcome.assert_own_address_untouched()
    }

    struct Outcome {
        nat: Nat,
        node: Rpc,
        main_external_addr: SocketAddrV4,
        pooled_external_addr: SocketAddrV4,
    }

    impl Outcome {
        /// Sampling ran on the pooled socket, and none of it reached the node's idea of its own
        /// address, which its id would be derived from: that is the main socket's, or nothing
        /// behind a NAT that gives the main socket a different port per destination too.
        fn assert_own_address_untouched(&self) -> Result<()> {
            let own_address = self.node.own_address();
            assert!(
                own_address.is_none() || own_address == Some(self.main_external_addr),
                "sampling a pooled socket moved the node's own address to {own_address:?}, \
                 the main socket's is {}, the pooled one's {}",
                self.main_external_addr,
                self.pooled_external_addr,
            );
            Ok(())
        }
    }

    /// A public network of [`PUBLIC_NODES`] nodes, and one node behind a NAT configured as
    /// `nat_config`. Sample a socket from that node's pool, behind the same NAT.
    async fn sample_a_pooled_socket_behind(nat_config: NatConfig) -> Result<Outcome> {
        let net = Network::new();
        let nat = net.add_nat(NAT_EXTERNAL_IP.parse()?, nat_config, 1);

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

                let main_internal_addr = SocketAddr::from((PRIVATE_HOST, 1234));
                let next_port = Arc::new(AtomicU16::new(2000));
                let mut config = DhtConfig::default().add_bootstrap_node(bootstrap_addr);
                config.socket = Some(on(net.bind_behind(nat, main_internal_addr)?));
                config.socket_factory = SocketFactory::new({
                    let net = net.clone();
                    move || {
                        let port = next_port.fetch_add(1, Ordering::SeqCst);
                        let transport =
                            net.bind_behind(nat, SocketAddr::from((PRIVATE_HOST, port)))?;
                        Ok(UdxSocket::with_transport(transport))
                    }
                });
                let socket_factory = config.socket_factory.clone();
                let node = Rpc::with_config(config).await?;
                node.bootstrap().await?;
                assert!(
                    node.nodes_by_recency().len() >= PINGS_PER_ROUND,
                    "precondition: the node should know enough public nodes to ask, knows {:?}",
                    node.nodes_by_recency()
                );

                let pool = SocketPool::new(node.clone(), socket_factory);
                let socket = pool.acquire()?;
                let nat_verdict = NatSampler::new(node.clone(), socket.clone(), true).await;

                // Where the bootstrap node sees each socket. A socket only has a mapping once
                // it has sent through the NAT.
                let external_as_seen_by_bootstrap = |internal| {
                    net.external_addr_for(nat, internal, bootstrap_addr).map(v4)
                };
                Ok::<_, Box<dyn std::error::Error>>(Outcome {
                    nat: nat_verdict,
                    main_external_addr: external_as_seen_by_bootstrap(main_internal_addr)
                        .expect("bootstrapping should have opened a mapping for the main socket"),
                    pooled_external_addr: external_as_seen_by_bootstrap(socket.local_addr()?)
                        .expect(
                            "the pooled socket never sent anything, so it was not the one sampled",
                        ),
                    node,
                })
            } => result,
        }
    }

    fn public_addr(i: u8) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 10 + i], 49737))
    }

    /// A node socket on the simulated network rather than the host's.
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
