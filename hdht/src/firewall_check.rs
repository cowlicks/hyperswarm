//! Working out whether strangers can reach this node unsolicited, which is what `Open` means.
//!
//! Port of `_checkIfFirewalled` in `js/dht-rpc/index.js`. A reply to a node's own request
//! proves nothing, because a NAT lets replies back through the mapping the request opened. So
//! the node asks a few others to send `PING_NAT`'s reply to a socket that has never sent
//! anything, at the node's external host. If it arrives there, nothing on the way drops
//! unsolicited traffic.
//!
//! JS asks for the reply on its server socket, which stays silent while the node is
//! firewalled; every request goes out of a separate client socket. Rust has one main socket
//! that does all the talking, so it has mappings everywhere, and a reply aimed at it could
//! slip in through one of them. A fresh pooled socket stands in for JS's silent server
//! socket. Its verdict carries over to the main socket because what it measures, whether
//! anything drops unsolicited traffic to this host, is the same for every socket on it.

use std::{
    future::Future,
    net::SocketAddrV4,
    pin::Pin,
    task::{Context, Poll},
};

use dht_rpc::{OutRequestBuilder, Peer, Rpc, RpcDhtRequestFuture, commands};
use futures::{Stream, stream::FuturesUnordered};

use crate::socket_pool::{SocketPool, SocketRef};

/// How many nodes to ask. JS's `nodes.length < 5`.
const NODES_TO_ASK: usize = 5;
/// With a full set of nodes asked, this many have to get through. JS's threshold.
const REPLIES_NEEDED_OF_A_FULL_SET: usize = 3;

/// Resolves to whether the node is firewalled: `true` unless enough replies reached a socket
/// that never sent anything, at the host the node's other replies say it has.
pub struct FirewallCheck {
    /// Held until the check ends, so replies have somewhere to land; dropping it detaches.
    silent_socket: Option<SocketRef>,
    /// The external host the replies have to have been sent to.
    own_host: Option<std::net::Ipv4Addr>,
    asked: usize,
    pings: FuturesUnordered<RpcDhtRequestFuture>,
    got_through: usize,
}

impl FirewallCheck {
    /// Start asking. A node with nobody to ask, no socket to listen on, or no idea of its own
    /// host resolves to firewalled at once, as JS's does.
    pub fn new(rpc: &Rpc, pool: &SocketPool) -> Self {
        let mut check = Self {
            silent_socket: None,
            own_host: rpc.own_address().map(|addr| *addr.ip()),
            asked: 0,
            pings: FuturesUnordered::new(),
            got_through: 0,
        };
        let mut nodes: Vec<_> = rpc
            .nodes_by_recency()
            .into_iter()
            .take(NODES_TO_ASK)
            .collect();
        // JS tops a short list up with the bootstrap nodes. A node that has just lost touch
        // with its few nodes, perhaps on the same lost packets that failed an earlier check,
        // would otherwise have nobody to ask. Unlike JS, skip any already on the list: JS
        // would ask such a node twice and count both replies.
        if nodes.len() < NODES_TO_ASK {
            for address in rpc.bootstrap_nodes() {
                if !nodes.iter().any(|node| node.addr == address) {
                    nodes.push(Peer::new(address));
                }
            }
        }
        if nodes.is_empty() {
            return check;
        }
        let silent_socket = match pool.acquire() {
            Ok(socket) => socket,
            Err(error) => {
                tracing::warn!(%error, "no socket for the firewall check, assuming firewalled");
                return check;
            }
        };
        let port = match silent_socket.local_addr() {
            Ok(addr) => addr.port(),
            Err(error) => {
                tracing::warn!(%error, "firewall check socket has no address, assuming firewalled");
                return check;
            }
        };
        for node in nodes {
            check.pings.push(
                rpc.request_from_builder(
                    // From the main socket, which the node already knows; the reply is aimed
                    // at `port` on whatever host the request came from.
                    OutRequestBuilder::new(node, commands::PING_NAT)
                        .value(port.to_le_bytes().to_vec())
                        // A reply that does not get through is the expected answer for a
                        // firewalled node, so waiting for resends would only slow it down.
                        .send_once(),
                ),
            );
            check.asked += 1;
        }
        check.silent_socket = Some(silent_socket);
        check
    }

    /// JS asks for 3 of 5, or any 1 if it could not find 5 to ask.
    fn replies_needed(&self) -> usize {
        if self.asked >= NODES_TO_ASK {
            REPLIES_NEEDED_OF_A_FULL_SET
        } else {
            1
        }
    }

    fn verdict(&mut self) -> bool {
        self.silent_socket = None;
        let firewalled = self.asked == 0 || self.got_through < self.replies_needed();
        tracing::info!(
            asked = self.asked,
            got_through = self.got_through,
            firewalled,
            "firewall check done"
        );
        firewalled
    }
}

impl Future for FirewallCheck {
    /// Whether the node is firewalled.
    type Output = bool;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<bool> {
        // Every field is `Unpin`.
        let this = self.get_mut();
        let Some(silent_socket) = this.silent_socket.as_ref() else {
            return Poll::Ready(this.verdict());
        };
        let silent_socket_id = silent_socket.id();
        loop {
            match Pin::new(&mut this.pings).poll_next(cx) {
                Poll::Ready(Some(Ok(reply))) => {
                    let sent_to_our_host = this.own_host.is_some_and(|own_host| {
                        matches!(reply.response.to.addr, std::net::SocketAddr::V4(to) if *to.ip() == own_host)
                    });
                    // A reply on the main socket came back through a mapping, which proves
                    // nothing; the responder ignored the port it was asked for.
                    if reply.socket == silent_socket_id && sent_to_our_host {
                        this.got_through += 1;
                    }
                }
                // No reply is the firewalled answer, and counts for nothing.
                Poll::Ready(Some(Err(_))) => {}
                Poll::Ready(None) => return Poll::Ready(this.verdict()),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// The address to give peers in a handshake, if strangers can reach this node there: its
/// external host and the port its main socket bound. JS's `remoteAddress()`.
///
/// `None` while firewalled, before the node knows its external address, or when that address's
/// port differs from the bound one: a NAT that remaps ports is in the way, and JS treats that
/// as firewalled too.
pub fn reachable_address(rpc: &Rpc, firewalled: bool) -> Option<SocketAddrV4> {
    if firewalled {
        return None;
    }
    let own_address = rpc.own_address()?;
    let bound_port = rpc.local_addr().ok()?.port();
    (own_address.port() == bound_port).then_some(own_address)
}

#[cfg(test)]
mod test {
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicU16, Ordering},
        },
    };

    use dht_rpc::{DhtConfig, MessageDataStream, SocketFactory};
    use futures::StreamExt;
    use tapnat::{NatConfig, NatId, Network};
    use udx::UdxSocket;

    use super::*;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const PUBLIC_NODES: u8 = 5;
    const NAT_EXTERNAL_IP: &str = "203.0.113.1";
    const PRIVATE_HOST: [u8; 4] = [192, 168, 1, 5];

    /// A node with a public address of its own, nothing in front of it.
    #[tokio::test]
    async fn a_node_with_a_public_address_is_open() -> Result<()> {
        let outcome = check_a_node(Where::Public).await?;
        assert!(!outcome.firewalled);
        assert_eq!(outcome.reachable, Some(v4(subject_public_addr())));
        Ok(())
    }

    /// Port-preserving, so the main socket's external port equals its bound port and an
    /// address comparison would call this open. Only hosts it has sent to get through.
    #[tokio::test]
    async fn a_node_behind_a_port_restricted_cone_is_firewalled() -> Result<()> {
        let outcome = check_a_node(Where::BehindNat(NatConfig::port_restricted_cone())).await?;
        assert_eq!(
            outcome.own_address.map(|addr| addr.port()),
            Some(SUBJECT_PRIVATE_PORT),
            "precondition: the NAT preserved the main socket's port"
        );
        assert!(outcome.firewalled);
        assert_eq!(outcome.reachable, None);
        Ok(())
    }

    /// Open to anyone through an existing mapping, but a socket that never sent has none.
    /// JS's server socket would fail the same way. The case a reply aimed at the main socket
    /// would get wrong: a full cone lets anyone use its mapping.
    #[tokio::test]
    async fn a_node_behind_a_full_cone_is_firewalled() -> Result<()> {
        let outcome = check_a_node(Where::BehindNat(NatConfig::full_cone())).await?;
        assert!(outcome.firewalled);
        assert_eq!(outcome.reachable, None);
        Ok(())
    }

    const SUBJECT_PRIVATE_PORT: u16 = 1234;

    enum Where {
        Public,
        BehindNat(NatConfig),
    }

    struct Outcome {
        firewalled: bool,
        reachable: Option<SocketAddrV4>,
        own_address: Option<SocketAddrV4>,
    }

    fn subject_public_addr() -> SocketAddr {
        SocketAddr::from(([198, 51, 100, 200], SUBJECT_PRIVATE_PORT))
    }

    /// A public network of [`PUBLIC_NODES`] nodes, and one more node placed per `place`. Bootstrap
    /// it, then check whether it is firewalled.
    async fn check_a_node(place: Where) -> Result<Outcome> {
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

                let nat: Option<NatId> = match &place {
                    Where::Public => None,
                    Where::BehindNat(config) => Some(net.add_nat(NAT_EXTERNAL_IP.parse()?, *config, 1)),
                };
                let bind = {
                    let net = net.clone();
                    move |port: u16| match nat {
                        None => net.bind(SocketAddr::new(subject_public_addr().ip(), port)),
                        Some(nat) => net.bind_behind(nat, SocketAddr::from((PRIVATE_HOST, port))),
                    }
                };
                let mut config = DhtConfig::default().add_bootstrap_node(bootstrap_addr);
                config.socket = Some(on(bind(SUBJECT_PRIVATE_PORT)?));
                let next_port = Arc::new(AtomicU16::new(2000));
                config.socket_factory = SocketFactory::new(move || {
                    let port = next_port.fetch_add(1, Ordering::SeqCst);
                    Ok(UdxSocket::with_transport(bind(port)?))
                });
                let socket_factory = config.socket_factory.clone();
                let node = Rpc::with_config(config).await?;
                node.bootstrap().await?;
                assert!(
                    node.nodes_by_recency().len() >= NODES_TO_ASK,
                    "precondition: the node should know enough nodes to ask, knows {:?}",
                    node.nodes_by_recency()
                );

                let pool = SocketPool::new(node.clone(), socket_factory);
                let firewalled = FirewallCheck::new(&node, &pool).await;
                Ok::<_, Box<dyn std::error::Error>>(Outcome {
                    firewalled,
                    reachable: reachable_address(&node, firewalled),
                    own_address: node.own_address(),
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
