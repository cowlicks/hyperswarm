//! Sockets of their own for connections, so each can holepunch from its own NAT mapping.
//!
//! Port of the parts of `js/hyperdht/lib/socket-pool.js` we need. A holepunch opens a mapping
//! in the NAT for one socket talking to one peer, and the NAT is free to pick a different
//! external port for each, so a connection that punches does it from a socket of its own
//! rather than the node's main one. The node still has to carry rpc traffic on that socket,
//! since the punch is negotiated over it, which is what [`Rpc::attach_socket`] provides.
//!
//! Left out on purpose: JS's 3 second linger and `SocketRoutes`, which only serve
//! `reusableSocket`, sent as `false` by every Rust payload. JS's own `acquire` never reuses a
//! socket either.

use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
};

use dht_rpc::{Rpc, SocketFactory, SocketId, WeakRpc};
use udx::UdxSocket;

/// Hands out sockets attached to a node. Cheap to clone.
#[derive(Clone)]
pub struct SocketPool {
    rpc: Rpc,
    socket_factory: SocketFactory,
}

impl SocketPool {
    pub fn new(rpc: Rpc, socket_factory: SocketFactory) -> Self {
        Self {
            rpc,
            socket_factory,
        }
    }

    /// A fresh socket, attached to the node until the last clone of the ref is dropped.
    // Nothing acquires one until the puncher lands. `allow` rather than `expect` for the same
    // reason as `nat.rs`: the tests below make it live under `--all-targets` but not under a
    // plain lib build.
    #[allow(dead_code)]
    pub fn acquire(&self) -> io::Result<SocketRef> {
        let socket = self.socket_factory.make_socket()?;
        // A connection waiting half-open on this socket also hears packets that reach the
        // main socket, as libudx's one stream table per instance gives JS: a holepunching
        // peer may be reached on either.
        socket.share_streams_with(&self.rpc.socket());
        let id = self.rpc.attach_socket(socket.clone());
        Ok(SocketRef(Arc::new(Attachment {
            socket,
            id,
            detach_from: Some(self.rpc.downgrade()),
        })))
    }

    /// The node's main socket, as a ref that never detaches. For connections that do not
    /// need a socket of their own, which today is all of them.
    pub fn main(&self) -> SocketRef {
        SocketRef(Arc::new(Attachment {
            socket: self.rpc.socket(),
            id: SocketId::MAIN,
            detach_from: None,
        }))
    }
}

/// A socket a node reads and sends rpc messages on, shared by everything using it.
///
/// Rather than an `Arc<UdxSocket>`: a [`UdxSocket`] is already a shared handle, so what this
/// adds is the socket's attachment to the node. The node holds a [`UdxSocket`] of its own to
/// read from, and that alone would keep the socket open forever, so when the last clone of
/// this ref is dropped it detaches the socket, and the socket closes once nothing else holds
/// it. An open UDX stream counts as holding it: udx keeps a socket running while it has
/// streams.
///
/// JS counts references by hand (`SocketRef.active()` / `release()`); here it is `Drop`.
#[derive(Clone)]
pub struct SocketRef(Arc<Attachment>);

impl std::fmt::Debug for SocketRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketRef")
            .field("id", &self.0.id)
            .field("local_addr", &self.local_addr().ok())
            .finish()
    }
}

impl SocketRef {
    /// Which socket this is, for [`dht_rpc::OutRequestBuilder::socket`], `respond` and
    /// `relay`.
    pub fn id(&self) -> SocketId {
        self.0.id
    }

    /// The socket itself, for creating UDX streams on.
    pub fn socket(&self) -> &UdxSocket {
        &self.0.socket
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.socket.local_addr()
    }

    /// The next sender whose holepunch datagram got through to this socket. `None` for the
    /// main socket, where holepunches are dropped, and once the node is gone. See
    /// [`Rpc::poll_holepunch`].
    pub fn poll_holepunch(&self, cx: &mut Context<'_>) -> Poll<Option<SocketAddr>> {
        match self.0.detach_from.as_ref().and_then(WeakRpc::upgrade) {
            Some(rpc) => rpc.poll_holepunch(self.0.id, cx),
            None => Poll::Ready(None),
        }
    }

    /// Send a holepunch datagram to `to`. With `low_ttl`, it lives only long enough to open a
    /// mapping in our own NAT, not to reach the other side's, which might otherwise take an
    /// unsolicited packet as a reason to block us. JS's `holepunch(socket, addr, lowTTL)`.
    pub fn send_holepunch(&self, to: SocketAddr, low_ttl: bool) {
        let ttl = if low_ttl {
            HOLEPUNCH_LOW_TTL
        } else {
            HOLEPUNCH_DEFAULT_TTL
        };
        self.0.socket.send_with_ttl(to, &HOLEPUNCH_DATAGRAM, ttl);
    }
}

/// What a holepunch datagram carries: nothing that matters, it only has to get through.
const HOLEPUNCH_DATAGRAM: [u8; 1] = [0];
/// JS's `HOLEPUNCH_TTL`.
const HOLEPUNCH_LOW_TTL: u8 = 5;
/// JS's `DEFAULT_TTL`.
const HOLEPUNCH_DEFAULT_TTL: u8 = 64;

struct Attachment {
    socket: UdxSocket,
    id: SocketId,
    /// The node to detach from when the last ref goes. `None` for the main socket, which is
    /// the node itself.
    ///
    /// Weak, so that a ref outliving the node, say in a connection the application is still
    /// using, does not keep the whole node alive with nothing left to poll it. If the node is
    /// gone there is nothing to detach from.
    detach_from: Option<WeakRpc>,
}

impl Drop for Attachment {
    fn drop(&mut self) {
        if let Some(rpc) = self.detach_from.as_ref().and_then(WeakRpc::upgrade) {
            rpc.detach_socket(self.id);
        }
    }
}

#[cfg(test)]
mod test {
    use std::time::Duration;

    use dht_rpc::DhtConfig;

    use super::*;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    async fn node() -> Result<Rpc> {
        Ok(Rpc::with_config(
            DhtConfig::default()
                .empty_bootstrap_nodes()
                .bind("127.0.0.1:0")?,
        )
        .await?)
    }

    /// A pool whose sockets bind loopback, so the tests can check whether their ports are free.
    fn loopback_pool(rpc: &Rpc) -> SocketPool {
        SocketPool::new(
            rpc.clone(),
            SocketFactory::new(|| UdxSocket::bind("127.0.0.1:0")),
        )
    }

    /// Whether `addr` can be bound again within a short while, which is the outside view of a
    /// socket having closed. Its driver runs on a task of its own, so closing is not instant.
    async fn port_freed(addr: SocketAddr) -> bool {
        for _ in 0..50 {
            if std::net::UdpSocket::bind(addr).is_ok() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// The node keeps a handle of its own on an attached socket, so without the last ref
    /// detaching it, the socket would stay open forever.
    #[tokio::test]
    async fn a_socket_closes_when_its_last_ref_is_dropped() -> Result<()> {
        let rpc = node().await?;
        let pool = loopback_pool(&rpc);

        let first = pool.acquire()?;
        let addr = first.local_addr()?;
        let second = first.clone();
        drop(first);
        assert!(
            std::net::UdpSocket::bind(addr).is_err(),
            "the socket closed while a ref to it was still alive"
        );

        drop(second);
        assert!(
            port_freed(addr).await,
            "the socket stayed open after its last ref was dropped"
        );
        Ok(())
    }

    /// A ref can outlive its node, in a connection the application still holds. It must not
    /// keep the node alive, and its socket must stay usable until it goes.
    #[tokio::test]
    async fn a_ref_outliving_its_node_does_not_keep_the_node_alive() -> Result<()> {
        let rpc = node().await?;
        let weak = rpc.downgrade();
        let pool = loopback_pool(&rpc);
        let socket = pool.acquire()?;
        let addr = socket.local_addr()?;

        drop(pool);
        drop(rpc);
        assert!(
            weak.upgrade().is_none(),
            "a socket ref kept its node alive after every other handle was dropped"
        );
        assert!(
            std::net::UdpSocket::bind(addr).is_err(),
            "the socket closed with the node while a ref to it was still alive"
        );

        drop(socket);
        assert!(
            port_freed(addr).await,
            "the socket stayed open after its last ref was dropped"
        );
        Ok(())
    }
}
