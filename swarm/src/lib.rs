//! Hyperswarm - Peer-to-peer networking with topic-based discovery

#![warn(
    redundant_lifetimes,
    non_local_definitions,
    clippy::needless_pass_by_ref_mut,
    clippy::enum_glob_use
)]

use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use dht_rpc::{IdBytes, Peer};
use futures::{Future, Stream, stream::FuturesUnordered};
use hyperdht::{
    Server,
    adht::{Dht, LookupResponse, PeerHandshakeArgs},
};
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

mod config;
mod connection_set;
mod error;
mod peer_discovery;
mod peer_info;
mod queue;
mod retry;

/// The README's examples, compiled as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub use config::SwarmConfig;
pub use connection_set::{
    ConnectionInfo, ConnectionSet, ORPHANED_SERVER_CONNECTION_AFTER, keep_incoming_connection,
};
pub use error::{Error, Result};
pub use peer_discovery::PeerDiscovery;
pub use peer_info::{ConnectionState, PeerInfo, PeerOrigin, Priority, TrustLevel};
pub use queue::{PeerQueue, QueuedPeer};
pub use retry::{RetryEntry, RetryTimer};

// Re-export from dependencies
use dht_rpc::PeriodicJob;
pub use dht_rpc::{DhtConfig, IdBytes as Topic};
pub use hyperdht::{Connection, Keypair, PublicKey, adht::ConnectFuture};

const DEFAULT_AUTO_CONNECT_JOB_INTERVAL: Duration = Duration::from_millis(100);
// TODO when we need more options, turn JoinOpts into a struct and make this enum a field.
#[derive(Debug, Default)]
pub enum JoinOpts {
    Client,
    Server,
    #[default]
    Both,
}

impl JoinOpts {
    pub fn server(&self) -> bool {
        matches!(self, JoinOpts::Server) || matches!(self, JoinOpts::Both)
    }
    pub fn client(&self) -> bool {
        matches!(self, JoinOpts::Client) || matches!(self, JoinOpts::Both)
    }
    pub fn both(&self) -> bool {
        matches!(self, JoinOpts::Both)
    }
}

/// Event emitted when a connection is established
#[derive(Debug)]
pub struct ConnectionEvent {
    /// The established connection
    pub connection: Connection,
    /// Remote peer's public key
    pub remote_public_key: IdBytes,
    // TODO consider turning (client, topics) into an emun like
    // `ConnectionKind { Client { topics: []}, Server };
    /// Whether we initiated (client) or accepted (server)
    pub client: bool,
    /// Topics this peer was discovered on (empty for server connections)
    pub topics: Vec<IdBytes>,
}

/// The main Hyperswarm instance
pub struct Swarm {
    inner: Arc<RwLock<SwarmInner>>,
    /// Receiver for connection events (client connections)
    connection_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<ConnectionEvent>>>,
}

struct SwarmInner {
    dht: Dht,
    keypair: Keypair,
    config: SwarmConfig,
    connections: ConnectionSet,
    peers: HashMap<IdBytes, PeerInfo>,
    discoveries: HashMap<IdBytes, PeerDiscovery>,
    /// Priority queue for connection scheduling
    queue: PeerQueue,
    /// Retry timer for failed connections
    retry_timer: RetryTimer,
    /// Channel sender for connection events
    connection_tx: mpsc::Sender<ConnectionEvent>,
    /// Pending connection futures
    pending_connections: FuturesUnordered<PendingConnection>,
    /// Every task polling this swarm, see [`SwarmPollers`].
    pollers: Arc<SwarmPollers>,
    /// Wakes all of `pollers`. Everything below the swarm is polled with this waker.
    wake_all_pollers: Waker,
    auto_connect_job: PeriodicJob,
    /// The hyperdht server, created lazily on first join with server mode
    server: Option<Server>,
}

/// The wakers of every task that has polled the swarm since it was last woken.
///
/// Several tasks poll one swarm: a driver, a [`ConnectionStream`], a short-lived
/// [`Swarm::flush`]. What the swarm polls, down to the udx socket, keeps one waker each: whichever
/// task polled last. If that task then stops polling the swarm, as `flush()` does when it finishes,
/// later wakes go to it and nothing runs the swarm. So the swarm polls everything with one waker
/// that wakes all of its pollers.
#[derive(Debug, Default)]
struct SwarmPollers {
    wakers: std::sync::Mutex<Vec<Waker>>,
}

impl SwarmPollers {
    fn register(&self, waker: &Waker) {
        let mut wakers = self.wakers.lock().unwrap();
        if !wakers.iter().any(|registered| registered.will_wake(waker)) {
            wakers.push(waker.clone());
        }
    }
}

impl std::task::Wake for SwarmPollers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref()
    }

    /// Wake every poller once. Each registers again when it next polls.
    fn wake_by_ref(self: &Arc<Self>) {
        let wakers = std::mem::take(&mut *self.wakers.lock().unwrap());
        for waker in wakers {
            waker.wake();
        }
    }
}

#[derive(Debug)]
pub enum SwarmEvent {
    AnnounceComplete(Result<IdBytes>),
    LookupComplete(Result<IdBytes>),
}

impl Stream for SwarmInner {
    type Item = Result<SwarmEvent>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.pollers.register(cx.waker());
        let wake_all_pollers = self.wake_all_pollers.clone();
        let cx = &mut Context::from_waker(&wake_all_pollers);

        let _x = Pin::new(&mut self.dht).poll_next(cx);

        self.poll_server(cx);

        if let Poll::Ready(()) = self.auto_connect_job.poll_now(cx) {
            self.auto_connect_job();
        }

        self.poll_discoveries(cx);

        while let Poll::Ready(Some((pk, result))) =
            Pin::new(&mut self.pending_connections).poll_next(cx)
        {
            self.handle_connection_result(pk, result);
        }

        Poll::Pending
    }
}

impl SwarmInner {
    fn name(&self) -> String {
        self.dht.name()
    }
    fn poll_server(&mut self, cx: &mut Context<'_>) {
        let Some(server) = &mut self.server else {
            return;
        };
        let mut incoming = Vec::new();
        while let Poll::Ready(Some(result)) = Pin::new(&mut *server).poll_next(cx) {
            match result {
                Ok(connection) => incoming.push(connection),
                Err(e) => error!(?e, "server connection error"),
            }
        }
        for connection in incoming {
            let remote_public_key = connection
                .get_remote_static()
                .map(IdBytes)
                .unwrap_or_else(|| panic!("Server connection without remote public key"));
            if !self.accept_incoming_connection(remote_public_key, &connection) {
                continue;
            }
            debug!(?remote_public_key, "server connection accepted");
            self.connections.insert(
                remote_public_key,
                ConnectionInfo::connected(false, connection.downgrade()),
            );
            let _ = self.connection_tx.try_send(ConnectionEvent {
                connection,
                client: false,
                remote_public_key,
                topics: vec![],
            });
        }
    }
    /// A peer connected to us while we already have a connection, or an attempt, to it. Decide
    /// which to keep with JS's tie-break ([`keep_incoming_connection`]), which both peers apply
    /// alike, and close the other. Returns whether to keep `incoming`. Our attempt still in flight
    /// is discarded when it completes ([`Self::handle_connection_result`]).
    fn accept_incoming_connection(
        &self,
        remote_public_key: IdBytes,
        incoming: &Connection,
    ) -> bool {
        let Some(existing) = self.connections.get(&remote_public_key) else {
            return true;
        };
        let our_public_key = IdBytes(*self.keypair.public);
        let existing_is_gone = existing.is_closed() || existing.looks_orphaned();
        if !keep_incoming_connection(&our_public_key, &remote_public_key, existing_is_gone) {
            debug!(
                ?remote_public_key,
                "duplicate connection: keeping ours, closing the one the peer opened"
            );
            incoming.destroy();
            return false;
        }
        debug!(
            ?remote_public_key,
            existing_was_ours = existing.client,
            "duplicate connection: keeping the one the peer opened, closing ours"
        );
        if let Some(existing) = existing.connection.as_ref().and_then(|c| c.upgrade()) {
            existing.destroy();
        }
        true
    }

    /// Forget connections that have closed (from either end, or because the application dropped
    /// them), so their peers can be connected to again, and schedule those reconnections.
    fn remove_closed_connections(&mut self) {
        for public_key in self.connections.closed() {
            debug!(?public_key, "connection closed");
            self.connections.remove(&public_key);
            self.schedule_reconnect(public_key);
        }
    }

    /// After a connection to `public_key` failed or closed: back off, then dial it again, if
    /// it is a peer we discovered and still want.
    fn schedule_reconnect(&mut self, public_key: IdBytes) {
        let Some(peer_info) = self.peers.get_mut(&public_key) else {
            return;
        };
        peer_info.disconnected(); // Increments attempts, updates priority

        let should_retry = self.config.auto_retry
            && peer_info.reconnecting
            && !peer_info.trust.is_banned()
            && peer_info.priority != Priority::VeryLow;
        if should_retry {
            peer_info.state = ConnectionState::Waiting;
            let attempts = peer_info.attempts;
            self.retry_timer
                .schedule(RetryEntry::new(public_key, attempts));
        }
    }

    fn maybe_wake(&self) {
        self.wake_all_pollers.wake_by_ref();
    }
    // TODO Doing a clone of these for every poll is bad. Fix when we implement
    // PeerDiscovery sessions.
    //
    // We should have Server emit an  event when relay addresses are updated, then we can handle it
    // and set them in each peer-discovery.
    // Or better yet have a way peer-discovery's announce to get them directly from the Server.
    // Currently we're just proxying them from Server -> Swarm -> PeerDiscovery.
    fn get_relay_addresses(&self) -> Vec<SocketAddr> {
        self.server
            .as_ref()
            .map(|s| s.relay_addresses())
            .unwrap_or_default()
    }
    fn poll_discoveries(&mut self, cx: &mut Context<'_>) {
        let relay_addresses = self.get_relay_addresses();
        let mut events = Vec::new();
        for (topic, discovery) in self.discoveries.iter_mut() {
            discovery.maybe_set_relay_addresses(&relay_addresses);
            while let Poll::Ready(Some(result)) = Pin::new(&mut *discovery).poll_next(cx) {
                events.push((*topic, result));
            }
        }
        for (topic, result) in events {
            match result {
                Ok(Some(response)) => self.handle_lookup_response(topic, response),
                Ok(None) => {}
                Err(e) => error!(?topic, ?e, "discovery error"),
            }
        }
    }
    fn handle_lookup_response(&mut self, topic: IdBytes, response: LookupResponse) {
        // Check if we're still interested in this topic
        // TODO we should abort the lookup here since we aren't interested
        if !self.discoveries.contains_key(&topic) {
            return;
        }

        let own_public_key = IdBytes(*self.keypair.public);
        for peer in response.peers {
            let pk = IdBytes(*peer.public_key);
            // Our own announcement, found by our own lookup. As in JS hyperswarm, skip it.
            if pk == own_public_key {
                continue;
            }
            // Convert relay addresses to SocketAddr
            let relay_addrs: Vec<std::net::SocketAddr> =
                peer.relay_addresses.iter().map(|a| (*a).into()).collect();
            debug!(?pk, ?relay_addrs, "discovered peer");

            let peer_already_connected = self.connections.has(&pk);
            let peer_is_new = !self.peers.contains_key(&pk);

            let peer_info = self
                .peers
                .entry(pk)
                .or_insert_with(|| PeerInfo::new(pk))
                .add_topic(topic)
                .add_relay_addresses(relay_addrs);

            // Enqueue for connection if:
            if self.config.auto_connect     // Auto-connect enabled
                && !peer_already_connected  // Not already connected
                && peer_info.state.is_idle() // Not busy (queued/waiting/connecting)
                // Nor banned
                && !peer_info.trust.is_banned()
            {
                peer_info.state = ConnectionState::Queued;
                let priority = peer_info.priority;
                self.queue.push(QueuedPeer {
                    public_key: pk,
                    priority,
                    queued_at: Instant::now(),
                    shuffle_key: rand::random(),
                });
                if peer_is_new {
                    debug!(?pk, "enqueued new peer for connection");
                }
            }
        }
    }

    fn handle_connection_result(&mut self, pk: IdBytes, result: hyperdht::Result<Connection>) {
        match result {
            Ok(connection) => {
                let topics: Vec<IdBytes> = self
                    .peers
                    .get_mut(&pk)
                    .map(|peer_info| {
                        peer_info.connected();
                        peer_info.topics.iter().copied().collect()
                    })
                    .unwrap_or_default();

                // While we were connecting, the peer connected to us and won the tie-break
                // (`accept_incoming_connection`), replacing our attempt.
                if !self
                    .connections
                    .get(&pk)
                    .is_some_and(|info| info.is_pending_client())
                {
                    debug!(
                        ?pk,
                        "connection succeeded, but the peer's own connection to us won"
                    );
                    connection.destroy();
                    return;
                }
                debug!(?pk, "connection succeeded");
                self.connections
                    .insert(pk, ConnectionInfo::connected(true, connection.downgrade()));
                let _ = self.connection_tx.try_send(ConnectionEvent {
                    connection,
                    client: true,
                    remote_public_key: pk,
                    topics,
                });
            }
            Err(e) => {
                debug!(?pk, ?e, "connection failed");
                if self
                    .connections
                    .get(&pk)
                    .is_some_and(|info| info.is_pending_client())
                {
                    self.connections.remove(&pk);
                }
                self.schedule_reconnect(pk);
            }
        }
    }

    fn auto_connect_job(&mut self) {
        self.remove_closed_connections();
        for entry in self.retry_timer.get_ready() {
            let already_connected = self.connections.has(&entry.public_key);

            let Some(peer_info) = self.peers.get_mut(&entry.public_key) else {
                continue;
            };
            if !peer_info.trust.is_banned() && peer_info.state.is_waiting() && !already_connected {
                peer_info.state = ConnectionState::Queued;
                self.queue.push(QueuedPeer {
                    public_key: entry.public_key,
                    priority: peer_info.priority,
                    queued_at: Instant::now(),
                    shuffle_key: rand::random(),
                });
            }
        }
        self.attempt_connections();
    }
    fn attempt_connections(&mut self) {
        loop {
            // Get next peer to connect (if within limits)
            let (pk, relay_addresses) = {
                // Check limits
                if self.pending_connections.len() >= self.config.max_parallel {
                    break;
                }
                if self.connections.len() >= self.config.max_peers {
                    break;
                }

                // Get next peer from queue
                let Some(queued) = self.queue.pop() else {
                    break; // no more peers
                };

                // Check if already connected before getting mutable peer borrow
                let already_connected = self.connections.has(&queued.public_key);

                // Update peer state
                let peer_info = match self.peers.get_mut(&queued.public_key) {
                    Some(p) => p,
                    None => continue, // Peer was removed
                };

                // Skip if already connected or not queued
                if already_connected || !peer_info.state.is_queued() {
                    peer_info.state = ConnectionState::Idle;
                    continue;
                }

                // Get relay addresses before marking as connecting
                let relay_addresses = peer_info.relay_addresses.clone();

                peer_info.state = ConnectionState::Connecting;

                (queued.public_key, relay_addresses)
            };

            // Registered before it opens, so a connection from the peer meanwhile is a duplicate.
            self.connections
                .insert(pk, ConnectionInfo::pending_client());
            let pub_key = PublicKey::from(pk.0);
            let closest_nodes = (!relay_addresses.is_empty())
                .then(|| relay_addresses.iter().map(Peer::from).collect());
            {
                let future =
                    self.dht
                        .connect_with_keypair(pub_key, closest_nodes, self.keypair.clone());
                self.pending_connections
                    .push(PendingConnection { pk, future });
                self.maybe_wake();
            };
        }
    }
    fn join(&mut self, topic: IdBytes, opts: JoinOpts) {
        if opts.server() && self.server.is_none() {
            self.server = Some(self.dht.listen(self.keypair.clone()));
        }
        let discovery = PeerDiscovery::new(
            topic,
            opts,
            self.dht.clone(),
            self.keypair.clone(),
            self.get_relay_addresses(),
        );
        self.discoveries.insert(topic, discovery);
        self.maybe_wake();
    }
}

impl Swarm {
    pub fn name(&self) -> String {
        self.inner.read().unwrap().name()
    }
    /// Create a new Swarm with the given config
    pub async fn with_config(config: SwarmConfig) -> Result<Self> {
        let keypair = config.keypair.unwrap_or_default();
        let dht = Dht::with_config(config.dht_config).await?;
        let (connection_tx, connection_rx) = mpsc::channel(64);
        let pollers = Arc::new(SwarmPollers::default());
        let wake_all_pollers = Waker::from(pollers.clone());

        let inner = Arc::new(RwLock::new(SwarmInner {
            dht,
            keypair,
            config: SwarmConfig {
                max_parallel: config.max_parallel,
                max_peers: config.max_peers,
                auto_connect: config.auto_connect,
                auto_retry: config.auto_retry,
                dht_config: DhtConfig::default(), // Not used after init
                keypair: None,                    // Kept in `SwarmInner::keypair`
            },
            connections: ConnectionSet::new(),
            peers: HashMap::new(),
            discoveries: HashMap::new(),
            queue: PeerQueue::new(),
            retry_timer: RetryTimer::new(),
            connection_tx,
            pending_connections: Default::default(),
            pollers,
            wake_all_pollers,
            auto_connect_job: PeriodicJob::new(DEFAULT_AUTO_CONNECT_JOB_INTERVAL),
            server: None,
        }));

        let swarm = Self {
            inner: inner.clone(),
            connection_rx: Arc::new(tokio::sync::Mutex::new(connection_rx)),
        };

        Ok(swarm)
    }

    /// Create a new Swarm with the given DHT config (convenience method)
    pub async fn new(dht_config: DhtConfig) -> Result<Self> {
        Self::with_config(SwarmConfig::new(dht_config)).await
    }

    /// Create with default config
    pub async fn default_config() -> Result<Self> {
        Self::with_config(SwarmConfig::default()).await
    }

    /// Get the swarm's public key
    pub fn public_key(&self) -> IdBytes {
        let inner = self.inner.read().unwrap();
        IdBytes(*inner.keypair.public)
    }

    /// Get a clone of the keypair
    pub fn keypair(&self) -> Keypair {
        self.inner.read().unwrap().keypair.clone()
    }

    /// Number of connections
    pub fn connections_count(&self) -> usize {
        self.inner.read().unwrap().connections.len()
    }

    /// Number of known peers
    pub fn peers_count(&self) -> usize {
        self.inner.read().unwrap().peers.len()
    }

    pub fn flush(&self) -> FlushAnnouncesAndLookups {
        FlushAnnouncesAndLookups {
            inner: self.inner.clone(),
        }
    }

    /// Join a topic for peer discovery
    pub fn join(&self, topic: IdBytes, opts: JoinOpts) {
        self.inner.write().unwrap().join(topic, opts);
    }

    /// Leave a topic
    pub fn leave(&self, topic: &IdBytes) {
        let mut inner = self.inner.write().unwrap();
        inner.discoveries.remove(topic);
        // TODO: Unannounce if was server
    }

    /// Check if joined to a topic
    pub fn has_topic(&self, topic: &IdBytes) -> bool {
        self.inner.read().unwrap().discoveries.contains_key(topic)
    }

    /// Get number of active topic discoveries
    pub fn topics_count(&self) -> usize {
        self.inner.read().unwrap().discoveries.len()
    }

    /// Connect to a peer by their public key
    pub fn connect(&self, pub_key: PublicKey) -> impl Future<Output = Result<Connection>> {
        let fut = {
            let inner = self.inner.read().unwrap();
            inner
                .dht
                .connect_with_keypair(pub_key, None, inner.keypair.clone())
        };
        async move { Ok(fut.await?) }
    }

    /// Bootstrap the DHT connection
    pub fn bootstrap(&self) -> dht_rpc::BootstrapFuture {
        self.inner.read().unwrap().dht.bootstrap()
    }

    /// Get the local socket address
    pub fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.inner.read().unwrap().dht.local_addr()?)
    }

    /// Connect to a peer at a specific address (lower level API)
    pub fn peer_handshake(
        &self,
        remote_public_key: PublicKey,
        destination: std::net::SocketAddr,
    ) -> impl Future<Output = Result<Connection>> {
        let phs = {
            let inner = self.inner.read().unwrap();
            inner.dht.peer_handshake(
                PeerHandshakeArgs::new(remote_public_key, destination)
                    .local_keypair(inner.keypair.clone()),
            )
        };
        async move { phs.await.map_err(Into::into) }
    }

    /// Get a stream of connection events (both client & server).
    pub fn connections(&self) -> ConnectionStream {
        ConnectionStream {
            inner: self.inner.clone(),
            rx: self.connection_rx.clone(),
        }
    }
}

impl std::fmt::Debug for Swarm {
    /// Takes the inner read lock, and reports nothing if it is already held, so that
    /// formatting a `Swarm` can never block or deadlock a task that is mid-poll.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("Swarm");
        match self.inner.try_read() {
            Ok(inner) => s
                .field("topics", &inner.discoveries.len())
                .field("connections", &inner.connections.len())
                .field("peers", &inner.peers.len()),
            Err(_) => s.field("locked", &true),
        }
        .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ConnectionStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionStream").finish_non_exhaustive()
    }
}

impl Stream for Swarm {
    type Item = Result<SwarmEvent>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut guard = self.inner.write().unwrap();
        Pin::new(&mut *guard).poll_next(cx)
    }
}

/// Stream that yields connection events (both client and server)
pub struct ConnectionStream {
    inner: Arc<RwLock<SwarmInner>>,
    /// Receiver for connection events (both client and server)
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<ConnectionEvent>>>,
}

impl Stream for ConnectionStream {
    type Item = Result<ConnectionEvent>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        {
            let mut inner = self.inner.write().unwrap();
            _ = Pin::new(&mut *inner).poll_next(cx);
        }

        if let Ok(mut rx) = self.rx.try_lock() {
            match rx.poll_recv(cx) {
                Poll::Ready(Some(event)) => {
                    debug!("[swarm] ConnectionStream yielding connection event");
                    return Poll::Ready(Some(Ok(event)));
                }
                Poll::Ready(None) => {
                    debug!("[swarm] ConnectionStream ended (sender dropped)");
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    let inner = self.inner.read().unwrap();
                    debug!(
                        "[swarm] ConnectionStream pending (no connection yet), queue_len={}, pending_conns={}",
                        inner.queue.len(),
                        inner.pending_connections.len()
                    );
                }
            }
        } else {
            debug!("[swarm] ConnectionStream try_lock failed");
        }

        Poll::Pending
    }
}

impl Clone for Swarm {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            connection_rx: self.connection_rx.clone(),
        }
    }
}

pub struct FlushAnnouncesAndLookups {
    inner: Arc<RwLock<SwarmInner>>,
}

impl Future for FlushAnnouncesAndLookups {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut inner = self.inner.write().unwrap();
        let _ = Stream::poll_next(Pin::new(&mut *inner), cx);
        if inner
            .discoveries
            .values()
            .all(|d| d.is_first_round_complete())
        {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

struct PendingConnection {
    pk: IdBytes,
    future: ConnectFuture,
}

impl Future for PendingConnection {
    type Output = (IdBytes, hyperdht::Result<Connection>);

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.future).poll(cx) {
            Poll::Ready(result) => Poll::Ready((self.pk, result)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use super::*;

    /// A waker that counts how often it is woken.
    #[derive(Default)]
    struct CountingWaker(AtomicUsize);

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, SeqCst);
        }
    }

    /// hrss polls one swarm from a long-lived driver task and from a short-lived `flush()`. The
    /// udx socket keeps a single waker, so when `flush()` polled last and then finished, incoming
    /// datagrams woke only its task and the driver never ran again.
    #[tokio::test]
    async fn a_datagram_wakes_a_poller_that_did_not_poll_last()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut swarm = Swarm::new(DhtConfig::default().empty_bootstrap_nodes()).await?;
        let driver = Arc::new(CountingWaker::default());
        let short_lived_poller = Arc::new(CountingWaker::default());
        for poller in [&driver, &short_lived_poller] {
            let waker = Waker::from(poller.clone());
            let _ = Pin::new(&mut swarm).poll_next(&mut Context::from_waker(&waker));
        }
        let driver_wakes_before_datagram = driver.0.load(SeqCst);

        let sender = std::net::UdpSocket::bind("127.0.0.1:0")?;
        sender.send_to(b"not a dht message", swarm.local_addr()?)?;

        // udx receives on a task of its own, so give it a moment.
        for _ in 0..100 {
            if driver.0.load(SeqCst) > driver_wakes_before_datagram {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the datagram never woke the driver");
    }

    #[tokio::test]
    async fn test_create_swarm() {
        let swarm = Swarm::default_config().await.unwrap();
        assert_eq!(swarm.connections_count(), 0);
    }

    #[tokio::test]
    async fn test_join_leave() {
        let swarm = Swarm::default_config().await.unwrap();
        let topic = IdBytes::random();

        assert!(!swarm.has_topic(&topic));
        assert_eq!(swarm.topics_count(), 0);

        swarm.join(topic, JoinOpts::Both);
        assert!(swarm.has_topic(&topic));
        assert_eq!(swarm.topics_count(), 1);

        swarm.leave(&topic);
        assert!(!swarm.has_topic(&topic));
        assert_eq!(swarm.topics_count(), 0);
    }
}
