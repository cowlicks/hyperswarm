use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs},
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::{
    sync::{
        mpsc,
        oneshot::{self},
    },
    time::Sleep,
};

use compact_encoding::CompactEncoding;
use dht_rpc::{
    BootstrapFuture, CustomCommandRequest, DhtConfig, ExternalCommand, IdBytes, InResponse,
    OutRequestBuilder, Peer, QueryArgs, QueryId, QueryNext, RequestMsgData, Rpc,
    RpcDhtRequestFuture, SocketId, commands::PING, generic_hash,
};
use futures::{Stream, stream::FuturesUnordered};
use hypercore_handshake::{Cipher, snow_keypair_from_secret_and_public};
use tracing::{debug, error, info, instrument, trace, warn};

use crate::{
    DEFAULT_BOOTSTRAP, Error, Keypair, PeerHandshakeResponse, Result, Server,
    cenc::{
        AnnounceRequestValue, Firewall, HandshakeSteps, Holepunch, HolepunchInfo, NoisePayload,
        NoisePayloadBuilder, PeerHandshakePayload, PeerHandshakePayloadBuilder, RelayInfo,
        UdxInfoBuilder,
    },
    client_holepunch::ClientHolepunch,
    commands,
    crypto::PublicKey,
    decode_peer_handshake_response,
    firewall_check::{FirewallCheck, reachable_address},
    lan, namespace,
    nat_sampler::NatSampler,
    next_router::{StreamIdMaker, connection::Connection},
    persistent::{MAX_RECORDS_PER_TOPIC, PeerRecordCache, PeerRouter, RouterEntry},
    puncher::{PunchTiming, Puncher, RandomPunches, Role},
    request_announce_or_unannounce_value,
    secure_payload::{SecurePayload, holepunch_secret},
    server_holepunch::{HolepunchRound, PendingHolepunch},
    socket_pool::{SocketPool, SocketRef},
};

#[derive(Debug)]
pub struct QueryResult {
    pub topic: IdBytes,
    pub responses: Vec<Arc<InResponse>>,
    pub query_id: QueryId,
}

enum TakableResult<T, E> {
    Ok(T),
    Err(Option<E>),
}

impl<T, E> TakableResult<T, E> {
    fn from_result(result: std::result::Result<T, E>) -> Self {
        match result {
            Ok(x) => TakableResult::Ok(x),
            Err(e) => TakableResult::Err(Some(e)),
        }
    }
}

pub struct ConnectFuture {
    dht: Arc<RwLock<DhtInner>>,
    query: TakableResult<FindPeer, Error>,
    pub_key: PublicKey,
    /// Our identity in the handshake. `None` uses a fresh key.
    local_keypair: Option<Keypair>,
    pending_handshake: Option<PeerHandshake>,
    /// Why the latest handshake failed, to report if no peer works out.
    last_handshake_error: Option<Error>,
}

impl Future for ConnectFuture {
    type Output = Result<Connection>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            // If we have a pending handshake, poll it first
            if let Some(ref mut handshake) = self.pending_handshake {
                match Pin::new(handshake).poll(cx) {
                    Poll::Ready(Ok(conn)) => return Poll::Ready(Ok(conn)),
                    Poll::Ready(Err(error)) => {
                        debug!(%error, "connect: a handshake failed, trying the next peer");
                        self.pending_handshake = None;
                        self.last_handshake_error = Some(error);
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }

            let mut query = match &mut self.query {
                TakableResult::Ok(x) => x,
                TakableResult::Err(e) => match e.take() {
                    Some(e) => return Poll::Ready(Err(e)),
                    None => todo!(),
                },
            };

            // Poll the query for more peers
            match Pin::new(&mut query).poll_next(cx) {
                Poll::Ready(Some(Ok(Some(FindPeerResponse { response, .. })))) => {
                    // Try to start a handshake with this peer
                    let mut args =
                        PeerHandshakeArgs::new(self.pub_key.clone(), response.request.to.addr);
                    if let Some(local_keypair) = &self.local_keypair {
                        args = args.local_keypair(local_keypair.clone());
                    }
                    let dht = self.dht.read().unwrap();
                    if let Ok(handshake) = dht.peer_handshake(args) {
                        drop(dht); // Release lock before storing
                        self.pending_handshake = Some(handshake);
                        // Continue loop to poll the new handshake
                    }
                }
                Poll::Ready(Some(Ok(None))) | Poll::Ready(Some(Err(_))) => {
                    // No peer info or error, continue to next
                }
                Poll::Ready(None) => {
                    // Query exhausted, no connection made: say why the last try failed, if
                    // there was one.
                    let error = self
                        .last_handshake_error
                        .take()
                        .unwrap_or(Error::ConnectionFailed);
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub struct Dht {
    inner: Arc<RwLock<DhtInner>>,
    driver: Option<tokio::task::JoinHandle<()>>,
}

impl Dht {
    pub fn id(&self) -> IdBytes {
        self.inner.read().unwrap().rpc.id()
    }
    pub async fn with_config(config: DhtConfig) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(RwLock::new(DhtInner::with_config(config).await?)),
            driver: None,
        })
    }
    pub fn name(&self) -> String {
        self.inner.read().unwrap().name()
    }
    pub fn bootstrap(&self) -> BootstrapFuture {
        self.inner.read().unwrap().bootstrap()
    }
    /// Whether strangers may be unable to reach this node unsolicited. `true` until a check
    /// finds otherwise (one after bootstrapping, then now and again while it stays `true`),
    /// and handshakes say `Open` only once it is `false`. JS's `dht.firewalled`.
    pub fn firewalled(&self) -> bool {
        self.inner.read().unwrap().rpc.is_firewalled()
    }
    /// Punch on `timing` rather than JS's, so a test does not wait out real intervals.
    #[cfg(test)]
    pub(crate) fn set_punch_timing(&self, timing: PunchTiming) {
        let mut inner = self.inner.write().unwrap();
        inner.punch_timing = timing;
        inner.random_punches = RandomPunches::new(timing.random_punch_interval);
    }
    /// The node's random punches, for a test to occupy.
    #[cfg(test)]
    pub(crate) fn random_punches(&self) -> RandomPunches {
        self.inner.read().unwrap().random_punches.clone()
    }
    /// Connect to a peer by their public key.
    ///
    /// The `closest_nodes` parameter provides starting hints for peer discovery, similar to
    /// `relayAddresses` in JavaScript hyperswarm. These are typically DHT nodes that previously
    /// told us about this peer (from a lookup). The query starts from these nodes rather than
    /// DHT bootstrap nodes, making discovery faster.
    ///
    /// ## Differences from JavaScript implementation
    ///
    /// JS hyperswarm calls `dht.connect(publicKey, { relayAddresses })` which passes them as
    /// `closestNodes` to `findPeer` with `onlyClosestNodes: true`. This means JS:
    /// 1. Only queries the provided relay nodes (doesn't fall back to routing table)
    /// 2. Does up to 2 query attempts before giving up
    /// 3. For each responding node, calls `connectThroughNode` to do the handshake
    ///
    /// Rust implementation:
    /// 1. Uses `closest_nodes` as starting nodes for the `find_peer` query
    /// 2. May still fall back to routing table nodes if closest_nodes don't respond
    /// 3. For each responding node, starts a `peer_handshake`
    ///
    /// The JS `onlyClosestNodes` behavior could be added to Rust's `QueryArgs` if needed.
    pub fn connect(&self, pub_key: PublicKey, closest_nodes: Option<Vec<Peer>>) -> ConnectFuture {
        self.inner
            .read()
            .unwrap()
            .connect(pub_key, closest_nodes, None, self.inner.clone())
    }

    /// [`Dht::connect`] with `local_keypair` as our identity in the handshake, so the server
    /// knows us by it (JS: `dht.connect(publicKey, { keyPair })`). Hyperswarm uses its own
    /// keypair, which is what lets both ends of a pair recognise a duplicate connection.
    pub fn connect_with_keypair(
        &self,
        pub_key: PublicKey,
        closest_nodes: Option<Vec<Peer>>,
        local_keypair: Keypair,
    ) -> ConnectFuture {
        self.inner.read().unwrap().connect(
            pub_key,
            closest_nodes,
            Some(local_keypair),
            self.inner.clone(),
        )
    }
    pub fn lookup(&self, target: IdBytes) -> Result<Lookup> {
        self.inner.read().unwrap().lookup(target)
    }
    pub fn find_peer(
        &self,
        pub_key: &PublicKey,
        closest_nodes: Option<Vec<Peer>>,
    ) -> Result<FindPeer> {
        self.inner.read().unwrap().find_peer(pub_key, closest_nodes)
    }
    pub fn announce(
        &self,
        target: IdBytes,
        keypair: Keypair,
        relay_addresses: Vec<SocketAddr>,
    ) -> Announce {
        self.inner
            .read()
            .unwrap()
            .announce(target, keypair, relay_addresses)
    }
    pub fn unannounce(&self, target: IdBytes, keypair: Keypair) -> Unannounce {
        self.inner.read().unwrap().unannounce(target, keypair)
    }
    pub fn ping(&self, peer: Peer) -> RpcDhtRequestFuture {
        self.inner.read().unwrap().ping(peer)
    }
    pub fn request(&self, o: OutRequestBuilder) -> RpcDhtRequestFuture {
        self.inner.read().unwrap().request(o)
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.read().unwrap().local_addr()
    }

    /// Tell this node the address other nodes reach it on, which settles its id.
    ///
    /// Only a node that nobody introduces it to needs this - a bootstrap node has no peer
    /// to learn its own address from. See [`dht_rpc::Rpc::set_address`].
    pub fn set_address(&self, addr: SocketAddrV4) {
        self.inner.read().unwrap().rpc.set_address(addr)
    }
    pub fn peer_handshake(
        &self,
        args: PeerHandshakeArgs,
    ) -> impl Future<Output = Result<Connection>> + use<> {
        let fut = { self.inner.read().unwrap().peer_handshake(args) };
        async move { fut?.await }
    }
    pub fn announce_clear(
        &self,
        target: IdBytes,
        keypair: Keypair,
        relay_addresses: Vec<SocketAddr>,
    ) -> AnnounceClear {
        self.inner
            .read()
            .unwrap()
            .announce_clear(target, keypair, relay_addresses)
    }

    /// Create a [`Server`] that announces on the given keypair and yields a [`Stream`] of
    /// [`Connection`].
    pub fn listen(&self, keypair: Keypair) -> Server {
        let (tx, rx) = mpsc::channel(32);
        self.inner
            .write()
            .unwrap()
            .add_listening_key(keypair.clone(), tx);
        Server::new(rx, keypair, self.inner.clone())
    }

    /// Spawn a background task that drives this DHT's event loop.
    /// The task is automatically aborted when `Dht` is dropped.
    // TODO handle the case where driver already exists
    pub fn drive(&mut self) {
        let inner = self.inner.clone();

        let handle = tokio::spawn(async move {
            use futures::StreamExt;

            // A wrapper to drive  DhtInner
            struct Driver(Arc<RwLock<DhtInner>>);

            impl Stream for Driver {
                type Item = Result<CustomCommandRequest>;

                fn poll_next(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<Option<Self::Item>> {
                    let mut inner = self.0.write().unwrap();
                    Pin::new(&mut *inner).poll_next(cx)
                }
            }

            let mut driver = Driver(inner);
            while driver.next().await.is_some() {}
        });

        self.driver = Some(handle);
    }
}

impl Clone for Dht {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            driver: None,
        }
    }
}

impl Drop for Dht {
    fn drop(&mut self) {
        if let Some(handle) = self.driver.take() {
            handle.abort();
        }
    }
}

impl Stream for Dht {
    type Item = Result<CustomCommandRequest>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut inner = self.inner.write().unwrap();
        Pin::new(&mut *inner).poll_next(cx)
    }
}

/// A connection waiting for its response to be flushed before being emitted
/// How long a handshake's reply is kept, so a resend of the same handshake gets the same reply
/// instead of a second connection. Same as JS's `HANDSHAKE_CLEAR_WAIT`.
const ANSWERED_HANDSHAKE_KEPT_FOR: Duration = Duration::from_secs(10);

/// The reply sent to a handshake, kept for [`ANSWERED_HANDSHAKE_KEPT_FOR`].
#[derive(Debug)]
struct AnsweredHandshake {
    reply_noise: Vec<u8>,
    answered_at: Instant,
}

struct PendingConnection {
    /// Resolves when the response has been flushed
    flushed: oneshot::Receiver<()>,
    /// The connection to be emitted
    connection: Connection,
    /// Channel to send the connection on
    tx: mpsc::Sender<Result<Connection>>,
}

pub struct DhtInner {
    rpc: Rpc,
    id_maker: StreamIdMaker,
    #[expect(unused)]
    default_keypair: Keypair,
    listening_keypairs: HashMap<IdBytes, Listener>,
    /// Connections waiting for their response to be flushed
    pending_connections: Vec<PendingConnection>,
    /// Peer record cache for LOOKUP queries (stores peers by topic)
    peer_records: PeerRecordCache,
    /// Router for self-announcing peers (FIND_PEER queries)
    peer_router: PeerRouter,
    /// Handshakes we answered as a server, keyed by the client's noise bytes. A client resends a
    /// handshake whose reply it didn't get, and JS answers that from a cache (`_connects` in
    /// `server.js`) rather than opening a second connection.
    answered_handshakes: HashMap<Vec<u8>, AnsweredHandshake>,
    /// Sockets for connections to talk from. Every connection rides the main socket for now.
    socket_pool: SocketPool,
    /// Whether to check at all. See [`DhtConfig::check_firewall`]. Whether we are firewalled
    /// lives in [`Rpc::is_firewalled`], since it decides whether the node may settle on an id.
    check_firewall: bool,
    /// Started once the node has bootstrapped and has nodes to ask, and again by
    /// `firewall_recheck` while the node stays firewalled.
    firewall_check: Option<FirewallCheck>,
    /// When a firewalled node checks again, as JS's `_ontick` does once `_stableTicks` runs
    /// out. A first check can fail on lost packets, and a node can move to a better network.
    firewall_recheck: Option<Pin<Box<Sleep>>>,
    /// See [`DhtConfig::firewall_recheck_interval`].
    firewall_recheck_interval: Duration,
    /// See [`DhtConfig::local_connection`].
    local_connection: bool,
    /// The external host when the timer last started a check. JS's `_lastHost`: a node
    /// that is still on the same network does not check again.
    host_at_last_recheck: Option<Ipv4Addr>,
    /// Connections we are punching through to, as a firewalled server, by holepunch id.
    pending_holepunches: HashMap<usize, PendingHolepunch>,
    /// The id the next handshake that offers a holepunch gets.
    next_holepunch_id: usize,
    punch_timing: PunchTiming,
    /// Every random punch this node runs, as client or server.
    random_punches: RandomPunches,
}

/// A key we accept connections on.
struct Listener {
    keypair: Keypair,
    connections: mpsc::Sender<Result<Connection>>,
    /// The relays the key's announcer announced through, each with where it saw us, for a
    /// firewalled server's handshake to offer a client. Kept current by [`Server`].
    relays: Vec<RelayInfo>,
    /// Every relay the announcer has used lately, for telling whether a holepunch round came
    /// through one of ours.
    all_relay_addresses: HashSet<SocketAddr>,
}

impl DhtInner {
    pub async fn with_config(mut config: DhtConfig) -> Result<Self> {
        if config.bootstrap_nodes.is_empty() && config.allow_default_bootstrap {
            for addr_str in DEFAULT_BOOTSTRAP.iter() {
                if let Some(addr) = addr_str.to_socket_addrs()?.last() {
                    config.bootstrap_nodes.push(addr)
                }
            }
        }

        let socket_factory = config.socket_factory.clone();
        let check_firewall = config.check_firewall;
        let firewall_recheck_interval = config.firewall_recheck_interval;
        let local_connection = config.local_connection;
        let rpc = Rpc::with_config(config).await?;
        Ok(Self {
            socket_pool: SocketPool::new(rpc.clone(), socket_factory),
            rpc,
            id_maker: StreamIdMaker::new(),
            default_keypair: Default::default(),
            listening_keypairs: Default::default(),
            pending_connections: Default::default(),
            peer_records: PeerRecordCache::new(),
            peer_router: PeerRouter::new(),
            answered_handshakes: Default::default(),
            check_firewall,
            firewall_check: None,
            firewall_recheck: None,
            firewall_recheck_interval,
            local_connection,
            host_at_last_recheck: None,
            pending_holepunches: Default::default(),
            next_holepunch_id: 0,
            punch_timing: PunchTiming::default(),
            random_punches: RandomPunches::new(PunchTiming::default().random_punch_interval),
        })
    }

    /// What a handshake says about reaching us: `Open` and the address strangers can reach us
    /// at, or `Unknown`, which in a handshake means firewalled. The bound address goes along
    /// too unless it is a wildcard, for a peer on the same LAN. JS's choice of `firewall` and
    /// `addresses4` in `server.js` and `connect.js`, which only ever say those two values.
    fn handshake_firewall_and_addresses(&self) -> Result<(Firewall, Vec<SocketAddrV4>)> {
        let SocketAddr::V4(bound) = self.rpc.local_addr()? else {
            return Err(Error::Ipv6NotSupported);
        };
        let reachable = reachable_address(&self.rpc, self.rpc.is_firewalled());
        let mut addresses: Vec<SocketAddrV4> = reachable.into_iter().collect();
        // Our private addresses, for a peer behind the same NAT (see `lan`), as JS adds
        // `localAddresses` to both sides' `addresses4`.
        let local = if self.local_connection {
            lan::local_addresses(bound)
        } else {
            (!bound.ip().is_unspecified())
                .then_some(bound)
                .into_iter()
                .collect()
        };
        for address in local {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        let firewall = if reachable.is_some() {
            Firewall::Open
        } else {
            Firewall::Unknown
        };
        Ok((firewall, addresses))
    }

    /// Drive the firewall check, if one is running, and take its verdict when it lands. A
    /// firewalled verdict sets the timer for the next check; when that fires, check again.
    fn poll_firewall_check(&mut self, cx: &mut Context<'_>) {
        loop {
            if let Some(check) = self.firewall_check.as_mut() {
                let Poll::Ready(firewalled) = Pin::new(check).poll(cx) else {
                    return;
                };
                self.firewall_check = None;
                if !firewalled {
                    self.rpc.clear_firewalled();
                    return;
                }
                self.schedule_firewall_recheck();
            }
            let Some(timer) = self.firewall_recheck.as_mut() else {
                return;
            };
            if timer.as_mut().poll(cx).is_pending() {
                return;
            }
            self.firewall_recheck = None;
            let host = self.rpc.own_address().map(|address| *address.ip());
            if host.is_some() && host == self.host_at_last_recheck {
                tracing::debug!(
                    ?host,
                    "still on the same network, not checking the firewall again"
                );
                self.schedule_firewall_recheck();
                continue;
            }
            self.host_at_last_recheck = host;
            self.firewall_check = Some(FirewallCheck::new(&self.rpc, &self.socket_pool));
        }
    }

    /// JS waits `STABLE_TICKS` before its first check after bootstrapping, and three times
    /// that (`MORE_STABLE_TICKS`) once it has checked on a timer.
    fn schedule_firewall_recheck(&mut self) {
        let wait = if self.host_at_last_recheck.is_some() {
            3 * self.firewall_recheck_interval
        } else {
            self.firewall_recheck_interval
        };
        self.firewall_recheck = Some(Box::pin(tokio::time::sleep(wait)));
    }
    /// Get underlying [`Rpc`]
    pub(crate) fn get_rpc(&self) -> Rpc {
        self.rpc.clone()
    }

    pub fn name(&self) -> String {
        self.rpc.name()
    }

    fn add_listening_key(&mut self, keypair: Keypair, tx: mpsc::Sender<Result<Connection>>) {
        let target = IdBytes(generic_hash(&*keypair.public));
        self.listening_keypairs.insert(
            target,
            Listener {
                keypair,
                connections: tx,
                relays: Vec::new(),
                all_relay_addresses: HashSet::new(),
            },
        );
    }

    /// Keep a listening key's relays current, from its announcer.
    pub(crate) fn set_listener_relays(
        &mut self,
        target: &IdBytes,
        relays: Vec<RelayInfo>,
        all_relay_addresses: HashSet<SocketAddr>,
    ) {
        if let Some(listener) = self.listening_keypairs.get_mut(target) {
            listener.relays = relays;
            listener.all_relay_addresses = all_relay_addresses;
        }
    }

    /// Drive every pending holepunch, dropping those that have ended.
    fn poll_pending_holepunches(&mut self, cx: &mut Context<'_>) {
        let rpc = self.rpc.clone();
        self.pending_holepunches
            .retain(|id, pending| match pending.poll(cx, &rpc) {
                Poll::Ready(ended) => {
                    debug!(id, ?ended, "pending holepunch ended");
                    false
                }
                Poll::Pending => true,
            });
    }

    #[instrument(skip_all, err)]
    // TODO add a new error enum: FromPeerError and use them here
    pub fn on_request(
        &mut self,
        CustomCommandRequest {
            request,
            peer,
            command: ExternalCommand(command),
            socket,
        }: CustomCommandRequest,
    ) -> Result<()> {
        use crate::commands::values;
        match command {
            values::PEER_HANDSHAKE => self.on_peer_handshake(&request, &peer, socket)?,
            values::PEER_HOLEPUNCH => self.on_peer_holepunch(&request, &peer, socket)?,
            values::FIND_PEER => self.on_find_peer(&request, &peer, socket)?,
            values::LOOKUP => self.on_lookup(&request, &peer, socket)?,
            values::ANNOUNCE => self.on_announce(*request, peer, socket)?,
            values::UNANNOUNCE => self.on_unannounce(&request, &peer, socket)?,
            cmd => warn!("received request with unknown command [{cmd:?}]"),
        }
        Ok(())
    }

    /// Handle ANNOUNCE query - verify signature and store peer record.
    // TODO maybe propogate an error here about bad user data instead of returning Ok(()).
    // Note that using ? in poll_next is valid but it propagates the error.
    #[instrument(skip_all, err)]
    fn on_announce(
        &mut self,
        request: RequestMsgData,
        from_peer: Peer,
        socket: SocketId,
    ) -> Result<()> {
        let RequestMsgData {
            token,
            target,
            value,
            ..
        } = &request;
        let (Some(target), Some(token), Some(value)) = (target, token, value) else {
            return Err(Error::BadMsgFromPeer(format!(
                "Received Announce message with missing field:
target = [{target:?}], token = [{token:?}], value = [{value:?}]",
            )));
        };

        let (ann, _) = AnnounceRequestValue::decode(value).map_err(Error::EncodingErrorFromPeer)?;

        let encoded_peer = ann
            .peer
            .to_encoded_bytes()
            .map_err(Error::EncodingErrorFromPeer)?;

        let our_id = self.rpc.id();
        let signable = crate::crypto::make_signable_announce_or_unannounce(
            IdBytes(*target),
            token,
            &our_id.0,
            &encoded_peer,
            &namespace::ANNOUNCE,
        );
        ann.peer.public_key.verify(&ann.signature, &signable)?;

        let pubkey_hash = generic_hash(&*ann.peer.public_key);
        let is_self_announce = pubkey_hash == *target;
        let target = IdBytes(*target);

        if is_self_announce {
            self.peer_router.set(
                target,
                RouterEntry::new(from_peer.addr, encoded_peer.into()),
            );
            self.peer_records.remove(&target, &ann.peer.public_key);
        } else {
            self.peer_records
                .add(target, *ann.peer.public_key, encoded_peer.into());
        }

        self.rpc
            .respond(&request, None, Some(vec![]), &from_peer, socket)?;
        Ok(())
    }

    /// Handle FIND_PEER query - return a single peer record from the router.
    /// Used when target == hash(publicKey) - for direct peer lookups.
    fn on_find_peer(
        &self,
        request: &RequestMsgData,
        from_peer: &Peer,
        socket: SocketId,
    ) -> Result<()> {
        let Some(target) = request.target else {
            return Err(Error::BadMsgFromPeer(
                "Received FindPeer message without a 'target' field".into(),
            ));
        };
        let target = IdBytes(target);

        let value = self.peer_router.get(&target).map(|e| e.record.clone());

        self.rpc.respond(request, value, None, from_peer, socket)?;
        Ok(())
    }

    /// Handle LOOKUP query - return up to 20 (MAX_RECORDS_PER_TOPIC) peer records for a topic.
    fn on_lookup(
        &self,
        request: &RequestMsgData,
        from_peer: &Peer,
        socket: SocketId,
    ) -> Result<()> {
        let Some(target) = request.target else {
            return Err(Error::BadMsgFromPeer(
                "Received Lookup message without a 'target' field".into(),
            ));
        };
        let target = IdBytes(target);

        let mut encoded_records: Vec<&[u8]> = self
            .peer_records
            .get(&target, MAX_RECORDS_PER_TOPIC)
            .into_iter()
            .map(|r| r.encoded.as_slice())
            .collect();

        if let Some(entry) = self.peer_router.get(&target)
            && encoded_records.len() < MAX_RECORDS_PER_TOPIC
        {
            encoded_records.push(&entry.record);
        }

        let value = if encoded_records.is_empty() {
            None
        } else {
            // TODO: There's something I don't understand here. We should be able to do:
            // let value = PeerRecords.get(..).to_encoded_bytes()?;
            // self.rpc.respond(.., value, ..);
            // But that isn't working. But this does
            let mut peers = Vec::with_capacity(encoded_records.len());
            for encoded in encoded_records {
                let (peer, _) = crate::cenc::Peer::decode(encoded)?;
                peers.push(peer);
            }
            // Bumps from announces are not stored yet, so there is never one to return.
            let reply = crate::cenc::LookupReply { peers, bump: 0 };
            Some(reply.to_encoded_bytes()?.to_vec())
        };

        self.rpc.respond(request, value, None, from_peer, socket)?;
        Ok(())
    }

    /// Handle UNANNOUNCE query - verify signature and remove peer record.
    fn on_unannounce(
        &mut self,
        request: &RequestMsgData,
        from_peer: &Peer,
        socket: SocketId,
    ) -> Result<()> {
        let RequestMsgData {
            token,
            target,
            value,
            ..
        } = request;
        let (Some(target), Some(token), Some(value)) = (target, token, value) else {
            return Err(Error::BadMsgFromPeer(format!(
                "Received UnAnnounce message with missing field:
target = [{target:?}], token = [{token:?}], value = [{value:?}]",
            )));
        };

        let (ann, _) = AnnounceRequestValue::decode(value).map_err(Error::EncodingErrorFromPeer)?;
        let encoded_peer = ann
            .peer
            .to_encoded_bytes()
            .map_err(Error::EncodingErrorFromPeer)?;

        let our_id = self.rpc.id();
        let signable = crate::crypto::make_signable_announce_or_unannounce(
            IdBytes(*target),
            token,
            &our_id.0,
            &encoded_peer,
            &namespace::UNANNOUNCE,
        );
        ann.peer.public_key.verify(&ann.signature, &signable)?;

        let pubkey_hash = generic_hash(&*ann.peer.public_key);
        let is_self_announce = pubkey_hash == *target;
        let target = IdBytes(*target);

        if is_self_announce {
            self.peer_router.delete(&target);
        }
        self.peer_records.remove(&target, &ann.peer.public_key);

        self.rpc
            .respond(request, None, Some(vec![]), from_peer, socket)?;
        Ok(())
    }

    /// Handle a PEER_HANDSHAKE for a key we do not listen on: pass it along toward the server,
    /// or the server's answer back toward the client. A relay makes no connection of its own.
    /// Port of the relay half of `onpeerhandshake` (`js/hyperdht/lib/router.js`).
    ///
    /// A handshake normally takes one relay: the client sends FROM_CLIENT to a node that knows
    /// the server, which forwards it as FROM_RELAY, and the server answers FROM_SERVER back
    /// through that node (`js/hyperdht/docs/handshake.md`). A second relay only comes in when
    /// the FROM_RELAY lands on a node that is not the server: one the client named in
    /// `relay_address`, or whose route for the key points on. That node forwards it as
    /// FROM_SECOND_RELAY, and the server answers through the first relay, which holds the
    /// client's request. JS's own client never sets `relay_address`, so this is rare.
    pub fn on_peer_handshake_as_relay(
        &self,
        request: &RequestMsgData,
        from_peer: &Peer,
        php: PeerHandshakePayload,
        socket: SocketId,
    ) -> Result<()> {
        match php.mode {
            HandshakeSteps::FromClient => {
                self.on_peer_handshake_as_relay_from_client(request, from_peer, php, socket)
            }
            HandshakeSteps::FromRelay => {
                self.on_peer_handshake_as_second_relay(request, from_peer, php, socket);
                Ok(())
            }
            HandshakeSteps::FromServer => {
                self.on_peer_handshake_as_relay_from_server(request, from_peer, php, socket)
            }
            // Only a server is sent these: a second relay's forward, or a reply sent to us as if
            // it were a request. JS drops both without an answer.
            mode @ (HandshakeSteps::FromSecondRelay | HandshakeSteps::Reply) => {
                debug!(?mode, from = %from_peer.addr, "dropped a PEER_HANDSHAKE for a key we do not listen on");
                Ok(())
            }
        }
    }

    /// A handshake another relay forwarded to us, for a server that announced through us: pass
    /// it on as FROM_SECOND_RELAY, naming the first relay so the server answers through it.
    /// Dropped when no server announced through us, as JS drops it.
    fn on_peer_handshake_as_second_relay(
        &self,
        request: &RequestMsgData,
        from_peer: &Peer,
        php: PeerHandshakePayload,
        socket: SocketId,
    ) {
        let Some(server_relay) = request
            .target
            .and_then(|target| self.peer_router.get(&IdBytes(target)))
            .map(|entry| entry.relay)
        else {
            debug!(from = %from_peer.addr, "dropped a FROM_RELAY PEER_HANDSHAKE for a key no server announced through us");
            return;
        };
        let SocketAddr::V4(first_relay) = from_peer.addr else {
            debug!("dropped a FROM_RELAY PEER_HANDSHAKE from an IPv6 address");
            return;
        };
        let forward = match PeerHandshakePayloadBuilder::default()
            .mode(HandshakeSteps::FromSecondRelay)
            .noise(php.noise)
            .peer_address(php.peer_address)
            .relay_address(Some(first_relay))
            .build()
            .map_err(Error::from)
            .and_then(|payload| Ok(payload.to_encoded_bytes()?))
        {
            Ok(forward) => forward,
            Err(error) => {
                debug!(%error, "dropped a FROM_RELAY PEER_HANDSHAKE that could not be re-encoded");
                return;
            }
        };
        // Sent once, as the first relay's forward was.
        self.rpc
            .relay(request, forward.to_vec(), &Peer::from(server_relay), socket);
    }

    /// Handle PeerHandshake with mode = FromClient when we are a relay.
    fn on_peer_handshake_as_relay_from_client(
        &self,
        request: &RequestMsgData,
        from_peer: &Peer,
        php: PeerHandshakePayload,
        socket: SocketId,
    ) -> Result<()> {
        // Prefer explicit relay_address from payload; fall back to peer_router entry.
        let forward_to: SocketAddr = if let Some(addr) = php.relay_address {
            addr.into()
        } else {
            let target = request
                .target
                .ok_or_else(|| Error::PeerHandshakeFailed("FROM_CLIENT missing target".into()))?;
            let Some(entry) = self.peer_router.get(&IdBytes(target)) else {
                // No route known
                // TODO this should respond with closer nodes
                self.rpc.respond(request, None, None, from_peer, socket)?;
                return Ok(());
            };
            // Reply with relay of closer node
            entry.relay
        };

        // TODO this should be cleaned up  when SocketAddr/SocketAddrV4 is handled
        let SocketAddr::V4(client_addr) = from_peer.addr else {
            return Err(Error::Ipv6NotSupported);
        };

        let relay_payload = PeerHandshakePayloadBuilder::default()
            .mode(HandshakeSteps::FromRelay)
            .noise(php.noise)
            .peer_address(Some(client_addr)) // Client's address for server
            .relay_address(None) // Clear relay_address after first hop
            .build()?
            .to_encoded_bytes()?;

        // Forwarded once, as JS does. Tracking it as our own request would resend it every
        // second, and each resend would reach the server as a new handshake.
        self.rpc.relay(
            request,
            relay_payload.to_vec(),
            &Peer::from(forward_to),
            socket,
        );
        Ok(())
    }
    fn on_peer_handshake_as_relay_from_server(
        &self,
        request: &RequestMsgData,
        from_peer: &Peer,
        php: PeerHandshakePayload,
        socket: SocketId,
    ) -> Result<()> {
        let peer_address = php
            .peer_address
            .ok_or_else(|| Error::PeerHandshakeFailed("FROM_SERVER missing peer_address".into()))?;

        let SocketAddr::V4(server_addr) = from_peer.addr else {
            return Err(Error::Ipv6NotSupported);
        };

        let reply_payload = PeerHandshakePayloadBuilder::default()
            .mode(HandshakeSteps::Reply)
            .noise(php.noise)
            .peer_address(Some(server_addr)) // Server's address for client
            .build()?
            .to_encoded_bytes()?;

        self.rpc.respond(
            request,
            Some(reply_payload.into()),
            Some(vec![]),                    // No closer nodes
            &Peer::new(peer_address.into()), // Client's address
            socket,
        )?;

        Ok(())
    }

    /// Handle a PEER_HOLEPUNCH, one hop of a holepunch round between a client and a server
    /// that cannot reach each other yet. Port of `onpeerholepunch`
    /// (`js/hyperdht/lib/router.js:202`).
    ///
    /// Like JS, anything this node cannot act on is dropped without an answer: the sender's
    /// request times out, and a peer cannot make this node fail by sending one.
    fn on_peer_holepunch(
        &mut self,
        request: &RequestMsgData,
        from_peer: &Peer,
        socket: SocketId,
    ) -> Result<()> {
        let Some(value) = &request.value else {
            debug!("dropped a PEER_HOLEPUNCH with no value");
            return Ok(());
        };
        let holepunch = match Holepunch::decode(value) {
            Ok((holepunch, _)) => holepunch,
            Err(error) => {
                debug!(%error, "dropped a PEER_HOLEPUNCH that does not decode");
                return Ok(());
            }
        };
        let SocketAddr::V4(sender_addr) = from_peer.addr else {
            debug!("dropped a PEER_HOLEPUNCH from an IPv6 address");
            return Ok(());
        };
        let target = request.target.map(IdBytes);
        match holepunch.mode {
            HandshakeSteps::FromClient => {
                self.on_peer_holepunch_as_relay_from_client(request, holepunch, sender_addr, socket)
            }
            HandshakeSteps::FromRelay
                if let Some(target) = target
                    && self.listening_keypairs.contains_key(&target) =>
            {
                self.on_peer_holepunch_as_server(request, &holepunch, target, sender_addr);
                Ok(())
            }
            HandshakeSteps::FromServer => {
                self.on_peer_holepunch_as_relay_from_server(request, holepunch, sender_addr, socket)
            }
            // FROM_RELAY for a key we do not listen on, a second relay (holepunch rounds never
            // take one), or a reply sent to us as if it were a request.
            mode => {
                debug!(?mode, from = %sender_addr, "dropped a PEER_HOLEPUNCH we have no part in");
                Ok(())
            }
        }
    }

    /// A client's holepunch round, forwarded by a relay, for a key we listen on. JS's
    /// `_onpeerholepunch` up to the point it has a round to answer; anything it cannot use is
    /// dropped without an answer, as JS drops it.
    fn on_peer_holepunch_as_server(
        &mut self,
        request: &RequestMsgData,
        holepunch: &Holepunch,
        target: IdBytes,
        relay: SocketAddrV4,
    ) {
        let Some(client_address) = holepunch.peer_address else {
            debug!(from = %relay, "dropped a FROM_RELAY PEER_HOLEPUNCH with no client address");
            return;
        };
        let through_our_relay = self
            .listening_keypairs
            .get(&target)
            .is_some_and(|listener| {
                listener
                    .all_relay_addresses
                    .contains(&SocketAddr::V4(relay))
            });
        let Some(pending) = self.pending_holepunches.get_mut(&holepunch.id) else {
            debug!(id = holepunch.id, from = %relay, "dropped a PEER_HOLEPUNCH for no pending holepunch");
            return;
        };
        let Some(remote) = pending.payload().decrypt(&holepunch.payload) else {
            debug!(id = holepunch.id, from = %relay, "dropped a PEER_HOLEPUNCH that did not open");
            return;
        };
        let round = HolepunchRound {
            request: request.clone(),
            relay: SocketAddr::V4(relay),
            client_address,
            remote,
            through_our_relay,
        };
        if let Some(ended) = pending.on_round(round, &self.rpc) {
            debug!(id = holepunch.id, ?ended, "pending holepunch ended");
            self.pending_holepunches.remove(&holepunch.id);
        }
    }

    /// A client's holepunch round, which we pass on to the server as FROM_RELAY, telling it
    /// where we saw the client.
    fn on_peer_holepunch_as_relay_from_client(
        &self,
        request: &RequestMsgData,
        holepunch: Holepunch,
        client_addr: SocketAddrV4,
        socket: SocketId,
    ) -> Result<()> {
        // The server's address if the client named one, otherwise the relay it announced
        // through.
        let forward_to = match (holepunch.peer_address, request.target) {
            (Some(server_addr), _) => SocketAddr::V4(server_addr),
            (None, Some(target)) => match self.peer_router.get(&IdBytes(target)) {
                Some(entry) => entry.relay,
                None => {
                    debug!(from = %client_addr, "dropped a PEER_HOLEPUNCH for a key we know no route to");
                    return Ok(());
                }
            },
            (None, None) => {
                debug!(from = %client_addr, "dropped a PEER_HOLEPUNCH with no target");
                return Ok(());
            }
        };
        let forwarded = Holepunch {
            mode: HandshakeSteps::FromRelay,
            peer_address: Some(client_addr),
            ..holepunch
        }
        .to_encoded_bytes()?;
        // Forwarded once and not tracked, as the handshake is: the server's answer comes back
        // as a FROM_SERVER request carrying the client's tid.
        self.rpc
            .relay(request, forwarded.to_vec(), &Peer::from(forward_to), socket);
        Ok(())
    }

    /// The server's answer to a holepunch round, which we hand to the client as the reply to
    /// its original request, telling it where we saw the server.
    fn on_peer_holepunch_as_relay_from_server(
        &self,
        request: &RequestMsgData,
        holepunch: Holepunch,
        server_addr: SocketAddrV4,
        socket: SocketId,
    ) -> Result<()> {
        let Some(client_addr) = holepunch.peer_address else {
            debug!(from = %server_addr, "dropped a FROM_SERVER PEER_HOLEPUNCH with no client address");
            return Ok(());
        };
        let reply = Holepunch {
            mode: HandshakeSteps::Reply,
            peer_address: Some(server_addr),
            ..holepunch
        }
        .to_encoded_bytes()?;
        self.rpc.respond(
            request,
            Some(reply.to_vec()),
            Some(vec![]), // not part of a query walk
            &Peer::new(SocketAddr::V4(client_addr)),
            socket,
        )?;
        Ok(())
    }

    pub fn on_peer_handshake(
        &mut self,
        request: &RequestMsgData,
        from_peer: &Peer,
        socket: SocketId,
    ) -> Result<()> {
        let Some(target) = request.target else {
            return Err(Error::PeerHandshakeFailed("missing target".into()));
        };
        let Some(value) = &request.value else {
            return Err(Error::PeerHandshakeFailed("missing value".into()));
        };

        let (php, rest) = PeerHandshakePayload::decode(value)?;
        debug_assert!(rest.is_empty());

        let Some(listener) = self.listening_keypairs.get(&IdBytes(target)) else {
            info!("Relay RX PEER_HANDSHAKE mode = {:?}", php.mode);
            return self.on_peer_handshake_as_relay(request, from_peer, php, socket);
        };
        info!("Server RX PEER_HANDSHAKE mode = {:?}", php.mode);
        // A second relay's forward is answered through the first relay, so one that names none
        // cannot be answered at all. JS drops it.
        if php.mode == HandshakeSteps::FromSecondRelay && php.relay_address.is_none() {
            debug!(from = %from_peer.addr, "dropped a FROM_SECOND_RELAY PEER_HANDSHAKE naming no relay to answer through");
            return Ok(());
        }
        let keypair = listener.keypair.clone();
        let tx = listener.connections.clone();
        let relays = listener.relays.clone();

        self.answered_handshakes
            .retain(|_, answered| answered.answered_at.elapsed() < ANSWERED_HANDSHAKE_KEPT_FOR);
        if let Some(answered) = self.answered_handshakes.get(&php.noise) {
            debug!(mode = ?php.mode, "PEER_HANDSHAKE resent, replying again without a new connection");
            let reply_noise = answered.reply_noise.clone();
            self.send_handshake_reply(request, from_peer, &php, reply_noise, socket)?;
            return Ok(());
        }

        // Create our UDX stream
        let udx_local_id = self.id_maker.new_id();

        // Build our NoisePayload with our UDX info for the response
        let (firewall, addresses) = self.handshake_firewall_and_addresses()?;
        // A firewalled server offers to punch, as JS's does whenever it has no reachable
        // address (`server.js`, `holepunch: ourRemoteAddr ? null : { id, relays }`).
        let holepunch_id = (firewall != Firewall::Open).then(|| {
            let id = self.next_holepunch_id;
            self.next_holepunch_id = self.next_holepunch_id.wrapping_add(1);
            id
        });
        let server_np = NoisePayloadBuilder::default()
            .firewall(firewall)
            .holepunch(holepunch_id.map(|id| HolepunchInfo { id, relays }))
            .addresses4(Some(addresses))
            .udx(Some(
                UdxInfoBuilder::default()
                    .reusable_socket(false)
                    .id(udx_local_id as usize)
                    .build()?,
            ))
            .build()?
            .to_encoded_bytes()?;

        let (secret, public) = keypair.to_snow_secret_and_public_parts();
        let snow_keypair = snow_keypair_from_secret_and_public(secret, public);
        // Create responder cipher with same prologue as initiator
        let mut hs = Cipher::resp_from_private_with_prologue(
            None,
            &snow_keypair,
            &namespace::PEER_HANDSHAKE,
        )?;

        hs.queue_msg(server_np.to_vec());

        // Receive client's noise message
        hs.receive_next(php.noise.clone());

        // Decrypt the client's payload to get their UDX info
        let Some(hypercore_handshake::CipherEvent::HandshakePayload(payload_bytes)) =
            hs.next_decrypted_message()?
        else {
            return Err(Error::PeerHandshakeFailed(
                "expected handshake payload".into(),
            ));
        };
        let (remote_payload, _rest) = NoisePayload::decode(&payload_bytes)?;
        debug_assert!(_rest.is_empty());

        // Set our payload and get the response noise
        let Some(noise) = hs.get_next_sendable_message()? else {
            return Err(Error::PeerHandshakeFailed(
                "failed to generate response noise".into(),
            ));
        };

        let udx_remote_id = remote_payload
            .udx
            .as_ref()
            .ok_or_else(|| Error::PeerHandshakeFailed("client missing udx info".into()))?
            .id as u32;

        let destination = match php.mode {
            HandshakeSteps::FromClient => from_peer.addr,
            HandshakeSteps::FromRelay | HandshakeSteps::FromSecondRelay => php
                .peer_address
                .ok_or_else(|| {
                    Error::PeerHandshakeFailed(format!("{:?} missing peer_address", php.mode))
                })?
                .into(),
            other => {
                return Err(Error::PeerHandshakeFailed(format!(
                    "a server can't answer a handshake in mode {other:?}"
                )));
            }
        };
        // Punch unless the client can be reached as it is, or reached us without a relay. JS's
        // `if (remotePayload.firewall === FIREWALL.OPEN || direct)` in `server.js`. A client
        // that dials us instead, say because we had no relays to offer, still gets through:
        // the connection waits half-open in a table the main socket shares.
        if let Some(id) = holepunch_id
            && remote_payload.firewall != Firewall::Open
            && matches!(
                php.mode,
                HandshakeSteps::FromRelay | HandshakeSteps::FromSecondRelay
            )
        {
            debug!(id, from = %from_peer.addr, udx_local_id, udx_remote_id, "server: holepunching for PEER_HANDSHAKE");
            let pending = self.new_pending_holepunch(
                id,
                hs,
                udx_local_id,
                udx_remote_id,
                tx,
                remote_payload.firewall,
            )?;
            self.pending_holepunches.insert(id, pending);
            self.send_handshake_reply(request, from_peer, &php, noise.clone(), socket)?;
            self.answered_handshakes.insert(
                php.noise,
                AnsweredHandshake {
                    reply_noise: noise,
                    answered_at: Instant::now(),
                },
            );
            return Ok(());
        }
        debug!(
            mode = ?php.mode,
            from = %from_peer.addr,
            %destination,
            udx_local_id,
            udx_remote_id,
            tid = request.tid,
            "server: new connection for PEER_HANDSHAKE"
        );
        let connection = self.new_connection(destination, hs, udx_local_id, udx_remote_id)?;
        let flushed = self.send_handshake_reply(request, from_peer, &php, noise.clone(), socket)?;
        // Handed to the listener once the reply has been sent.
        self.pending_connections.push(PendingConnection {
            flushed,
            connection,
            tx,
        });
        self.answered_handshakes.insert(
            php.noise,
            AnsweredHandshake {
                reply_noise: noise,
                answered_at: Instant::now(),
            },
        );
        Ok(())
    }

    /// Send a server's handshake reply back the way the handshake came: straight to the client,
    /// or through the relay the client reached first, which answers the client. Resolves once
    /// it has been sent.
    fn send_handshake_reply(
        &self,
        request: &RequestMsgData,
        from_peer: &Peer,
        php: &PeerHandshakePayload,
        reply_noise: Vec<u8>,
        socket: SocketId,
    ) -> Result<oneshot::Receiver<()>> {
        match php.mode {
            HandshakeSteps::FromClient => {
                let reply = PeerHandshakePayloadBuilder::default()
                    .mode(HandshakeSteps::Reply)
                    .noise(reply_noise)
                    .build()?
                    .to_encoded_bytes()?;
                Ok(self.rpc.respond(
                    request,
                    Some(reply.into()),
                    Some(vec![]),
                    &Peer::new(from_peer.addr),
                    socket,
                )?)
            }
            HandshakeSteps::FromRelay => {
                let reply = PeerHandshakePayloadBuilder::default()
                    .mode(HandshakeSteps::FromServer)
                    .peer_address(php.peer_address)
                    .noise(reply_noise)
                    .build()?
                    .to_encoded_bytes()?;
                Ok(self.rpc.relay(request, reply.to_vec(), from_peer, socket))
            }
            HandshakeSteps::FromSecondRelay => {
                let first_relay = php.relay_address.ok_or_else(|| {
                    Error::PeerHandshakeFailed("FROM_SECOND_RELAY missing relay_address".into())
                })?;
                let reply = PeerHandshakePayloadBuilder::default()
                    .mode(HandshakeSteps::FromServer)
                    .peer_address(php.peer_address)
                    .noise(reply_noise)
                    .build()?
                    .to_encoded_bytes()?;
                Ok(self.rpc.relay(
                    request,
                    reply.to_vec(),
                    &Peer::from(SocketAddr::V4(first_relay)),
                    socket,
                ))
            }
            other => Err(Error::PeerHandshakeFailed(format!(
                "a server can't answer a handshake in mode {other:?}"
            ))),
        }
    }

    /// A connection waiting half-open on a socket of its own for the client to punch through,
    /// with what it needs to answer the client's holepunch rounds.
    fn new_pending_holepunch(
        &self,
        id: usize,
        cipher: Cipher,
        udx_local_id: u32,
        udx_remote_id: u32,
        listener: mpsc::Sender<Result<Connection>>,
        remote_firewall: Firewall,
    ) -> Result<PendingHolepunch> {
        let socket = self.socket_pool.acquire()?;
        let connection = Connection::new_with_rpc(cipher, udx_local_id, &socket, self.rpc.clone())?;
        let handshake_hash = connection.handshake_hash().ok_or_else(|| {
            Error::PeerHandshakeFailed("the handshake is not complete after the reply".into())
        })?;
        Ok(PendingHolepunch::new(
            id,
            connection,
            udx_remote_id,
            listener,
            Puncher::new(socket.clone(), Role::Responder, self.punch_timing),
            self.socket_pool.clone(),
            self.random_punches.clone(),
            NatSampler::new(self.rpc.clone(), socket, true),
            SecurePayload::new(holepunch_secret(&handshake_hash)),
            remote_firewall,
        ))
    }

    fn new_connection(
        &self,
        destination: SocketAddr,
        cipher: Cipher,
        udx_local_id: u32,
        udx_remote_id: u32,
    ) -> Result<Connection> {
        let connection = Connection::new_with_rpc(
            cipher,
            udx_local_id,
            &self.socket_pool.main(),
            self.rpc.clone(),
        )?;
        connection.connect(destination, udx_remote_id)?;
        Ok(connection)
    }
    pub fn bootstrap(&self) -> BootstrapFuture {
        self.rpc.bootstrap()
    }

    pub fn connect(
        &self,
        pub_key: PublicKey,
        closest_nodes: Option<Vec<Peer>>,
        local_keypair: Option<Keypair>,
        dht: Arc<RwLock<DhtInner>>,
    ) -> ConnectFuture {
        ConnectFuture {
            dht,
            query: TakableResult::from_result(self.find_peer(&pub_key, closest_nodes)),
            pub_key,
            local_keypair,
            pending_handshake: None,
            last_handshake_error: None,
        }
    }

    pub fn lookup(&self, target: IdBytes) -> Result<Lookup> {
        let query = self.rpc.query(QueryArgs::new(commands::LOOKUP, target));
        Ok(Lookup {
            query,
            topic: target,
            collected_responses: Vec::new(),
        })
    }

    pub fn find_peer(
        &self,
        pub_key: &PublicKey,
        closest_nodes: Option<Vec<Peer>>,
    ) -> Result<FindPeer> {
        let target = IdBytes(generic_hash(&**pub_key));
        let mut args = QueryArgs::new(commands::FIND_PEER, target);
        if let Some(nodes) = closest_nodes {
            args = args.closest_nodes(nodes);
        }
        let query = self.rpc.query(args);
        Ok(FindPeer {
            query,
            topic: target,
            collected_responses: Vec::new(),
        })
    }

    // TODO  return something more useful, maybe indicate if commits failed, etc
    pub fn announce(
        &self,
        target: IdBytes,
        keypair: Keypair,
        relay_addresses: Vec<SocketAddr>,
    ) -> Announce {
        let query = self.rpc.query(QueryArgs::new(commands::LOOKUP, target));
        Announce {
            rpc: self.rpc.clone(),
            query,
            target,
            keypair,
            relay_addresses,
            pending_requests: Default::default(),
            query_done: false.into(),
        }
    }
    pub fn unannounce(&self, target: IdBytes, keypair: Keypair) -> Unannounce {
        let query = self.rpc.query(QueryArgs::new(commands::LOOKUP, target));
        Unannounce {
            rpc: self.rpc.clone(),
            query,
            target,
            keypair,
            query_done: false.into(),
            pending_requests: Default::default(),
        }
    }

    pub fn ping(&self, peer: Peer) -> RpcDhtRequestFuture {
        self.rpc
            .request_from_builder(OutRequestBuilder::new(peer, PING))
    }
    pub fn request(&self, o: OutRequestBuilder) -> RpcDhtRequestFuture {
        self.rpc.request_from_builder(o)
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.rpc.local_addr()?)
    }

    pub fn peer_handshake(
        &self,
        PeerHandshakeArgs {
            remote_public_key,
            relay_address,
            destination,
            local_keypair,
        }: PeerHandshakeArgs,
    ) -> Result<PeerHandshake> {
        // `Open` only if strangers can reach us; told `Unknown`, a server punches to us.
        let (firewall, addresses) = self.handshake_firewall_and_addresses()?;
        let lan_addresses = if self.local_connection {
            addresses
                .iter()
                .filter(|address| lan::is_private(address.ip()))
                .copied()
                .collect()
        } else {
            Vec::new()
        };

        let relay_address = relay_address
            .map(|x| match x {
                SocketAddr::V4(o) => Ok(o),
                SocketAddr::V6(_) => Err(Error::Ipv6NotSupported),
            })
            .transpose()?;

        let mut hs = match &local_keypair {
            Some(local_keypair) => {
                let (secret, public) = local_keypair.to_snow_secret_and_public_parts();
                Cipher::new_dht_init_from_private(
                    None,
                    &snow_keypair_from_secret_and_public(secret, public),
                    &remote_public_key,
                    &crate::namespace::PEER_HANDSHAKE,
                )?
            }
            None => {
                Cipher::new_dht_init(None, &remote_public_key, &crate::namespace::PEER_HANDSHAKE)?
            }
        };
        let udx_local_id = self.id_maker.new_id();
        let np = NoisePayloadBuilder::default()
            .firewall(firewall)
            .addresses4(Some(addresses))
            .udx(Some(
                UdxInfoBuilder::default()
                    .reusable_socket(false)
                    .id(udx_local_id as usize)
                    .build()?,
            ))
            .build()?
            .to_encoded_bytes()?;
        hs.handshake_start(&np)?;
        let noise = hs
            .get_next_sendable_message()?
            .expect("we just set payload above. See `.handshake_start(np)`");

        let peer_handshake_payload = PeerHandshakePayloadBuilder::default()
            .noise(noise)
            .mode(crate::cenc::HandshakeSteps::FromClient)
            .relay_address(relay_address)
            .build()?
            .to_encoded_bytes()?;

        let connection = Connection::new(hs, udx_local_id, &self.socket_pool.main())?;

        let o = OutRequestBuilder::new(Peer::new(destination), commands::PEER_HANDSHAKE)
            .value(peer_handshake_payload.into())
            .target(generic_hash(&*remote_public_key).into());

        Ok(PeerHandshake {
            state: HandshakeState::AwaitingReply(self.request(o)),
            connection,
            rpc: self.rpc.clone(),
            socket_pool: self.socket_pool.clone(),
            target: IdBytes(generic_hash(&*remote_public_key)),
            firewalled: self.rpc.is_firewalled(),
            reachable: firewall == Firewall::Open,
            lan_addresses,
            punch_timing: self.punch_timing,
            random_punches: self.random_punches.clone(),
        })
    }

    pub fn announce_clear(
        &self,
        target: IdBytes,
        keypair: Keypair,
        relay_addresses: Vec<SocketAddr>,
    ) -> AnnounceClear {
        let query = self.rpc.query(QueryArgs::new(commands::LOOKUP, target));
        AnnounceClear {
            rpc: self.rpc.clone(),
            query,
            target,
            keypair,
            pending_requests: Default::default(),
            relay_addresses,
            query_done: false.into(),
            commits_done: false.into(),
        }
    }
}

impl Stream for DhtInner {
    type Item = Result<CustomCommandRequest>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Poll pending connections - send them once their response is flushed
        self.pending_connections.retain_mut(|pending| {
            match Pin::new(&mut pending.flushed).poll(cx) {
                Poll::Ready(_) => {
                    let _ = pending.tx.try_send(Ok(pending.connection.clone()));
                    false
                }
                Poll::Pending => true,
            }
        });

        // Handle every event the rpc layer has ready. Returning after one would strand the rest:
        // nothing wakes us for events that are already queued, only for new ones.
        loop {
            let event = match Stream::poll_next(Pin::new(&mut self.rpc), cx) {
                Poll::Ready(Some(event)) => event,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => {
                    self.poll_firewall_check(cx);
                    self.poll_pending_holepunches(cx);
                    return Poll::Pending;
                }
            };
            match event {
                dht_rpc::RpcEvent::CustomRequest(request) => self.on_request(request)?,
                // JS checks as part of bootstrapping, once it has nodes to ask. Settling on an
                // id bootstraps again, by which time there is nothing left to check.
                dht_rpc::RpcEvent::Bootstrapped(_) => {
                    if self.check_firewall
                        && self.rpc.is_firewalled()
                        && self.firewall_check.is_none()
                        && self.firewall_recheck.is_none()
                    {
                        self.firewall_check =
                            Some(FirewallCheck::new(&self.rpc, &self.socket_pool));
                    }
                }
                dht_rpc::RpcEvent::ResponseResult(_)
                | dht_rpc::RpcEvent::RoutingUpdated { .. }
                | dht_rpc::RpcEvent::QueryResult(_)
                | dht_rpc::RpcEvent::QueryResponse(_) => {}
            }
        }
    }
}

#[derive(Debug)]
pub struct PeerHandshakeArgs {
    remote_public_key: PublicKey,
    relay_address: Option<SocketAddr>,
    destination: SocketAddr,
    /// Our identity in the handshake. `None` uses a fresh key.
    local_keypair: Option<Keypair>,
}

impl PeerHandshakeArgs {
    pub fn new(remote_public_key: PublicKey, destination: SocketAddr) -> Self {
        Self {
            remote_public_key,
            relay_address: None,
            destination,
            local_keypair: None,
        }
    }

    /// Handshake as `local_keypair`, so the server knows us by its public key.
    pub fn local_keypair(mut self, local_keypair: Keypair) -> Self {
        self.local_keypair = Some(local_keypair);
        self
    }

    pub fn relay_address(mut self, relay_address: SocketAddr) -> Self {
        self.relay_address = Some(relay_address);
        self
    }
}

pub struct PeerHandshake {
    state: HandshakeState,
    connection: Connection,
    /// For punching, should the server's reply call for it.
    rpc: Rpc,
    socket_pool: SocketPool,
    target: IdBytes,
    firewalled: bool,
    /// Whether our handshake told the server we are `Open`.
    reachable: bool,
    /// Our private addresses, to find the server's on our subnet; empty without
    /// [`DhtConfig::local_connection`].
    lan_addresses: Vec<SocketAddrV4>,
    punch_timing: PunchTiming,
    random_punches: RandomPunches,
}

impl std::fmt::Debug for PeerHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match self.state {
            HandshakeState::AwaitingReply(_) => "awaiting reply",
            HandshakeState::PingingLanAddress { .. } => "pinging the server's private address",
            HandshakeState::Punching { .. } => "punching",
        };
        f.debug_struct("PeerHandshake")
            .field("state", &state)
            .field("connection", &self.connection)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// The client's holepunch rounds, resolving to the socket to connect on and where to.
/// `Sync` because hyperswarm keeps the connect future behind a lock.
type PunchFuture = Pin<Box<dyn Future<Output = Result<(SocketRef, SocketAddr)>> + Send + Sync>>;

enum HandshakeState {
    AwaitingReply(RpcDhtRequestFuture),
    /// The server is behind our NAT: checking we can reach its private address before
    /// connecting there (see `lan`).
    PingingLanAddress {
        ping: RpcDhtRequestFuture,
        server_address: SocketAddrV4,
        udx_remote_id: u32,
    },
    /// The server's reply said to punch.
    Punching {
        punch: PunchFuture,
        udx_remote_id: u32,
        /// The socket the rounds started on. The punch may end on a birthday socket instead.
        puncher_socket: SocketRef,
    },
}

impl PeerHandshake {
    /// The server's private address to connect to, if it is behind our NAT: our handshake went
    /// through a relay that saw us at the server's public host, and the server offered private
    /// addresses. The one on our subnet, else its first, as JS's `matchAddress(...) ||
    /// serverAddresses[0]`.
    fn server_lan_address(
        &self,
        reply: &PeerHandshakeResponse,
        server_payload: &NoisePayload,
    ) -> Option<SocketAddrV4> {
        if self.lan_addresses.is_empty()
            || !reply.relayed
            || reply.client_address.ip() != reply.server_address.ip()
        {
            return None;
        }
        let server_private_addresses: Vec<SocketAddrV4> = server_payload
            .addresses4
            .iter()
            .flatten()
            .filter(|address| lan::is_private(address.ip()))
            .copied()
            .collect();
        let first = *server_private_addresses.first()?;
        Some(lan::match_address(&self.lan_addresses, &server_private_addresses).unwrap_or(first))
    }
}

impl Future for PeerHandshake {
    type Output = Result<Connection>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Borrowed field by field: through the `Pin`, `self.state` would borrow all of it.
        let this = &mut *self;
        let resp = match &mut this.state {
            HandshakeState::AwaitingReply(request) => match Pin::new(request).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(resp)) => resp,
            },
            HandshakeState::PingingLanAddress {
                ping,
                server_address,
                udx_remote_id,
            } => {
                return match Pin::new(ping).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    // JS gives up here too (`HOLEPUNCH_ABORTED`) rather than trying to punch.
                    Poll::Ready(Err(error)) => Poll::Ready(Err(Error::HolepunchFailed(format!(
                        "HOLEPUNCH_ABORTED: the server's private address {server_address} did not answer: {error}"
                    )))),
                    Poll::Ready(Ok(_)) => {
                        debug!(%server_address, "client: the server's private address answered, connecting");
                        this.connection
                            .connect((*server_address).into(), *udx_remote_id)?;
                        Poll::Ready(Ok(this.connection.clone()))
                    }
                };
            }
            HandshakeState::Punching {
                punch,
                udx_remote_id,
                puncher_socket,
            } => {
                let udx_remote_id = *udx_remote_id;
                let puncher_socket = puncher_socket.clone();
                // The server may reach us before any punch does, say by dialling us directly;
                // connect to it then, as JS's client does through its stream's `firewall` hook.
                if let Poll::Ready(Ok(first)) = this.connection.poll_first_packet(cx) {
                    let main = this.socket_pool.main();
                    let socket = [puncher_socket, main]
                        .into_iter()
                        .find(|socket| socket.socket().id() == first.arrived_on);
                    match socket {
                        Some(socket) => {
                            debug!(server = %first.from, "client: the server reached us first, connecting");
                            this.connection
                                .connect_on(&socket, first.from, udx_remote_id)?;
                            return Poll::Ready(Ok(this.connection.clone()));
                        }
                        // Only a birthday socket, out of sight inside the rounds. A server
                        // waits for us to speak first, so leave it to the punch.
                        None => {
                            warn!(server = %first.from, "client: the server reached us on a birthday socket first; waiting for the punch")
                        }
                    }
                }
                let (socket, punched) = match punch.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(outcome) => outcome?,
                };
                this.connection
                    .connect_on(&socket, punched, udx_remote_id)?;
                return Poll::Ready(Ok(this.connection.clone()));
            }
        };

        // The reply is the server's to write, so anything wrong with it fails this handshake,
        // and `ConnectFuture` moves on to the next peer, rather than taking the node down.
        let phs = decode_peer_handshake_response(&resp)?;
        let payload = match self.connection.receive_next(phs.noise.clone())? {
            hypercore_handshake::CipherEvent::HandshakePayload(payload) => payload,
            hypercore_handshake::CipherEvent::Message(_) => {
                return Poll::Ready(Err(Error::BadMsgFromPeer(
                    "the server's handshake reply carried a message, not a handshake payload"
                        .into(),
                )));
            }
            hypercore_handshake::CipherEvent::ErrStuff(error) => {
                return Poll::Ready(Err(Error::BadMsgFromPeer(format!(
                    "could not read the server's handshake reply: {error}"
                ))));
            }
        };
        let (np, rest) = NoisePayload::decode(&payload)?;
        debug_assert!(rest.is_empty());
        let Some(udx) = np.udx.as_ref() else {
            return Poll::Ready(Err(Error::BadMsgFromPeer(
                "the server's handshake reply has no UDX stream to connect to".into(),
            )));
        };
        let udx_remote_id = udx.id as u32;
        // A server behind our NAT, which our handshake reached through a relay: connect over its
        // private address instead of punching to our shared public one. JS's LAN shortcut in
        // `holepunch()` (`connect.js`), after the cases where one side is `Open`.
        if !self.reachable
            && np.firewall != Firewall::Open
            && let Some(server_address) = self.server_lan_address(&phs, &np)
        {
            debug!(%server_address, client_address = %phs.client_address, "client: the server is behind our NAT, pinging its private address");
            let ping = self.rpc.request_from_builder(OutRequestBuilder::new(
                Peer::new(server_address.into()),
                PING,
            ));
            self.state = HandshakeState::PingingLanAddress {
                ping,
                server_address,
                udx_remote_id,
            };
            return self.poll(cx);
        }
        // Punch to a server that is not reachable as it is and offers relays to punch through,
        // when we are not reachable either. JS's `holepunch()` in `connect.js`. Dial anything
        // else: JS's open client instead waits for the server to dial it, and JS gives up on a
        // server it cannot reach or punch to (`CANNOT_HOLEPUNCH`); dialling covers both.
        if !self.reachable
            && np.firewall != Firewall::Open
            && let Some(info) = np.holepunch.clone().filter(|info| !info.relays.is_empty())
            && let SocketAddr::V4(client_relay) = resp.peer.addr
        {
            debug!(server_address = %phs.server_address, %client_relay, id = info.id, "client: PEER_HANDSHAKE answered, punching");
            // The connection stays half-open where it is; the puncher's socket shares its
            // stream table, so it can connect there.
            let socket = self.socket_pool.acquire()?;
            let handshake_hash = self.connection.handshake_hash().ok_or_else(|| {
                Error::PeerHandshakeFailed("the handshake is not complete after the reply".into())
            })?;
            let rounds = ClientHolepunch {
                rpc: self.rpc.clone(),
                socket: socket.clone(),
                payload: SecurePayload::new(holepunch_secret(&handshake_hash)),
                info,
                target: self.target,
                server_address: phs.server_address,
                client_relay,
                firewalled: self.firewalled,
                timing: self.punch_timing,
                pool: self.socket_pool.clone(),
                random_punches: self.random_punches.clone(),
            };
            self.state = HandshakeState::Punching {
                punch: Box::pin(rounds.run()),
                udx_remote_id,
                puncher_socket: socket,
            };
            return self.poll(cx);
        }
        let server_address: SocketAddr = phs.server_address.into();
        debug!(
            %server_address,
            udx_local_id = self.connection.udx_local_id(),
            udx_remote_id,
            replied_by = %resp.peer.addr,
            relayed = phs.relayed,
            we_are_reachable = self.reachable,
            server_firewall = ?np.firewall,
            server_relays = np.holepunch.as_ref().map(|info| info.relays.len()),
            "client: PEER_HANDSHAKE answered, connecting"
        );
        self.connection.connect(server_address, udx_remote_id)?;
        Poll::Ready(Ok(self.connection.clone()))
    }
}

#[derive(Debug)]
pub struct LookupResponse {
    pub response: Arc<InResponse>,
    pub peers: Vec<crate::cenc::Peer>,
    /// The largest bump (a timestamp in ms that announcers may set, JS hyperdht 6.24 and later)
    /// the replying node stored for the topic. 0 if none, or if the node predates bumps.
    pub bump: u64,
}

impl LookupResponse {
    #[instrument(skip_all, err)]
    fn decode_response(response: Arc<InResponse>) -> Result<Option<LookupResponse>> {
        let Some(value) = &response.response.value else {
            return Ok(None);
        };
        let (crate::cenc::LookupReply { peers, bump }, _rest) =
            crate::cenc::LookupReply::decode(value)?;
        debug_assert!(_rest.is_empty());
        Ok(Some(LookupResponse {
            response,
            peers,
            bump,
        }))
    }
}

#[derive(Debug)]
pub struct Lookup {
    query: QueryNext,
    topic: IdBytes,
    collected_responses: Vec<Arc<InResponse>>,
}

impl Stream for Lookup {
    type Item = Result<Option<LookupResponse>>;

    #[instrument(skip_all)]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.query).poll_next(cx).map(|x| {
            x.map(|response| {
                self.collected_responses.push(response.clone());
                LookupResponse::decode_response(response)
            })
        })
    }
}

impl Future for Lookup {
    type Output = Result<QueryResult>;

    #[instrument(skip_all)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            match Pin::new(&mut self.query).poll_next(cx) {
                Poll::Ready(Some(response)) => self.collected_responses.push(response),
                Poll::Ready(None) => break,
                Poll::Pending => return Poll::Pending,
            }
        }
        match Pin::new(&mut self.query).poll(cx) {
            Poll::Ready(Ok(query_result)) => Poll::Ready(Ok(QueryResult {
                topic: self.topic,
                responses: std::mem::take(&mut self.collected_responses),
                query_id: query_result.query_id,
            })),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug)]
pub struct FindPeerResponse {
    pub response: Arc<InResponse>,
    pub peer: crate::cenc::Peer,
}

impl FindPeerResponse {
    #[instrument(skip_all, err)]
    fn decode_response(response: Arc<InResponse>) -> Result<Option<FindPeerResponse>> {
        let Some(value) = &response.response.value else {
            return Ok(None);
        };
        let (peer, _rest): (crate::cenc::Peer, &[u8]) =
            <crate::cenc::Peer as CompactEncoding>::decode(value)?;
        debug_assert!(_rest.is_empty());
        Ok(Some(FindPeerResponse { response, peer }))
    }
}

pub struct FindPeer {
    query: QueryNext,
    topic: IdBytes,
    collected_responses: Vec<Arc<InResponse>>,
}

impl Stream for FindPeer {
    type Item = Result<Option<FindPeerResponse>>;

    #[instrument(skip_all)]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.query).poll_next(cx).map(|x| {
            x.map(|response| {
                self.collected_responses.push(response.clone());
                FindPeerResponse::decode_response(response)
            })
        })
    }
}

impl Future for FindPeer {
    type Output = Result<QueryResult>;

    #[instrument(skip_all)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            match Pin::new(&mut self.query).poll_next(cx) {
                Poll::Ready(Some(response)) => self.collected_responses.push(response),
                Poll::Ready(None) => break,
                Poll::Pending => return Poll::Pending,
            }
        }
        match Pin::new(&mut self.query).poll(cx) {
            Poll::Ready(Ok(query_result)) => Poll::Ready(Ok(QueryResult {
                topic: self.topic,
                responses: std::mem::take(&mut self.collected_responses),
                query_id: query_result.query_id,
            })),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub struct Announce {
    rpc: Rpc,
    query: QueryNext,
    target: IdBytes,
    keypair: Keypair,
    relay_addresses: Vec<SocketAddr>,
    pending_requests: FuturesUnordered<RpcDhtRequestFuture>,
    query_done: AtomicBool,
}

impl Future for Announce {
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            match self.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl Stream for Announce {
    type Item = Result<Option<LookupResponse>>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        //  Drive the query
        if !self.query_done.load(Relaxed) {
            match Pin::new(&mut self.query).poll_next(cx) {
                Poll::Ready(Some(response)) => {
                    return Poll::Ready(Some(LookupResponse::decode_response(response)));
                }
                // Query stream exhausted, get final result to prepare commits
                Poll::Ready(None) => match Pin::new(&mut self.query).poll(cx) {
                    Poll::Ready(Ok(query_result)) => {
                        for reply in query_result.closest_replies.iter() {
                            let (Some(token), Some(responder_id)) =
                                (reply.response.token, reply.response.id)
                            else {
                                warn!(
                                    tid = reply.tid(),
                                    "In Announce result.closest_replies a reply is missing:
    token = [{:?}] or id = [{:?}]",
                                    reply.response.token,
                                    reply.response.id
                                );
                                continue;
                            };
                            let value = request_announce_or_unannounce_value(
                                &self.keypair,
                                self.target,
                                &token,
                                IdBytes(responder_id),
                                &self.relay_addresses,
                                &crate::crypto::namespace::ANNOUNCE,
                            );
                            let from_peer = Peer {
                                id: Some(responder_id),
                                addr: reply.peer.addr,
                                referrer: None,
                            };
                            let o = OutRequestBuilder::new(from_peer, crate::commands::ANNOUNCE)
                                .target(self.target)
                                .value(value)
                                .token(token);
                            self.pending_requests.push(self.rpc.request_from_builder(o));
                        }
                        self.query_done.store(true, Relaxed);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(e.into()))),
                    Poll::Pending => {}
                },
                Poll::Pending => {}
            }
        }

        // Drive commit requests to completion
        match Pin::new(&mut self.pending_requests).poll_next(cx) {
            Poll::Ready(Some(Ok(res))) => {
                trace!(tid = res.request.tid, "RX announce commit");
                cx.waker().wake_by_ref();
            }
            Poll::Ready(Some(Err(e))) => {
                error!(error =? e, "Announce commit request error");
                cx.waker().wake_by_ref();
            }
            Poll::Ready(None) => {
                if self.query_done.load(Relaxed) {
                    return Poll::Ready(None);
                }
            }
            Poll::Pending => {}
        };
        Poll::Pending
    }
}

pub struct Unannounce {
    rpc: Rpc,
    query: QueryNext,
    target: IdBytes,
    keypair: Keypair,
    pending_requests: FuturesUnordered<RpcDhtRequestFuture>,
    query_done: AtomicBool,
}

impl Future for Unannounce {
    type Output = Result<()>;

    // Send a request for each response, push into FuturesUnordered.
    // poll FuturesUnordered for each poll call.
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !&self.query_done.load(Relaxed) {
            match Pin::new(&mut self.query).poll_next(cx) {
                Poll::Ready(Some(resp)) => {
                    let (Some(token), Some(responder_id), commands::LOOKUP) =
                        (&resp.response.token, resp.response.id, resp.cmd())
                    else {
                        warn!("Unannounce: missing token or id in response, skipping");
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    };
                    let destination = Peer {
                        addr: resp.peer.addr,
                        id: Some(responder_id),
                        referrer: None,
                    };
                    let value = request_announce_or_unannounce_value(
                        &self.keypair,
                        self.target,
                        token,
                        IdBytes(responder_id),
                        &[],
                        &namespace::UNANNOUNCE,
                    );

                    let o = OutRequestBuilder::new(destination, crate::commands::UNANNOUNCE)
                        .target(self.target)
                        .value(value)
                        .token(*token);
                    let req = self.rpc.request_from_builder(o);
                    trace!(tid = req.tid(), "TX unannounce commit");
                    self.pending_requests.push(req);
                }
                Poll::Ready(None) => {
                    self.query_done.store(true, Relaxed);
                }
                Poll::Pending => {}
            }
        }
        match Pin::new(&mut self.pending_requests).poll_next(cx) {
            Poll::Ready(Some(Ok(res))) => {
                trace!(tid = res.request.tid, "RX unannounce commit");
                cx.waker().wake_by_ref();
            }
            Poll::Ready(Some(Err(e))) => error!(error =? e, "Unannounce commit request error"),
            Poll::Ready(None) => {
                if self.query_done.load(Relaxed) {
                    return Poll::Ready(Ok(()));
                }
            }
            Poll::Pending => {}
        }
        Poll::Pending
    }
}

pub struct AnnounceClear {
    rpc: Rpc,
    query: QueryNext,
    target: IdBytes,
    keypair: Keypair,
    pending_requests: FuturesUnordered<RpcDhtRequestFuture>,
    relay_addresses: Vec<SocketAddr>,
    query_done: AtomicBool,
    commits_done: AtomicBool,
}

impl AnnounceClear {
    fn do_query(&mut self, cx: &mut Context<'_>) -> Option<Poll<Result<()>>> {
        if self.query_done.load(Relaxed) {
            return None;
        }
        match Pin::new(&mut self.query).poll_next(cx) {
            Poll::Ready(Some(resp)) => {
                let (Some(token), Some(responder_id), commands::LOOKUP) =
                    (&resp.response.token, resp.response.id, resp.cmd())
                else {
                    warn!("AnnounceClear: missing token or id in response, skipping");
                    cx.waker().wake_by_ref();
                    return Some(Poll::Pending);
                };
                let destination = Peer {
                    addr: resp.peer.addr,
                    id: Some(responder_id),
                    referrer: None,
                };
                let value = request_announce_or_unannounce_value(
                    &self.keypair,
                    self.target,
                    token,
                    IdBytes(responder_id),
                    &[],
                    &namespace::UNANNOUNCE,
                );

                let o = OutRequestBuilder::new(destination, crate::commands::UNANNOUNCE)
                    .target(self.target)
                    .value(value)
                    .token(*token);
                let req = self.rpc.request_from_builder(o);
                trace!(tid = req.tid(), "TX unannounce commit");
                self.pending_requests.push(req);
            }
            Poll::Ready(None) => {
                self.query_done.store(true, Relaxed);
            }
            Poll::Pending => {}
        }
        Some(Poll::Pending)
    }
    fn do_commit(&mut self, cx: &mut Context<'_>) -> Option<Poll<Result<()>>> {
        if self.commits_done.load(Relaxed) {
            return None;
        }
        match Pin::new(&mut self.query).poll(cx) {
            Poll::Ready(Ok(query_result)) => {
                for reply in query_result.closest_replies.iter() {
                    let (Some(token), Some(responder_id)) =
                        (reply.response.token, reply.response.id)
                    else {
                        warn!(
                            tid = reply.tid(),
                            "In AnnounceClear result.closest_replies a reply is missing:
    token = [{:?}] or id = [{:?}]",
                            reply.response.token,
                            reply.response.id
                        );
                        continue;
                    };
                    let value = request_announce_or_unannounce_value(
                        &self.keypair,
                        self.target,
                        &token,
                        IdBytes(responder_id),
                        &self.relay_addresses,
                        &crate::crypto::namespace::ANNOUNCE,
                    );
                    let from_peer = Peer {
                        id: Some(responder_id),
                        addr: reply.peer.addr,
                        referrer: None,
                    };
                    let o = OutRequestBuilder::new(from_peer, crate::commands::ANNOUNCE)
                        .target(self.target)
                        .value(value)
                        .token(token);
                    self.pending_requests.push(self.rpc.request_from_builder(o));
                }
                self.commits_done.store(true, Relaxed);
            }
            Poll::Ready(Err(e)) => return Some(Poll::Ready(Err(e.into()))),
            Poll::Pending => return Some(Poll::Pending),
        }
        None
    }

    fn poll_pending_requests(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        match Pin::new(&mut self.pending_requests).poll_next(cx) {
            Poll::Ready(Some(Ok(res))) => {
                trace!(tid = res.request.tid, "RX AnnounceClear commit");
                cx.waker().wake_by_ref();
            }
            Poll::Ready(Some(Err(e))) => {
                error!(error =? e, "AnnounceClear commit request error")
            }
            Poll::Ready(None) => {
                return Poll::Ready(Ok(()));
            }
            Poll::Pending => {}
        }
        Poll::Pending
    }
}

impl Future for AnnounceClear {
    type Output = Result<()>;

    // Send a request for each response, push into FuturesUnordered.
    // poll FuturesUnordered for each poll call.
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(x) = self.do_query(cx) {
            _ = self.poll_pending_requests(cx);
            return x;
        }
        if let Some(x) = self.do_commit(cx) {
            _ = self.poll_pending_requests(cx);
            return x;
        }
        self.poll_pending_requests(cx)
    }
}

#[cfg(test)]
mod test {
    use dht_rpc::MsgData;

    use super::*;

    /// A server's handshake reply is the server's to write. One that decrypts but names no UDX
    /// stream to connect to fails the handshake, so `ConnectFuture` can try the next peer,
    /// instead of panicking the client.
    #[tokio::test]
    async fn a_handshake_reply_without_udx_info_fails_the_handshake() -> Result<()> {
        let server_keypair = Keypair::default();
        let mut server = Rpc::with_config(
            DhtConfig::default()
                .set_firewalled(false)
                .empty_bootstrap_nodes()
                .bind("127.0.0.1:0")?,
        )
        .await?;
        let server_address = server.local_addr()?;
        let client = Dht::with_config(
            DhtConfig::default()
                .set_firewalled(false)
                .empty_bootstrap_nodes()
                .bind("127.0.0.1:0")?,
        )
        .await?;

        // Answers a handshake properly, except that its payload leaves out `udx`.
        let serve = async {
            while let Some(event) = futures::StreamExt::next(&mut server).await {
                let dht_rpc::RpcEvent::CustomRequest(request) = event else {
                    continue;
                };
                let (handshake, _) =
                    PeerHandshakePayload::decode(request.request.value.as_deref().unwrap())?;
                let (secret, public) = server_keypair.to_snow_secret_and_public_parts();
                let mut cipher = Cipher::resp_from_private_with_prologue(
                    None,
                    &snow_keypair_from_secret_and_public(secret, public),
                    &namespace::PEER_HANDSHAKE,
                )?;
                cipher.queue_msg(
                    NoisePayloadBuilder::default()
                        .firewall(Firewall::Open)
                        .addresses4(None)
                        .udx(None)
                        .build()?
                        .to_encoded_bytes()?
                        .to_vec(),
                );
                cipher.receive_next(handshake.noise);
                cipher.next_decrypted_message()?;
                let noise = cipher
                    .get_next_sendable_message()?
                    .expect("a responder that has read the first message has a reply");
                let reply = PeerHandshakePayloadBuilder::default()
                    .mode(HandshakeSteps::Reply)
                    .noise(noise)
                    .build()?
                    .to_encoded_bytes()?
                    .to_vec();
                server.respond(
                    &request.request,
                    Some(reply),
                    Some(vec![]),
                    &request.peer,
                    request.socket,
                )?;
            }
            Ok::<_, Error>(())
        };

        let handshake = client.peer_handshake(PeerHandshakeArgs::new(
            server_keypair.public.clone(),
            server_address,
        ));
        let outcome = tokio::select! {
            result = serve => panic!("the stand-in server stopped: {result:?}"),
            outcome = tokio::time::timeout(Duration::from_secs(5), handshake) => {
                outcome.expect("the handshake should fail, not hang")
            }
        };
        assert!(
            matches!(&outcome, Err(Error::BadMsgFromPeer(why)) if why.contains("UDX")),
            "expected a bad reply error, got {outcome:?}"
        );
        Ok(())
    }

    /// The pool's sockets come from the config's factory, which is how a test puts them on the
    /// same simulated network as the main socket.
    #[tokio::test]
    async fn the_socket_pool_uses_the_configured_factory() -> Result<()> {
        let made = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut config = DhtConfig::default()
            .empty_bootstrap_nodes()
            .bind("127.0.0.1:0")?;
        config.socket_factory = dht_rpc::SocketFactory::new({
            let made = made.clone();
            move || {
                made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                udx::UdxSocket::bind("127.0.0.1:0")
            }
        });
        let dht = DhtInner::with_config(config).await?;

        let socket = dht.socket_pool.acquire()?;
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_ne!(socket.id(), SocketId::MAIN);
        assert_eq!(dht.socket_pool.main().id(), SocketId::MAIN);
        Ok(())
    }

    /// A server listening on a fresh key, with the channel its connections arrive on.
    /// A firewalled server: told an address, so it has one to put in handshakes, but not
    /// taken to be reachable on it.
    async fn server() -> Result<(DhtInner, Keypair, mpsc::Receiver<Result<Connection>>)> {
        let mut server = DhtInner::with_config(
            DhtConfig::default()
                .empty_bootstrap_nodes()
                .set_address("127.0.0.1:0".parse().unwrap())
                .set_firewalled(true),
        )
        .await?;
        let keypair = Keypair::default();
        let (tx, rx) = mpsc::channel(8);
        server.add_listening_key(keypair.clone(), tx);
        Ok((server, keypair, rx))
    }

    /// A PEER_HANDSHAKE as a client sends it straight to `server`. Each call starts a new
    /// handshake, with its own noise.
    fn client_handshake(server: &DhtInner, server_key: &PublicKey) -> Result<RequestMsgData> {
        let mut client_cipher =
            Cipher::new_dht_init(None, server_key, &crate::namespace::PEER_HANDSHAKE)?;
        let client_payload = NoisePayloadBuilder::default()
            .firewall(Firewall::Open)
            .addresses4(Some(vec!["127.0.0.1:1".parse().unwrap()]))
            .udx(Some(
                UdxInfoBuilder::default()
                    .reusable_socket(false)
                    .id(1)
                    .build()?,
            ))
            .build()?
            .to_encoded_bytes()?;
        client_cipher.handshake_start(&client_payload)?;
        let noise = client_cipher
            .get_next_sendable_message()?
            .expect("starting a handshake queues its first message");
        let value = PeerHandshakePayloadBuilder::default()
            .mode(HandshakeSteps::FromClient)
            .noise(noise)
            .build()?
            .to_encoded_bytes()?;
        Ok(RequestMsgData {
            tid: 1,
            to: Peer::new(server.local_addr()?),
            command: commands::PEER_HANDSHAKE,
            id: None,
            token: None,
            target: Some(generic_hash(&**server_key)),
            value: Some(value.to_vec()),
        })
    }

    /// Where the replies go. Kept open so they have somewhere to land.
    fn client_socket() -> (std::net::UdpSocket, Peer) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = Peer::new(socket.local_addr().unwrap());
        (socket, peer)
    }

    #[tokio::test]
    async fn a_resent_handshake_gets_no_second_connection() -> Result<()> {
        let (mut server, keypair, _connections) = server().await?;
        let (_socket, client) = client_socket();
        let handshake = client_handshake(&server, &keypair.public)?;

        server.on_peer_handshake(&handshake, &client, SocketId::MAIN)?;
        server.on_peer_handshake(&handshake, &client, SocketId::MAIN)?;

        assert_eq!(server.pending_connections.len(), 1);
        assert_eq!(server.answered_handshakes.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn different_handshakes_each_get_a_connection() -> Result<()> {
        let (mut server, keypair, _connections) = server().await?;
        let (_socket, client) = client_socket();

        server.on_peer_handshake(
            &client_handshake(&server, &keypair.public)?,
            &client,
            SocketId::MAIN,
        )?;
        server.on_peer_handshake(
            &client_handshake(&server, &keypair.public)?,
            &client,
            SocketId::MAIN,
        )?;

        assert_eq!(server.pending_connections.len(), 2);
        assert_eq!(server.answered_handshakes.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn an_answered_handshake_is_forgotten_after_a_while() -> Result<()> {
        let (mut server, keypair, _connections) = server().await?;
        let (_socket, client) = client_socket();
        let old = client_handshake(&server, &keypair.public)?;
        server.on_peer_handshake(&old, &client, SocketId::MAIN)?;
        for answered in server.answered_handshakes.values_mut() {
            answered.answered_at = Instant::now()
                .checked_sub(ANSWERED_HANDSHAKE_KEPT_FOR + Duration::from_secs(1))
                .expect("the clock is past the keep time");
        }

        server.on_peer_handshake(
            &client_handshake(&server, &keypair.public)?,
            &client,
            SocketId::MAIN,
        )?;

        assert_eq!(
            server.answered_handshakes.len(),
            1,
            "only the new one is kept"
        );
        // Resent after being forgotten, it is treated as new.
        server.on_peer_handshake(&old, &client, SocketId::MAIN)?;
        assert_eq!(server.pending_connections.len(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn a_handshake_in_a_mode_a_server_cannot_answer_is_an_error() -> Result<()> {
        let (mut server, keypair, _connections) = server().await?;
        let (_socket, client) = client_socket();
        let mut handshake = client_handshake(&server, &keypair.public)?;
        let (mut payload, _) = PeerHandshakePayload::decode(handshake.value.as_ref().unwrap())?;
        payload.mode = HandshakeSteps::Reply;
        handshake.value = Some(payload.to_encoded_bytes()?.to_vec());

        assert!(matches!(
            server.on_peer_handshake(&handshake, &client, SocketId::MAIN),
            Err(Error::PeerHandshakeFailed(_))
        ));
        assert!(server.pending_connections.is_empty());
        assert!(server.answered_handshakes.is_empty());
        Ok(())
    }

    /// A node on loopback that nobody has told its address yet.
    async fn lone_node() -> Result<(DhtInner, SocketAddrV4)> {
        let node = DhtInner::with_config(
            DhtConfig::default()
                .empty_bootstrap_nodes()
                .bind("127.0.0.1:0")?,
        )
        .await?;
        let SocketAddr::V4(bound) = node.local_addr()? else {
            panic!("bound a v4 address")
        };
        Ok((node, bound))
    }

    #[tokio::test]
    async fn a_firewalled_node_says_unknown_and_gives_its_bound_address() -> Result<()> {
        let (node, bound) = lone_node().await?;
        node.rpc.set_address(bound);
        assert!(node.rpc.is_firewalled(), "assumed until checked");
        assert_eq!(
            node.handshake_firewall_and_addresses()?,
            (Firewall::Unknown, vec![bound])
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_node_that_passed_the_check_says_open_with_its_address() -> Result<()> {
        let (node, bound) = lone_node().await?;
        node.rpc.set_address(bound);
        node.rpc.clear_firewalled();
        assert_eq!(
            node.handshake_firewall_and_addresses()?,
            (Firewall::Open, vec![bound]),
            "the reachable address, given once"
        );
        Ok(())
    }

    /// JS's `remoteAddress()` is null when the external port differs from the bound one.
    #[tokio::test]
    async fn a_remapped_port_is_not_open_even_when_unfirewalled() -> Result<()> {
        let (node, bound) = lone_node().await?;
        node.rpc
            .set_address(SocketAddrV4::new(*bound.ip(), bound.port().wrapping_add(1)));
        node.rpc.clear_firewalled();
        assert_eq!(
            node.handshake_firewall_and_addresses()?,
            (Firewall::Unknown, vec![bound])
        );
        Ok(())
    }

    /// A node that relays for others, listening on no key of its own.
    async fn relay() -> Result<DhtInner> {
        DhtInner::with_config(
            DhtConfig::default()
                .empty_bootstrap_nodes()
                .set_address("127.0.0.1:0".parse().unwrap()),
        )
        .await
    }

    /// A socket standing in for a client or a server, to see what the relay sends it.
    async fn stand_in() -> Result<(tokio::net::UdpSocket, SocketAddrV4)> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let SocketAddr::V4(addr) = socket.local_addr()? else {
            panic!("bound a v4 address")
        };
        Ok((socket, addr))
    }

    fn holepunch_request(
        to: &DhtInner,
        target: [u8; 32],
        value: Option<Vec<u8>>,
    ) -> Result<RequestMsgData> {
        Ok(RequestMsgData {
            tid: 77,
            to: Peer::new(to.local_addr()?),
            command: commands::PEER_HOLEPUNCH,
            id: None,
            token: None,
            target: Some(target),
            value,
        })
    }

    fn encoded(holepunch: &Holepunch) -> Result<Option<Vec<u8>>> {
        Ok(Some(holepunch.to_encoded_bytes()?.to_vec()))
    }

    /// Drive `node` until `socket` receives a message, or `None` if nothing arrives in time.
    async fn next_message(node: &mut DhtInner, socket: &tokio::net::UdpSocket) -> Option<MsgData> {
        use futures::StreamExt;
        let mut buf = [0u8; 2048];
        tokio::select! {
            _ = async { while node.next().await.is_some() {} } => None,
            received = socket.recv_from(&mut buf) => {
                let (len, _) = received.expect("a stand-in socket should receive");
                let (message, _) = MsgData::decode(&buf[..len]).expect("the relay sends valid messages");
                Some(message)
            }
            _ = tokio::time::sleep(Duration::from_millis(300)) => None,
        }
    }

    fn holepunch_in(value: &Option<Vec<u8>>) -> Holepunch {
        let value = value.as_ref().expect("a holepunch message has a value");
        Holepunch::decode(value)
            .expect("a holepunch value decodes")
            .0
    }

    fn handshake_in(value: &Option<Vec<u8>>) -> PeerHandshakePayload {
        let value = value.as_ref().expect("a handshake message has a value");
        PeerHandshakePayload::decode(value)
            .expect("a handshake value decodes")
            .0
    }

    /// `handshake` with its payload re-encoded as `mode`, naming `peer_address` and
    /// `relay_address`, as a relay would forward it.
    fn forwarded_as(
        mut handshake: RequestMsgData,
        mode: HandshakeSteps,
        peer_address: SocketAddrV4,
        relay_address: Option<SocketAddrV4>,
    ) -> Result<RequestMsgData> {
        let noise = handshake_in(&handshake.value).noise;
        handshake.value = Some(
            PeerHandshakePayloadBuilder::default()
                .mode(mode)
                .noise(noise)
                .peer_address(Some(peer_address))
                .relay_address(relay_address)
                .build()?
                .to_encoded_bytes()?
                .to_vec(),
        );
        Ok(handshake)
    }

    /// A handshake another relay forwarded, for a server that announced through us, goes on to
    /// that server's relay as FROM_SECOND_RELAY, naming the first relay to answer through.
    #[tokio::test]
    async fn a_relayed_handshake_is_passed_on_to_the_servers_relay() -> Result<()> {
        let mut relay = relay().await?;
        let (_first_relay_socket, first_relay) = stand_in().await?;
        let (servers_relay_socket, servers_relay) = stand_in().await?;
        let (_client_socket, client) = stand_in().await?;
        let server_keypair = Keypair::default();
        let target = generic_hash(&*server_keypair.public);
        relay.peer_router.set(
            IdBytes(target),
            RouterEntry::new(SocketAddr::V4(servers_relay), vec![]),
        );
        let request = forwarded_as(
            client_handshake(&relay, &server_keypair.public)?,
            HandshakeSteps::FromRelay,
            client,
            None,
        )?;

        relay.on_peer_handshake(
            &request,
            &Peer::from(SocketAddr::V4(first_relay)),
            SocketId::MAIN,
        )?;

        let Some(MsgData::Request(forwarded)) =
            next_message(&mut relay, &servers_relay_socket).await
        else {
            panic!("the server's relay should receive the handshake as a request");
        };
        assert_eq!(
            forwarded.tid, request.tid,
            "the client's tid, so the answer finds it"
        );
        assert_eq!(forwarded.target, request.target);
        let payload = handshake_in(&forwarded.value);
        assert_eq!(payload.mode, HandshakeSteps::FromSecondRelay);
        assert_eq!(payload.peer_address, Some(client));
        assert_eq!(payload.relay_address, Some(first_relay));
        assert_eq!(payload.noise, handshake_in(&request.value).noise);
        Ok(())
    }

    /// With no server announced through us there is nowhere to pass it, and JS sends nothing.
    #[tokio::test]
    async fn a_relayed_handshake_for_an_unknown_key_is_dropped() -> Result<()> {
        let mut relay = relay().await?;
        let (first_relay_socket, first_relay) = stand_in().await?;
        let (_client_socket, client) = stand_in().await?;
        let request = forwarded_as(
            client_handshake(&relay, &Keypair::default().public)?,
            HandshakeSteps::FromRelay,
            client,
            None,
        )?;

        relay.on_peer_handshake(
            &request,
            &Peer::from(SocketAddr::V4(first_relay)),
            SocketId::MAIN,
        )?;

        assert!(
            next_message(&mut relay, &first_relay_socket)
                .await
                .is_none()
        );
        Ok(())
    }

    /// A server answers a handshake that came through two relays through the first one, which
    /// is the one the client is waiting on, not the second relay that delivered it.
    #[tokio::test]
    async fn a_second_relays_handshake_is_answered_through_the_first_relay() -> Result<()> {
        let (mut server, keypair, _connections) = server().await?;
        let (first_relay_socket, first_relay) = stand_in().await?;
        let (second_relay_socket, second_relay) = stand_in().await?;
        let (_client_socket, client) = stand_in().await?;
        let request = forwarded_as(
            client_handshake(&server, &keypair.public)?,
            HandshakeSteps::FromSecondRelay,
            client,
            Some(first_relay),
        )?;

        server.on_peer_handshake(
            &request,
            &Peer::from(SocketAddr::V4(second_relay)),
            SocketId::MAIN,
        )?;

        let Some(MsgData::Request(answer)) = next_message(&mut server, &first_relay_socket).await
        else {
            panic!("the first relay should receive the server's answer");
        };
        assert_eq!(answer.tid, request.tid);
        let payload = handshake_in(&answer.value);
        assert_eq!(payload.mode, HandshakeSteps::FromServer);
        assert_eq!(payload.peer_address, Some(client));
        assert!(
            next_message(&mut server, &second_relay_socket)
                .await
                .is_none()
        );
        Ok(())
    }

    /// One that names no first relay cannot be answered, so the server makes no connection.
    #[tokio::test]
    async fn a_second_relays_handshake_naming_no_relay_is_dropped() -> Result<()> {
        let (mut server, keypair, _connections) = server().await?;
        let (second_relay_socket, second_relay) = stand_in().await?;
        let (_client_socket, client) = stand_in().await?;
        let request = forwarded_as(
            client_handshake(&server, &keypair.public)?,
            HandshakeSteps::FromSecondRelay,
            client,
            None,
        )?;

        server.on_peer_handshake(
            &request,
            &Peer::from(SocketAddr::V4(second_relay)),
            SocketId::MAIN,
        )?;

        assert!(server.answered_handshakes.is_empty());
        assert!(server.pending_connections.is_empty());
        assert!(
            next_message(&mut server, &second_relay_socket)
                .await
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_client_holepunch_is_relayed_to_the_server_it_names() -> Result<()> {
        let mut relay = relay().await?;
        let (_client_socket, client_addr) = stand_in().await?;
        let (server_socket, server_addr) = stand_in().await?;
        let request = holepunch_request(
            &relay,
            [1; 32],
            encoded(&Holepunch {
                mode: HandshakeSteps::FromClient,
                id: 7,
                payload: vec![1, 2, 3],
                peer_address: Some(server_addr),
            })?,
        )?;

        relay.on_peer_holepunch(
            &request,
            &Peer::from(SocketAddr::V4(client_addr)),
            SocketId::MAIN,
        )?;

        let Some(MsgData::Request(forwarded)) = next_message(&mut relay, &server_socket).await
        else {
            panic!("the server should receive the round as a request");
        };
        assert_eq!(forwarded.command, commands::PEER_HOLEPUNCH);
        assert_eq!(
            forwarded.tid, request.tid,
            "the client's tid, so the answer finds it"
        );
        assert_eq!(forwarded.target, request.target);
        assert_eq!(
            holepunch_in(&forwarded.value),
            Holepunch {
                mode: HandshakeSteps::FromRelay,
                id: 7,
                payload: vec![1, 2, 3],
                peer_address: Some(client_addr),
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_server_holepunch_is_answered_to_the_client_it_names() -> Result<()> {
        let mut relay = relay().await?;
        let (client_socket, client_addr) = stand_in().await?;
        let (_server_socket, server_addr) = stand_in().await?;
        let request = holepunch_request(
            &relay,
            [1; 32],
            encoded(&Holepunch {
                mode: HandshakeSteps::FromServer,
                id: 0,
                payload: vec![4, 5, 6],
                peer_address: Some(client_addr),
            })?,
        )?;

        relay.on_peer_holepunch(
            &request,
            &Peer::from(SocketAddr::V4(server_addr)),
            SocketId::MAIN,
        )?;

        let Some(MsgData::Reply(reply)) = next_message(&mut relay, &client_socket).await else {
            panic!("the client should receive the answer as a reply");
        };
        assert_eq!(reply.tid, request.tid);
        assert!(reply.closer_nodes.is_empty());
        assert_eq!(
            holepunch_in(&reply.value),
            Holepunch {
                mode: HandshakeSteps::Reply,
                id: 0,
                payload: vec![4, 5, 6],
                peer_address: Some(server_addr),
            }
        );
        Ok(())
    }

    /// Each of these used to reach a `todo!()` and take the node down.
    #[tokio::test]
    async fn holepunches_a_relay_has_no_part_in_are_dropped() -> Result<()> {
        let mut relay = relay().await?;
        let (sender_socket, sender_addr) = stand_in().await?;
        let holepunch = |mode, peer_address| Holepunch {
            mode,
            id: 1,
            payload: vec![1],
            peer_address,
        };
        for (name, value) in [
            ("no value", None),
            ("not a holepunch", Some(vec![255])),
            ("an unknown mode", Some(vec![0, 9, 0, 0])),
            (
                "from a client, naming no server, for a key with no route",
                encoded(&holepunch(HandshakeSteps::FromClient, None))?,
            ),
            (
                "from a relay, for a key we do not listen on",
                encoded(&holepunch(HandshakeSteps::FromRelay, Some(sender_addr)))?,
            ),
            (
                "from a second relay",
                encoded(&holepunch(
                    HandshakeSteps::FromSecondRelay,
                    Some(sender_addr),
                ))?,
            ),
            (
                "a reply",
                encoded(&holepunch(HandshakeSteps::Reply, Some(sender_addr)))?,
            ),
            (
                "from a server, naming no client",
                encoded(&holepunch(HandshakeSteps::FromServer, None))?,
            ),
        ] {
            let request = holepunch_request(&relay, [1; 32], value)?;
            let outcome = relay.on_peer_holepunch(
                &request,
                &Peer::from(SocketAddr::V4(sender_addr)),
                SocketId::MAIN,
            );
            assert!(outcome.is_ok(), "{name}: {outcome:?}");
        }

        assert!(
            next_message(&mut relay, &sender_socket).await.is_none(),
            "nothing should be sent for a dropped holepunch"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_server_drops_a_holepunch_it_cannot_answer_yet() -> Result<()> {
        let (mut server, keypair, _connections) = server().await?;
        let (relay_socket, relay_addr) = stand_in().await?;
        let request = holepunch_request(
            &server,
            generic_hash(&*keypair.public),
            encoded(&Holepunch {
                mode: HandshakeSteps::FromRelay,
                id: 1,
                payload: vec![1],
                peer_address: Some("127.0.0.1:1".parse().unwrap()),
            })?,
        )?;

        server.on_peer_holepunch(
            &request,
            &Peer::from(SocketAddr::V4(relay_addr)),
            SocketId::MAIN,
        )?;

        assert!(next_message(&mut server, &relay_socket).await.is_none());
        Ok(())
    }

    // ---- Server-side holepunching (slice E2) ----

    const SHARED_SECRET: [u8; 32] = [5; 32];
    const PENDING_ID: usize = 42;
    const SERVER_UDX_ID: u32 = 1000;
    const CLIENT_UDX_ID: u32 = 2000;

    fn server_external() -> SocketAddrV4 {
        "203.0.113.9:4000".parse().unwrap()
    }

    struct PendingSetup {
        server: DhtInner,
        target: [u8; 32],
        /// The client's half of the sealed negotiation.
        client: crate::secure_payload::SecurePayload,
        connections: mpsc::Receiver<Result<Connection>>,
        puncher_addr: SocketAddr,
    }

    /// A firewalled server on loopback with one pending holepunch, as if a handshake had
    /// promised it, whose socket analysis says it is behind a consistent NAT at
    /// [`server_external`].
    async fn server_with_pending_holepunch() -> Result<PendingSetup> {
        let mut config = DhtConfig::default()
            .empty_bootstrap_nodes()
            .bind("127.0.0.1:0")?;
        config.socket_factory = dht_rpc::SocketFactory::new(|| udx::UdxSocket::bind("127.0.0.1:0"));
        let mut server = DhtInner::with_config(config).await?;
        let keypair = Keypair::default();
        let target = generic_hash(&*keypair.public);
        let (tx, connections) = mpsc::channel(8);
        server.add_listening_key(keypair, tx.clone());

        let socket = server.socket_pool.acquire()?;
        let puncher_addr = socket.local_addr()?;
        let cipher = Cipher::new_dht_init(
            None,
            &Keypair::default().public,
            &crate::namespace::PEER_HANDSHAKE,
        )?;
        let connection =
            Connection::new_with_rpc(cipher, SERVER_UDX_ID, &socket, server.rpc.clone())?;
        let timing = crate::puncher::PunchTiming {
            probe_interval: Duration::from_millis(50),
            ..Default::default()
        };
        let mut pending = PendingHolepunch::new(
            PENDING_ID,
            connection,
            CLIENT_UDX_ID,
            tx,
            Puncher::new(socket.clone(), Role::Responder, timing),
            server.socket_pool.clone(),
            server.random_punches.clone(),
            NatSampler::new(server.rpc.clone(), socket, true),
            crate::secure_payload::SecurePayload::new(SHARED_SECRET),
            Firewall::Consistent,
        );
        let mut analysis = crate::nat::Nat::new(true);
        for reporter in ["198.51.100.1:1", "198.51.100.2:1", "198.51.100.3:1"] {
            analysis.add(server_external(), reporter.parse().unwrap());
        }
        assert_eq!(analysis.firewall(), Firewall::Consistent, "precondition");
        pending.set_analysis(analysis);
        server.pending_holepunches.insert(PENDING_ID, pending);
        Ok(PendingSetup {
            server,
            target,
            client: crate::secure_payload::SecurePayload::new(SHARED_SECRET),
            connections,
            puncher_addr,
        })
    }

    /// A round as a relay forwards it to the server: FROM_RELAY, with where it saw the client.
    fn forwarded_round(
        setup: &PendingSetup,
        client_address: SocketAddrV4,
        payload: &crate::cenc::HolepunchPayload,
    ) -> Result<RequestMsgData> {
        holepunch_request(
            &setup.server,
            setup.target,
            encoded(&Holepunch {
                mode: HandshakeSteps::FromRelay,
                id: PENDING_ID,
                payload: setup.client.encrypt(payload)?,
                peer_address: Some(client_address),
            })?,
        )
    }

    fn client_round(
        round: usize,
        punching: bool,
        client_external: SocketAddrV4,
    ) -> crate::cenc::HolepunchPayloadBuilder {
        crate::cenc::HolepunchPayloadBuilder::default()
            .firewall(Firewall::Consistent)
            .round(round)
            .punching(punching)
            .addresses(Some(vec![client_external]))
    }

    /// Drive `node` until `socket` receives a datagram: its bytes and sender.
    async fn next_datagram(
        node: &mut DhtInner,
        socket: &tokio::net::UdpSocket,
    ) -> Option<(Vec<u8>, SocketAddr)> {
        use futures::StreamExt;
        let mut buf = [0u8; 2048];
        tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_millis(500)) => None,
            received = socket.recv_from(&mut buf) => {
                let (len, from) = received.expect("a stand-in socket should receive");
                Some((buf[..len].to_vec(), from))
            }
            _ = async { while node.next().await.is_some() {} } => None,
        }
    }

    /// The answer to a round, as the relay receives it: FROM_SERVER carrying the client's tid,
    /// sent from the puncher's socket so the relay tells the client where that is.
    async fn answer_at_relay(
        setup: &mut PendingSetup,
        relay_socket: &tokio::net::UdpSocket,
        round: &RequestMsgData,
    ) -> (Holepunch, crate::cenc::HolepunchPayload, SocketAddr) {
        let (bytes, from) = next_datagram(&mut setup.server, relay_socket)
            .await
            .expect("the relay should get an answer");
        let (MsgData::Request(answer), _) = MsgData::decode(&bytes).expect("an rpc message") else {
            panic!("the answer goes to the relay as a request")
        };
        assert_eq!(answer.tid, round.tid, "carries the client's tid");
        let envelope = holepunch_in(&answer.value);
        assert_eq!(envelope.mode, HandshakeSteps::FromServer);
        let sealed = setup
            .client
            .decrypt(&envelope.payload)
            .expect("the client can open the answer");
        (envelope, sealed, from)
    }

    #[tokio::test]
    async fn a_round_is_answered_from_the_puncher_socket() -> Result<()> {
        let mut setup = server_with_pending_holepunch().await?;
        let (relay_socket, relay_addr) = stand_in().await?;
        let (client_socket, client_addr) = stand_in().await?;
        let payload = client_round(0, false, "203.0.113.7:5000".parse().unwrap())
            // The client opened a session to the address we gave: fast mode.
            .remote_address(Some(server_external()))
            .build()
            .unwrap();
        let round = forwarded_round(&setup, client_addr, &payload)?;

        setup.server.on_peer_holepunch(
            &round,
            &Peer::from(SocketAddr::V4(relay_addr)),
            SocketId::MAIN,
        )?;

        let (envelope, answer, from) = answer_at_relay(&mut setup, &relay_socket, &round).await;
        assert_eq!(
            from.port(),
            setup.puncher_addr.port(),
            "sent from the puncher's socket"
        );
        assert_eq!(
            envelope.peer_address,
            Some(client_addr),
            "tells the relay where the client is"
        );
        assert_eq!(answer.error, crate::cenc::holepunch_error::NONE);
        assert_eq!(answer.firewall, Firewall::Consistent);
        assert_eq!(answer.addresses, Some(vec![server_external()]));
        assert!(!answer.punching, "the client is not punching yet");
        assert_eq!(answer.token, None, "the relay is not one of ours");

        let (punch, punch_from) = next_datagram(&mut setup.server, &client_socket)
            .await
            .expect("fast mode punches at the client");
        assert_eq!(punch, [0]);
        assert_eq!(punch_from.port(), setup.puncher_addr.port());
        Ok(())
    }

    /// Through one of our relays, the answer carries a token; a client that echoes it is
    /// verified at that host, and once it is punching, so are we.
    #[tokio::test]
    async fn an_echoed_token_verifies_the_client_and_punching_starts() -> Result<()> {
        let mut setup = server_with_pending_holepunch().await?;
        let (relay_socket, relay_addr) = stand_in().await?;
        let (_client_socket, client_addr) = stand_in().await?;
        setup
            .server
            .listening_keypairs
            .get_mut(&IdBytes(setup.target))
            .unwrap()
            .all_relay_addresses
            .insert(SocketAddr::V4(relay_addr));
        let client_external = SocketAddrV4::new(*client_addr.ip(), 5000);

        let probe = forwarded_round(
            &setup,
            client_addr,
            &client_round(0, false, client_external).build().unwrap(),
        )?;
        setup.server.on_peer_holepunch(
            &probe,
            &Peer::from(SocketAddr::V4(relay_addr)),
            SocketId::MAIN,
        )?;
        let (_, probe_answer, _) = answer_at_relay(&mut setup, &relay_socket, &probe).await;
        let token = probe_answer.token.expect("a token, through our own relay");

        let punch = forwarded_round(
            &setup,
            client_addr,
            &client_round(1, true, client_external)
                .remote_token(Some(token))
                .build()
                .unwrap(),
        )?;
        setup.server.on_peer_holepunch(
            &punch,
            &Peer::from(SocketAddr::V4(relay_addr)),
            SocketId::MAIN,
        )?;
        let (_, punch_answer, _) = answer_at_relay(&mut setup, &relay_socket, &punch).await;

        assert!(punch_answer.punching, "punching back");
        let pending = &setup.server.pending_holepunches[&PENDING_ID];
        assert_eq!(
            pending.remote_addresses(),
            [crate::puncher::RemoteAddress {
                addr: SocketAddr::V4(client_external),
                verified: true
            }]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_client_that_gives_up_is_answered_with_an_abort() -> Result<()> {
        let mut setup = server_with_pending_holepunch().await?;
        let (relay_socket, relay_addr) = stand_in().await?;
        let (_client_socket, client_addr) = stand_in().await?;
        let payload = crate::cenc::HolepunchPayloadBuilder::default()
            .error(crate::cenc::holepunch_error::ABORTED)
            .build()
            .unwrap();
        let round = forwarded_round(&setup, client_addr, &payload)?;

        setup.server.on_peer_holepunch(
            &round,
            &Peer::from(SocketAddr::V4(relay_addr)),
            SocketId::MAIN,
        )?;

        assert!(
            setup.server.pending_holepunches.is_empty(),
            "the holepunch is over"
        );
        let main_port = setup.server.local_addr()?.port();
        let (_, answer, from) = answer_at_relay(&mut setup, &relay_socket, &round).await;
        assert_eq!(answer.error, crate::cenc::holepunch_error::ABORTED);
        assert_eq!(
            from.port(),
            main_port,
            "an abort goes from the main socket, as JS's does"
        );
        Ok(())
    }

    /// The server connects to wherever the client's first UDX packet came from, and hands the
    /// connection to the listener.
    #[tokio::test]
    async fn the_client_s_first_packet_connects_the_server() -> Result<()> {
        use futures::StreamExt;
        use tokio::io::AsyncWriteExt;
        let mut setup = server_with_pending_holepunch().await?;
        let client = udx::UdxSocket::bind("127.0.0.1:0")?;
        let mut client_stream = client.connect(setup.puncher_addr, CLIENT_UDX_ID, SERVER_UDX_ID)?;
        client_stream.write_all(b"through the hole").await?;

        let connections = &mut setup.connections;
        let server = &mut setup.server;
        let connection = tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_millis(500)) => panic!("never handed over"),
            connection = connections.recv() => connection.expect("the listener is open")?,
            _ = async { while server.next().await.is_some() {} } => unreachable!(),
        };
        assert!(connection.step_ready(), "connected");
        assert!(server.pending_holepunches.is_empty());
        Ok(())
    }

    /// A client that dials the main socket rather than punching, say because the server had no
    /// relays to offer, still reaches the connection waiting on the puncher's socket: the two
    /// share a stream table, as libudx's sockets do.
    #[tokio::test]
    async fn a_client_that_dials_the_main_socket_still_connects() -> Result<()> {
        use futures::StreamExt;
        use tokio::io::AsyncWriteExt;
        let mut setup = server_with_pending_holepunch().await?;
        let main_addr = setup.server.local_addr()?;
        let client = udx::UdxSocket::bind("127.0.0.1:0")?;
        let mut client_stream = client.connect(main_addr, CLIENT_UDX_ID, SERVER_UDX_ID)?;
        client_stream.write_all(b"to the main socket").await?;

        let connections = &mut setup.connections;
        let server = &mut setup.server;
        let connection = tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_millis(500)) => panic!("never handed over"),
            connection = connections.recv() => connection.expect("the listener is open")?,
            _ = async { while server.next().await.is_some() {} } => unreachable!(),
        };
        assert!(connection.step_ready(), "connected");
        Ok(())
    }

    /// A handshake as a relay forwards it, from a client saying `firewall`.
    fn relayed_client_handshake(
        server: &DhtInner,
        server_key: &PublicKey,
        firewall: Firewall,
    ) -> Result<RequestMsgData> {
        let mut client_cipher =
            Cipher::new_dht_init(None, server_key, &crate::namespace::PEER_HANDSHAKE)?;
        let client_payload = NoisePayloadBuilder::default()
            .firewall(firewall)
            .addresses4(Some(vec!["127.0.0.1:1".parse().unwrap()]))
            .udx(Some(
                UdxInfoBuilder::default()
                    .reusable_socket(false)
                    .id(1)
                    .build()?,
            ))
            .build()?
            .to_encoded_bytes()?;
        client_cipher.handshake_start(&client_payload)?;
        let noise = client_cipher
            .get_next_sendable_message()?
            .expect("starting a handshake queues its first message");
        let value = PeerHandshakePayloadBuilder::default()
            .mode(HandshakeSteps::FromRelay)
            .noise(noise)
            .peer_address(Some("127.0.0.1:1".parse().unwrap()))
            .build()?
            .to_encoded_bytes()?;
        Ok(RequestMsgData {
            tid: 1,
            to: Peer::new(server.local_addr()?),
            command: commands::PEER_HANDSHAKE,
            id: None,
            token: None,
            target: Some(generic_hash(&**server_key)),
            value: Some(value.to_vec()),
        })
    }

    /// A firewalled server punches for a client that cannot be reached as it is, and connects
    /// straight to one that can, as JS's does, relays to offer or not.
    #[tokio::test]
    async fn a_firewalled_server_punches_only_for_clients_that_need_it() -> Result<()> {
        let (mut server, keypair, _connections) = server().await?;
        let (_relay_socket, relay) = client_socket();
        assert!(server.rpc.is_firewalled(), "precondition");
        let target = IdBytes(generic_hash(&*keypair.public));
        let relay_info = RelayInfo {
            relay_address: "198.51.100.1:49737".parse().unwrap(),
            peer_address: "203.0.113.9:4000".parse().unwrap(),
        };
        server.set_listener_relays(&target, vec![relay_info], HashSet::new());

        server.on_peer_handshake(
            &relayed_client_handshake(&server, &keypair.public, Firewall::Open)?,
            &relay,
            SocketId::MAIN,
        )?;
        assert!(
            server.pending_holepunches.is_empty(),
            "an open client is dialled"
        );
        assert_eq!(server.pending_connections.len(), 1);

        server.on_peer_handshake(
            &relayed_client_handshake(&server, &keypair.public, Firewall::Unknown)?,
            &relay,
            SocketId::MAIN,
        )?;
        assert_eq!(
            server.pending_holepunches.len(),
            1,
            "a firewalled client is punched to"
        );
        assert_eq!(server.pending_connections.len(), 1);

        server.set_listener_relays(&target, vec![], HashSet::new());
        server.on_peer_handshake(
            &relayed_client_handshake(&server, &keypair.public, Firewall::Unknown)?,
            &relay,
            SocketId::MAIN,
        )?;
        assert_eq!(
            server.pending_holepunches.len(),
            2,
            "with no relays to offer it still punches, as JS's does; the client dials instead"
        );
        Ok(())
    }

    /// Drive `node`, and `other` too when given, until `done` holds for `node` or `within`
    /// runs out. Says whether `done` came to hold. A node nobody drives answers nothing, as
    /// if every packet to it were lost.
    async fn drive_until(
        node: &mut DhtInner,
        mut other: Option<&mut DhtInner>,
        done: impl Fn(&DhtInner) -> bool,
        within: Duration,
    ) -> bool {
        let driving = std::future::poll_fn(|cx| {
            while let Poll::Ready(Some(_)) = Pin::new(&mut *node).poll_next(cx) {}
            if let Some(other) = other.as_deref_mut() {
                while let Poll::Ready(Some(_)) = Pin::new(&mut *other).poll_next(cx) {}
            }
            if done(node) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        tokio::time::timeout(within, driving).await.is_ok()
    }

    /// A first check can fail on packets lost along the way. A firewalled node checks again
    /// later, as JS's does, and settles on an id once a check passes.
    #[tokio::test]
    async fn a_firewalled_node_checks_again_and_settles_once_reachable() -> Result<()> {
        let mut bootstrap = DhtInner::with_config(
            DhtConfig::default()
                .set_firewalled(false)
                .empty_bootstrap_nodes()
                .bind("127.0.0.1:0")?,
        )
        .await?;
        let SocketAddr::V4(bootstrap_addr) = bootstrap.local_addr()? else {
            panic!("bound a v4 address")
        };
        bootstrap.rpc.set_address(bootstrap_addr);

        let recheck_interval = Duration::from_millis(500);
        let mut config = DhtConfig::default()
            .add_bootstrap_node(bootstrap_addr)
            .bind("127.0.0.1:0")?;
        config.firewall_recheck_interval = recheck_interval;
        let mut node = DhtInner::with_config(config).await?;

        assert!(
            drive_until(
                &mut node,
                Some(&mut bootstrap),
                |node| node.firewall_check.is_some(),
                Duration::from_secs(5),
            )
            .await,
            "the node should bootstrap and start its first check"
        );

        // The bootstrap node goes quiet, so none of the check's pings get through.
        assert!(
            drive_until(
                &mut node,
                None,
                |node| node.firewall_check.is_none(),
                Duration::from_secs(5),
            )
            .await,
            "the first check should give up"
        );
        assert!(node.rpc.is_firewalled(), "nothing got through");
        assert!(node.rpc.is_ephemeral(), "a firewalled node stays ephemeral");
        assert!(node.firewall_recheck.is_some(), "another check is due");

        assert!(
            drive_until(
                &mut node,
                Some(&mut bootstrap),
                |node| !node.rpc.is_firewalled(),
                recheck_interval + Duration::from_secs(5),
            )
            .await,
            "the next check should find the node reachable"
        );
        assert!(
            !node.rpc.is_ephemeral(),
            "a reachable node settles on an id"
        );
        Ok(())
    }
}
