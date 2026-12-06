//! Rust Implementation of the hyperswarm DHT
#![warn(
    //unreachable_pub, // TODO
    //missing_debug_implementations, // TODO
    //missing_docs, // TODO
    redundant_lifetimes,
    unsafe_code,
    non_local_definitions,
    clippy::needless_pass_by_value,
    clippy::needless_pass_by_ref_mut,
    clippy::enum_glob_use
)]

mod cenc;
mod commit;
mod constants;
mod io;
mod kbucket;
mod message;
mod nat;
mod periodic_job;
mod query;
mod stateobserver;
mod stream;
mod util;

/// The README's examples, compiled and run as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub use crate::{
    cenc::{generic_hash, id_from_address},
    commit::Commit,
    io::{InResponse, OutRequestBuilder, SocketId},
    message::{MsgData, ReplyMsgData, RequestMsgData, RequestMsgDataInner},
    periodic_job::PeriodicJob,
    query::{ClosestPeersIterConfig, CommandQuery, CommandQueryResponse, QueryId, QueryResult},
    // `DhtConfig::socket` is public, so the type it holds has to be nameable from outside:
    // it is how a caller runs a node on a socket it built itself, such as one on a
    // simulated network, rather than one bound by `DhtConfig::bind`.
    stream::{Incoming, MessageDataStream},
};

#[cfg(test)]
mod s_test;
#[cfg(test)]
pub mod test;
use constants::ID_BYTES_LENGTH;
use futures::{Stream, channel::mpsc};
use std::{
    array::TryFromSliceError,
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    convert::{TryFrom, TryInto},
    fmt::Display,
    future::Future,
    iter::FromIterator,
    net::{AddrParseError, SocketAddr, SocketAddrV4, ToSocketAddrs},
    pin::Pin,
    str::FromStr,
    sync::{Arc, Mutex, RwLock},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tracing::{debug, error, instrument, trace, warn};
use wasm_timer::Instant;

use rand::{
    RngCore, SeedableRng,
    rngs::{OsRng, StdRng},
};

use crate::{
    cenc::validate_id,
    commit::{CommitMessage, Progress},
    kbucket::{
        Distance, Entry, EntryView, InsertResult, K_VALUE, KBucketsTable, NodeStatus, distance,
    },
    nat::NatSampler,
    util::pretty_bytes,
};
use compact_encoding::EncodingError;
use tokio::sync::oneshot::{self, Receiver, Sender, error::RecvError};

use self::{
    io::{IoConfig, IoHandler, IoHandlerEvent},
    query::{
        Query, QueryConfig, QueryEvent, QueryPool, QueryPoolEvent, QueryStats, table::PeerState,
    },
    stateobserver::State,
};
pub use crate::io::Tid;

/// The publicly available hyperswarm DHT addresses
/// How many holepunch datagrams an attached socket keeps for its holder. See
/// [`Rpc::poll_holepunch`].
const HOLEPUNCH_INBOX_LEN: usize = 64;

pub const DEFAULT_BOOTSTRAP: [&str; 3] = [
    "node1.hyperdht.org:49737",
    "node2.hyperdht.org:49737",
    "node3.hyperdht.org:49737",
];

/// The command identifier for `Mutable` storage
pub const MUTABLE_STORE_CMD: usize = 1;
/// The command identifier for immutable storage
pub const IMMUTABLE_STORE_CMD: usize = 2;
/// The command identifier to (un)announce/lookup peers
pub const PEERS_CMD: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Error from compact_encoding: {0}")]
    CompactEncoding(EncodingError),
    #[error("IO Eror")]
    Io(#[from] std::io::Error),
    #[error("Invalid RPC command in message: {0}")]
    InvalidRpcCommand(u8),
    #[error("Incorrect message ID size. Expected 32. Error: {0}")]
    IncorrectMessageIdSize(TryFromSliceError),
    #[error("Error in libsodium's genric_hash function. Return value: {0}")]
    LibSodiumGenericHash(i32),
    #[error("RpcDhtBuilderError: {0}")]
    RpcDhtBuilder(#[from] RpcInnerBuilderError),
    #[error("RecvError: {0}")]
    Recv(#[from] RecvError),
    #[error("AddrParseError: {0}")]
    AddrParse(#[from] AddrParseError),
    #[error("Requests must have a 'to' field")]
    RequestRequiresToField,
    #[error("Ipv6 not supported")]
    Ipv6NotSupported,
    #[error("Error trying to send message to IoHandler")]
    RequestChannelSend(),
    #[error("Error building request. Missing field: {0}")]
    RequestBuilder(String),
    #[error("Request timed out after {0:?}")]
    Timeout(Duration),
}

pub type Result<T> = std::result::Result<T, Error>;

/// TODO make EncodingError impl Error trait
impl From<EncodingError> for Error {
    fn from(value: EncodingError) -> Self {
        Error::CompactEncoding(value)
    }
}

/// TODO in js this is de/encoded with c.uint which is for a variable sized unsigned integer.
// but it is always one byte. We use a u8 instead of a usize here. So there is a limit on 256
// commands.
#[derive(Copy, Debug, Clone, PartialEq)]
#[repr(u8)]
pub enum InternalCommand {
    Ping = 0,
    PingNat,
    FindNode,
    DownHint,
}

/// Query Commands
pub mod commands {
    use crate::Command;
    /// Ping
    pub const PING: Command = Command::Internal(crate::InternalCommand::Ping);
    /// Ping NAT
    pub const PING_NAT: Command = Command::Internal(crate::InternalCommand::PingNat);
    /// Find node
    pub const FIND_NODE: Command = Command::Internal(crate::InternalCommand::FindNode);
    /// Down hint
    pub const DOWN_HINT: Command = Command::Internal(crate::InternalCommand::DownHint);
}

impl Display for InternalCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use InternalCommand as Ic;
        write!(f, "COMMAND")?;
        match self {
            Ic::Ping => write!(f, "::Ping"),
            Ic::PingNat => write!(f, "::PingNat"),
            Ic::FindNode => write!(f, "::FindNode"),
            Ic::DownHint => write!(f, "::DownHint"),
        }
    }
}

impl From<InternalCommand> for Command {
    fn from(value: InternalCommand) -> Self {
        Command::Internal(value)
    }
}

#[derive(Copy, Debug, Clone, PartialEq)]
pub struct ExternalCommand(pub usize);

impl From<ExternalCommand> for Command {
    fn from(value: ExternalCommand) -> Self {
        Command::External(value)
    }
}

/// TODO This is encoded as u8 which might not always be true
#[derive(Copy, Debug, Clone, PartialEq)]
pub enum Command {
    Internal(InternalCommand),
    External(ExternalCommand),
}

impl Display for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Command::Internal(c) => write!(f, "Internal({})", c),
            Command::External(ExternalCommand(x)) => {
                // NB: magic numbers & strings here: the names and number values for external command are defined in the hyperdht
                // crate, which depends on this crate.The numbers & names are just copied here to
                // avoid doing something more complicated to get a nice Dislpay impl.
                // Alternatively we could do:
                // struct ExternalCommand(struct ExternalCommandKind( { number: usize, name:
                // 'static &str })
                // Display would do:
                // write(f, "External({})", ext_command_kind.name)
                let cmd_name = match x {
                    0 => "PEER_HANDSHAKE",
                    1 => "PEER_HOLEPUNCH",
                    2 => "FIND_PEER",
                    3 => "LOOKUP",
                    4 => "ANNOUNCE",
                    5 => "UNANNOUNCE",
                    mystery => &format!("??{mystery}??"),
                };
                write!(f, "External({cmd_name})")
            }
        }
    }
}

impl Command {
    fn encode(&self) -> u8 {
        match &self {
            Command::Internal(cmd) => *cmd as u8,
            Command::External(ExternalCommand(cmd)) => *cmd as u8,
        }
    }
}

impl TryFrom<u8> for InternalCommand {
    type Error = crate::Error;

    fn try_from(value: u8) -> std::result::Result<Self, Self::Error> {
        use InternalCommand as Ic;
        Ok(match value {
            0 => Ic::Ping,
            1 => Ic::PingNat,
            2 => Ic::FindNode,
            3 => Ic::DownHint,
            x => return Err(crate::Error::InvalidRpcCommand(x)),
        })
    }
}

fn thirty_two_random_bytes() -> [u8; 32] {
    let mut buff = [0; 32];
    let mut rng = StdRng::from_rng(OsRng).unwrap();
    rng.fill_bytes(&mut buff);
    buff
}

pub(crate) type QueryAndTid = (Option<QueryId>, Tid);

/// The wakers of everything currently polling one [`RpcInner`].
///
/// A node is normally polled from more than one place at once: its own queries and
/// requests each drive the state machine, and so does whoever consumes [`Rpc`] as a
/// `Stream`. A socket or timer only remembers the waker it was last polled with, so it is
/// polled with [`Wakers::fan_out`], which wakes all of them: otherwise a reply or a resend
/// deadline could land on a task that has finished and never polls again, while the one
/// actually waiting sleeps on.
#[derive(Debug, Default, Clone)]
struct Wakers(Arc<Mutex<Vec<Waker>>>);

impl Wakers {
    fn register(&self, waker: &Waker) {
        let mut wakers = self.0.lock().unwrap();
        if wakers.iter().any(|w| w.will_wake(waker)) {
            return;
        }
        wakers.push(waker.clone());
    }

    /// A woken task re-registers the next time it polls, so waking drains the set.
    fn wake_all(&self) {
        let wakers = std::mem::take(&mut *self.0.lock().unwrap());
        for waker in wakers {
            waker.wake()
        }
    }

    /// Wake everyone but the caller, which is about to check for itself anyway. Waking it
    /// too would just schedule a poll that finds what this one already found.
    fn wake_others(&self, current: &Waker) {
        let others = {
            let mut wakers = self.0.lock().unwrap();
            let (caller, others): (Vec<_>, Vec<_>) =
                wakers.drain(..).partition(|w| w.will_wake(current));
            *wakers = caller;
            others
        };
        for waker in others {
            waker.wake()
        }
    }

    /// A waker that wakes every registered poller.
    fn fan_out(&self) -> Waker {
        Waker::from(Arc::new(FanOut(self.clone())))
    }
}

struct FanOut(Wakers);

impl std::task::Wake for FanOut {
    fn wake(self: Arc<Self>) {
        self.0.wake_all();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_all();
    }
}

#[derive(Debug, derive_builder::Builder)]
#[builder(pattern = "owned")]
pub struct RpcInner {
    // TODO use message passing to update id's in IoHandler
    #[builder(default = "State::new(IdBytes::from(thirty_two_random_bytes()))")]
    pub id: State<IdBytes>,
    pub(crate) kbuckets: KBucketsTable<Node>,
    pub io: IoHandler,
    bootstrap_job: PeriodicJob,
    ping_job: PeriodicJob,
    /// The currently active (i.e. in-progress) queries.
    queries: QueryPool,
    /// Custom commands
    // TODO remove me
    #[expect(unused)]
    commands: HashSet<usize>,
    /// Events waiting to be handed to whoever polls [`Rpc`] as a `Stream`.
    queued_events: VecDeque<RpcEvent>,
    #[builder(field(ty = "Vec<SocketAddr>"))]
    bootstrap_nodes: Vec<SocketAddr>,
    bootstrapped: bool,
    down_hints_in_progress: Vec<(u16, IdBytes, Instant)>,
    /// Where to report how each request awaited by a [`RpcDhtRequestFuture`] ended: its
    /// reply, or the error it gave up with.
    pending_requests: BTreeMap<Tid, Sender<Result<Arc<InResponse>>>>,
    wakers: Wakers,
    /// [`Wakers::fan_out`] for `wakers`, made once.
    #[builder(setter(skip))]
    fan_out: Option<Waker>,
    /// Our own address, as the nodes we talk to report it back to us.
    nat: NatSampler,
    /// Whether this node may settle on an id once it knows its address. False when the
    /// caller asked for a node that stays ephemeral, or pinned its id explicitly.
    may_settle: bool,
    /// Whether strangers may be unable to reach this node. A firewalled node does not settle
    /// on an id, so it stays ephemeral and out of other nodes' routing tables, where it would
    /// only be a dead entry. See [`DhtConfig::firewalled`].
    firewalled: bool,
    /// Kept so the routing table can be rebuilt when the id changes.
    kbucket_pending_timeout: Duration,
    /// Set when the node settles on an id before it has finished bootstrapping. Every node
    /// it spoke to on the way met it as an id-less stranger and kept no record of it, so it
    /// has to go round once more and introduce itself.
    resettle_bootstrap: bool,
    /// The bootstrap query currently in flight, if any. Bootstrapping is single-flight:
    /// starting a second one concurrently means neither knows which of them is the round
    /// that introduced us under our settled id.
    bootstrap_query: Option<QueryId>,
    pending_queries: BTreeMap<QueryId, Sender<Arc<QueryResult>>>,
    pending_bootstrap: Option<Sender<Arc<Bootstrapped>>>,
    /// Holepunch datagrams that got through to each attached socket, oldest first, waiting
    /// for whoever holds the socket to take them with [`Rpc::poll_holepunch`].
    holepunch_inboxes: BTreeMap<SocketId, VecDeque<SocketAddr>>,
    pending_query_streams: BTreeMap<QueryId, mpsc::Sender<Arc<InResponse>>>,
}

#[derive(Clone)]
pub struct Rpc {
    inner: Arc<Mutex<RpcInner>>,
}

/// A handle to an [`Rpc`] node that does not keep it alive. See [`Rpc::downgrade`].
#[derive(Clone)]
pub struct WeakRpc {
    inner: std::sync::Weak<Mutex<RpcInner>>,
}

impl WeakRpc {
    /// The node, unless every [`Rpc`] handle to it has been dropped.
    pub fn upgrade(&self) -> Option<Rpc> {
        self.inner.upgrade().map(|inner| Rpc { inner })
    }
}

impl Rpc {
    /// A handle that can reach this node without keeping it alive.
    ///
    /// For things that may outlive the node but have to tell it something while it is still
    /// around, such as a socket detaching itself when its last user lets go.
    pub fn downgrade(&self) -> WeakRpc {
        WeakRpc {
            inner: Arc::downgrade(&self.inner),
        }
    }

    pub fn name(&self) -> String {
        self.inner.lock().unwrap().io.name().to_string()
    }

    pub async fn with_config(config: DhtConfig) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(RpcInner::with_config(config).await?)),
        })
    }

    pub fn is_ephemeral(&self) -> bool {
        self.inner.lock().unwrap().is_ephemeral()
    }
    /// Returns the local address that this listener is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.lock().unwrap().local_addr()
    }
    pub fn socket(&self) -> udx::UdxSocket {
        self.inner.lock().unwrap().socket()
    }

    /// Read and send on `socket` as well as the main one, the way a JS dht-rpc node handles
    /// messages from any socket it is handed.
    ///
    /// Requests sent from the returned id with [`OutRequestBuilder::socket`] are answered on
    /// it, requests arriving on it are dispatched like any other with
    /// [`CustomCommandRequest::socket`] set to it, and replies go back out on it. Its traffic
    /// is external: see [`SocketId`]. Holepunching is the user: each connection talks from a
    /// socket of its own so that it has a NAT mapping of its own.
    pub fn attach_socket(&self, socket: udx::UdxSocket) -> SocketId {
        let mut inner = self.inner.lock().unwrap();
        let id = inner.io.attach_socket(socket);
        inner.holepunch_inboxes.insert(id, VecDeque::new());
        // A task parked on this node has to poll it again to start reading the new socket.
        inner.wakers.wake_all();
        id
    }

    /// Stop using a socket from [`Rpc::attach_socket`] and drop this node's handle on it.
    ///
    /// Requests from it still awaiting a reply fail at once rather than timing out, and
    /// nothing queued to go out on it is sent.
    ///
    /// # Panics
    ///
    /// If `socket` is [`SocketId::MAIN`].
    pub fn detach_socket(&self, socket: SocketId) {
        let mut inner = self.inner.lock().unwrap();
        inner.holepunch_inboxes.remove(&socket);
        for tid in inner.io.detach_socket(socket) {
            // Dropping the sender is what fails the request's future.
            inner.pending_requests.remove(&tid);
        }
    }

    /// The next sender whose holepunch datagram got through to `socket`, an attached socket.
    /// See [`Incoming::Holepunch`].
    ///
    /// Drives the node while it waits, like a request future, so the holder of a socket hears
    /// its punches whether or not anything is consuming the node's events. `None` once the
    /// socket is detached, or for one that was never attached (including the main socket,
    /// where holepunches are dropped).
    pub fn poll_holepunch(&self, socket: SocketId, cx: &Context<'_>) -> Poll<Option<SocketAddr>> {
        let mut inner = self.inner.lock().unwrap();
        Pin::new(&mut *inner).poll_engine(cx);
        match inner.holepunch_inboxes.get_mut(&socket) {
            None => Poll::Ready(None),
            Some(inbox) => inbox
                .pop_front()
                .map_or(Poll::Pending, |from| Poll::Ready(Some(from))),
        }
    }
    pub fn is_bootstrapped(&self) -> bool {
        self.inner.lock().unwrap().is_bootstrapped()
    }

    pub fn new_tid(&self) -> Tid {
        self.inner.lock().unwrap().new_tid()
    }
    /// Returns the id used to identify this node.
    pub fn id(&self) -> IdBytes {
        self.inner.lock().unwrap().id()
    }
    pub fn reply_command(&self, resp: CommandQueryResponse) {
        self.inner.lock().unwrap().reply_command(resp)
    }

    /// Every node in the routing table, the one heard from most recently first.
    ///
    /// JS keeps `dht.nodes` in this order and NAT sampling walks it from `latest`: a node
    /// heard from a moment ago is the likeliest to answer now.
    pub fn nodes_by_recency(&self) -> Vec<Peer> {
        let mut inner = self.inner.lock().unwrap();
        let mut nodes: Vec<_> = inner
            .kbuckets
            .iter()
            .map(|entry| (entry.node.value.last_seen, entry.node.value.addr))
            .collect();
        nodes.sort_by(|(seen_a, _), (seen_b, _)| seen_b.cmp(seen_a));
        nodes.into_iter().map(|(_, addr)| Peer::new(addr)).collect()
    }

    /// The nodes this node bootstraps from, as configured.
    pub fn bootstrap_nodes(&self) -> Vec<SocketAddr> {
        self.inner.lock().unwrap().bootstrap_nodes.clone()
    }

    pub fn closer_nodes(&self, key: IdBytes) -> Vec<Peer> {
        self.inner.lock().unwrap().closer_nodes(key, K_VALUE.into())
    }

    /// Where other nodes see the main socket, once enough of their replies agree on it. JS's
    /// `dht.host` and `dht.port`.
    ///
    /// This is where replies reach us, not proof that anyone can reach us unsolicited: a NAT
    /// lets replies back through the mapping our request opened.
    pub fn own_address(&self) -> Option<SocketAddrV4> {
        self.inner.lock().unwrap().nat.addr()
    }

    /// Whether strangers may be unable to reach this node. See [`DhtConfig::firewalled`].
    pub fn is_firewalled(&self) -> bool {
        self.inner.lock().unwrap().firewalled
    }

    /// Record that strangers can reach this node, which lets it settle on an id. There is no
    /// way back, as in JS: a node never becomes firewalled again.
    pub fn clear_firewalled(&self) {
        let mut inner = self.inner.lock().unwrap();
        if !inner.firewalled {
            return;
        }
        inner.firewalled = false;
        inner.maybe_settle_id();
        // Settling starts a bootstrap round, which only moves when the node is polled.
        inner.wakers.wake_all();
    }

    /// Tell the node the address other nodes reach it on, settling its id immediately.
    ///
    /// Same purpose as [`DhtConfig::set_address`], for when the address isn't known until
    /// after the socket is bound - a bootstrap node on an ephemeral port learns its own
    /// port only from [`Rpc::local_addr`], and being the first node, has nobody to learn
    /// it from.
    pub fn set_address(&self, addr: SocketAddrV4) {
        let mut inner = self.inner.lock().unwrap();
        inner.nat.add(addr);
        inner.maybe_settle_id();
    }

    /// Join the network and resolve when done
    // TODO Error on timeout
    pub fn bootstrap(&self) -> BootstrapFuture {
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = self.inner.lock().unwrap();
            _ = inner.pending_bootstrap.insert(tx);
            inner.bootstrap();

            // check if already bootstrapped
            if inner.bootstrapped
                && inner.bootstrap_query.is_none() // this *should* be true always?
                && let Some(tx) = inner.pending_bootstrap.take()
            {
                let _ = tx.send(Arc::new(Bootstrapped {
                    stats: QueryStats::empty(),
                }));
            }
        }
        BootstrapFuture {
            inner: self.inner.clone(),
            rx,
        }
    }

    pub fn request(
        &self,
        command: Command,
        target: Option<IdBytes>,
        value: Option<Vec<u8>>,
        destination: Peer,
        token: Option<[u8; 32]>,
    ) -> RpcDhtRequestFuture {
        let (tx, rx) = oneshot::channel();

        let tid = {
            let mut inner = self.inner.lock().unwrap();
            let mut o = OutRequestBuilder::new(destination, command);
            if let Some(target) = target {
                o = o.target(target);
            }
            if let Some(value) = value {
                o = o.value(value);
            }
            if let Some(token) = token {
                o = o.token(token);
            }

            let tid = inner.request(o);
            inner.store_tid_sender(tid, tx);
            tid
        };

        // Create a future that polls RpcDht for events and waits for the response
        RpcDhtRequestFuture::new(self.inner.clone(), tid, rx)
    }
    pub fn request_from_builder(&self, o: OutRequestBuilder) -> RpcDhtRequestFuture {
        let (tx, rx) = oneshot::channel();

        let tid = {
            let mut inner = self.inner.lock().unwrap();
            let tid = inner.request(o);
            inner.store_tid_sender(tid, tx);
            tid
        };
        // Create a future that polls RpcDht for events and waits for the response
        RpcDhtRequestFuture::new(self.inner.clone(), tid, rx)
    }
    /// Forward `request` to `to` with a new `value`, as JS dht-rpc's `req.relay` does. Sent once
    /// and never resent. See [`IoHandler::relay`](io::IoHandler::relay).
    ///
    /// `socket` is the socket to send from: normally the one the request arrived on.
    pub fn relay(
        &self,
        request: &RequestMsgData,
        value: Vec<u8>,
        to: &Peer,
        socket: SocketId,
    ) -> tokio::sync::oneshot::Receiver<()> {
        self.inner
            .lock()
            .unwrap()
            .io
            .relay(request, value, to, socket)
    }
    /// Reply to a request.
    ///
    /// `closer_nodes` is what lets the requester's query keep walking: the peers in it are
    /// the only candidates its iterator ever gains. Pass `None` to send the closest nodes
    /// this node knows to the request's target, which is what a handler answering a query
    /// wants and what JS dht-rpc's `req.reply()` does. Pass `Some` to say exactly who to
    /// name - `Some(vec![])` for none at all, which suits a reply that isn't part of a
    /// query walk.
    ///
    /// `socket` is the socket to send from. JS replies from the socket the request arrived on
    /// unless told otherwise, so pass [`CustomCommandRequest::socket`] unless there is a reason
    /// not to.
    pub fn respond(
        &self,
        request: &RequestMsgData,
        value: Option<Vec<u8>>,
        closer_nodes: Option<Vec<Peer>>,
        peer: &Peer,
        socket: SocketId,
    ) -> crate::Result<tokio::sync::oneshot::Receiver<()>> {
        let mut inner = self.inner.lock().unwrap();
        let closer_nodes = match (closer_nodes, request.target) {
            (Some(nodes), _) => nodes,
            (None, Some(target)) => inner.closer_nodes(IdBytes::from(target), K_VALUE.into()),
            // Nothing to be closer to.
            (None, None) => vec![],
        };
        inner
            .io
            .response(request, value, closer_nodes, peer, socket)
    }

    pub async fn ping(&self, peer: Peer) -> Result<Arc<InResponse>> {
        self.request(
            Command::Internal(InternalCommand::Ping),
            None,
            None,
            peer,
            None,
        )
        .await
    }

    pub fn query(&self, args: QueryArgs) -> QueryNext {
        const QUERY_STREAM_CHANNEL_SIZE: usize = 1024;
        let (parts_tx, parts_rx) = mpsc::channel(QUERY_STREAM_CHANNEL_SIZE);
        let (result_tx, result_rx) = oneshot::channel();

        {
            let mut inner = self.inner.lock().unwrap();
            let qid = inner.query(args);
            inner.store_qid_stream_sender(qid, parts_tx);
            inner.store_qid_sender(qid, result_tx);
        };

        QueryNext {
            inner: self.inner.clone(),
            parts_rx,
            result_rx,
        }
    }
}

impl Stream for Rpc {
    type Item = RpcEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut inner = self.inner.lock().unwrap();
        Stream::poll_next(Pin::new(&mut *inner), cx)
    }
}

#[derive(Debug)]
pub struct QueryArgs {
    command: Command,
    target: IdBytes,
    value: Option<Vec<u8>>,
    commit: Option<Commit>,
    closest_nodes: Option<Vec<Peer>>,
}

impl QueryArgs {
    pub fn new(command: Command, target: IdBytes) -> Self {
        Self {
            command,
            target,
            value: None,
            commit: None,
            closest_nodes: None,
        }
    }
    pub fn value(mut self, value: Vec<u8>) -> Self {
        self.value = Some(value);
        self
    }
    pub fn commit(mut self, value: Commit) -> Self {
        self.commit = Some(value);
        self
    }
    pub fn closest_nodes(mut self, value: Vec<Peer>) -> Self {
        self.closest_nodes = Some(value);
        self
    }
}

#[derive(Debug)]
pub struct QueryNext {
    inner: Arc<Mutex<RpcInner>>,
    parts_rx: mpsc::Receiver<Arc<InResponse>>,
    result_rx: Receiver<Arc<QueryResult>>,
}

impl Stream for QueryNext {
    type Item = Arc<InResponse>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        {
            let mut inner = self.inner.lock().unwrap();
            Pin::new(&mut *inner).poll_engine(cx);
        }
        Pin::new(&mut self.parts_rx).poll_next(cx)
    }
}
impl Future for QueryNext {
    type Output = Result<Arc<QueryResult>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        {
            let mut inner = self.inner.lock().unwrap();
            Pin::new(&mut *inner).poll_engine(cx);
        }
        Pin::new(&mut self.result_rx).poll(cx).map_err(Error::Recv)
    }
}

macro_rules! future_poller {
    ($self:expr, $cx:expr) => {{
        // Drive the node so our reply can arrive. Events it turns up stay queued for the
        // `Stream` consumer - they are not ours to take.
        {
            let mut inner = $self.inner.lock().unwrap();
            Pin::new(&mut *inner).poll_engine($cx);
        }
        Pin::new(&mut $self.rx).poll($cx).map_err(Error::Recv)
    }};
}

pub struct BootstrapFuture {
    inner: Arc<Mutex<RpcInner>>,
    rx: Receiver<Arc<Bootstrapped>>,
}

impl Future for BootstrapFuture {
    type Output = Result<Arc<Bootstrapped>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        future_poller!(self, cx)
    }
}

/// A future that polls RpcDht for events while waiting for a specific response.
#[derive(Debug)]
///
/// It ends when the node hears back or gives up: a reply, [`Error::Timeout`] once the request
/// has been sent as many times as it may be, or [`Error::Recv`] if the socket it was
/// sent from is detached first.
pub struct RpcDhtRequestFuture {
    inner: Arc<Mutex<RpcInner>>,
    tid: Tid,
    rx: Receiver<Result<Arc<InResponse>>>,
}

impl Future for RpcDhtRequestFuture {
    type Output = Result<Arc<InResponse>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        {
            // Drive the node so our reply can arrive, leaving any events it turns up queued
            // for the `Stream` consumer, as `future_poller!` does. Popping one here would drop
            // it: an incoming request never answered, a holepunch never seen.
            let mut inner = self.inner.lock().unwrap();
            Pin::new(&mut *inner).poll_engine(cx);
        }

        // No timer of our own: the node times the request out and tells us, and its resend
        // timer is what wakes us to let it.
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(Ok(outcome)) => Poll::Ready(outcome),
            Poll::Ready(Err(e)) => Poll::Ready(Err(Error::Recv(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl RpcDhtRequestFuture {
    pub fn new(
        inner: Arc<Mutex<RpcInner>>,
        tid: Tid,
        rx: Receiver<Result<Arc<InResponse>>>,
    ) -> Self {
        Self { inner, tid, rx }
    }
    pub fn tid(&self) -> Tid {
        self.tid
    }
}

#[derive(Debug)]
pub struct DhtConfig {
    pub kbucket_pending_timeout: Duration,
    pub local_id: Option<[u8; 32]>,
    pub commands: HashSet<usize>,
    pub query_config: QueryConfig,
    pub io_config: IoConfig,
    pub bootstrap_interval: Duration,
    pub ping_interval: Duration,
    pub connection_idle_timeout: Duration,
    pub adaptive: bool,
    pub bootstrap_nodes: Vec<SocketAddr>,
    pub socket: Option<MessageDataStream>,
    /// This node's own address, when it is already known rather than something to be
    /// learned from other nodes. See [`DhtConfig::set_address`].
    pub address: Option<SocketAddrV4>,
    /// Whether a crate layered on top may fill an empty `bootstrap_nodes` in with its own
    /// defaults. Cleared by [`DhtConfig::empty_bootstrap_nodes`], so that "join no
    /// network" stays distinguishable from "no preference".
    pub allow_default_bootstrap: bool,
    /// Makes the extra sockets a connection talks from, for holepunching. `rpc` never calls
    /// it: it is here so that one config describes the whole node, and so a test can put
    /// those sockets on the same simulated network as [`DhtConfig::socket`].
    pub socket_factory: SocketFactory,
    /// Whether strangers may be unable to reach this node, JS's `firewalled` option. A
    /// firewalled node stays ephemeral until [`Rpc::clear_firewalled`]. `rpc` cannot find
    /// out on its own (it would need a socket that never sends), so hyperdht checks and
    /// clears it. Defaults to `true`, as in JS; a node known to be reachable, such as a
    /// bootstrap node or one on a test network, says so with [`DhtConfig::set_firewalled`].
    pub firewalled: bool,
    /// Whether hyperdht checks, once bootstrapped, if strangers can reach this node, and so
    /// whether it may stop considering itself firewalled. `false` keeps it firewalled as
    /// assumed: a test can then take the holepunching path on loopback, where the check
    /// would pass. See [`DhtConfig::assume_firewalled`]. `rpc` never reads it.
    pub check_firewall: bool,
    /// How long a firewalled node waits before checking again, in case its network changed
    /// or the first check lost its packets. Later checks wait three times as long, and are
    /// skipped while the node's external host stays the same. JS's `STABLE_TICKS` and
    /// `MORE_STABLE_TICKS`: 20 and 60 minutes. `rpc` never reads it.
    pub firewall_recheck_interval: Duration,
    /// Whether hyperdht shares this node's private addresses in its handshakes and, as a client
    /// behind the same NAT as the server, connects over them instead of punching. JS's
    /// `localConnection` (client) and `shareLocalAddress` (server) options, both on by default.
    /// See [`DhtConfig::no_local_connection`]. `rpc` never reads it.
    pub local_connection: bool,
}

/// Makes a fresh socket each time it is asked. See [`DhtConfig::socket_factory`].
#[derive(Clone)]
pub struct SocketFactory(Arc<dyn Fn() -> std::io::Result<udx::UdxSocket> + Send + Sync>);

impl SocketFactory {
    pub fn new(
        make_socket: impl Fn() -> std::io::Result<udx::UdxSocket> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(make_socket))
    }

    pub fn make_socket(&self) -> std::io::Result<udx::UdxSocket> {
        (self.0)()
    }
}

/// Binds every interface on a port the OS picks, as JS hyperdht's socket pool does.
impl Default for SocketFactory {
    fn default() -> Self {
        Self::new(|| udx::UdxSocket::bind("0.0.0.0:0"))
    }
}

impl std::fmt::Debug for SocketFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SocketFactory")
    }
}

impl Default for DhtConfig {
    fn default() -> Self {
        DhtConfig {
            kbucket_pending_timeout: Duration::from_secs(60),
            local_id: None,
            commands: Default::default(),
            query_config: Default::default(),
            ping_interval: Duration::from_secs(40),
            bootstrap_interval: Duration::from_secs(320),
            connection_idle_timeout: Duration::from_secs(10),
            adaptive: false,
            bootstrap_nodes: Vec::new(),
            socket: None,
            address: None,
            allow_default_bootstrap: true,
            io_config: Default::default(),
            socket_factory: Default::default(),
            firewalled: true,
            check_firewall: true,
            firewall_recheck_interval: Duration::from_secs(20 * 60),
            local_connection: true,
        }
    }
}

impl DhtConfig {
    /// Create a new UDP socket and attempt to bind it to the addr provided.
    pub fn bind<A: ToSocketAddrs>(mut self, addr: A) -> crate::Result<Self> {
        self.socket = Some(MessageDataStream::bind(addr)?);
        Ok(self)
    }
    pub fn add_bootstrap_node<A: Into<SocketAddr>>(mut self, addr: A) -> Self {
        self.bootstrap_nodes.push(addr.into());
        self
    }
    /// Tell the node the address other nodes reach it on, instead of leaving it to work
    /// that out from what they report back.
    ///
    /// A node's id is the hash of this address, so a node that nobody talks to first -
    /// a bootstrap node - can never learn it on its own and needs to be told. This is the
    /// equivalent of the `_nat.add(host, port)` in JS dht-rpc's `DHT.bootstrapper`, and like
    /// that bootstrapper's `firewalled: false`, the node is taken to be reachable on it: it
    /// is not firewalled, and settles on its id at once. [`Rpc::set_address`] only records
    /// the address.
    pub fn set_address(mut self, addr: SocketAddrV4) -> Self {
        self.address = Some(addr);
        self.firewalled = false;
        self
    }
    pub fn empty_bootstrap_nodes(mut self) -> Self {
        self.bootstrap_nodes = vec![];
        self.allow_default_bootstrap = false;
        self
    }
    /// Set the nodes to bootstrap from
    pub fn set_bootstrap_nodes<T: ToSocketAddrs>(mut self, addresses: &[T]) -> Self {
        let mut bootstrap_nodes = vec![];

        for addrs in addresses {
            if let Ok(addrs) = addrs.to_socket_addrs() {
                for addr in addrs {
                    bootstrap_nodes.push(addr)
                }
            }
        }
        self.bootstrap_nodes = bootstrap_nodes;
        self
    }

    /// Register all commands to listen to.
    pub fn register_commands(mut self, cmds: &[usize]) -> Self {
        for cmd in cmds {
            self.commands.insert(*cmd);
        }
        self
    }

    /// Set `ephemeral` value. When `true` this node won't expose its `id` to remote peer, so other peers do not add us to the peer list.
    pub fn set_ephemeral(mut self, ephemeral: bool) -> Self {
        self.io_config.ephemeral = ephemeral;
        self
    }
    /// Say whether strangers may be unable to reach this node. See [`DhtConfig::firewalled`].
    pub fn set_firewalled(mut self, firewalled: bool) -> Self {
        self.firewalled = firewalled;
        self
    }
    /// Never check whether this node is reachable, so it stays firewalled and its connections
    /// holepunch whatever the network. JS gets the same from a node with `ephemeral: true`
    /// (no adaptive checks) and `quickFirewall: false` (none during bootstrap).
    pub fn assume_firewalled(mut self) -> Self {
        self.check_firewall = false;
        self
    }
    /// Neither share private addresses nor connect over them, so that peers on one host or one
    /// network punch, as JS's `localConnection: false`. On loopback every peer shares a host,
    /// so a test of punching needs this. See [`DhtConfig::local_connection`].
    pub fn no_local_connection(mut self) -> Self {
        self.local_connection = false;
        self
    }
}

impl RpcInner {
    fn store_tid_sender(&mut self, tid: Tid, tx: Sender<Result<Arc<InResponse>>>) {
        self.pending_requests.insert(tid, tx);
    }
    fn store_qid_sender(&mut self, qid: QueryId, tx: Sender<Arc<QueryResult>>) {
        self.pending_queries.insert(qid, tx);
    }
    fn store_qid_stream_sender(&mut self, qid: QueryId, tx: mpsc::Sender<Arc<InResponse>>) {
        self.pending_query_streams.insert(qid, tx);
    }

    /// Drive the state machine forward, queueing anything it produces.
    ///
    /// Events are pushed onto [`RpcInner::queued_events`] rather than returned, because
    /// there are two kinds of caller: the `Stream` impl, which wants the events, and the
    /// query, request and bootstrap futures, which only need the state machine to move.
    /// Handing an event to one of the latter would drop it - and a dropped
    /// [`RpcEvent::CustomRequest`] is an incoming request that never gets answered.
    fn poll_engine(self: Pin<&mut Self>, cx: &Context<'_>) {
        let pin = self.get_mut();
        let now = Instant::now();
        pin.wakers.register(cx.waker());
        let queued_before = pin.queued_events.len();
        // Sockets and timers are polled for every poller at once. See `Wakers`.
        let fan_out = pin
            .fan_out
            .get_or_insert_with(|| pin.wakers.fan_out())
            .clone();
        let fan_out_cx = &mut Context::from_waker(&fan_out);

        if let Poll::Ready(()) = pin.bootstrap_job.poll(fan_out_cx, now)
            && pin.kbuckets.iter().count() < 20
        {
            debug!("next bootstrap_job running");
            pin.bootstrap();
        }

        if let Poll::Ready(()) = pin.ping_job.poll(fan_out_cx, now) {
            pin.ping_some();
        }

        loop {
            // Look for a sent/received message
            if let Poll::Ready(Some(event)) = Stream::poll_next(Pin::new(&mut pin.io), fan_out_cx) {
                if let Ok(Some(e)) = pin.inject_event(event) {
                    pin.queued_events.push_back(e);
                }
                continue;
            }

            match pin.queries.poll(now, fan_out.clone()) {
                QueryPoolEvent::Commit((query, cev)) => {
                    use commit::{Commit as C, CommitEvent as E, Progress as P};
                    // TODO add all commit handlers
                    match cev {
                        E::AutoStart((_, _)) => {
                            let tids = pin.default_commit(&query);
                            query.write().unwrap().commit =
                                C::Auto(P::AwaitingReplies(BTreeSet::from_iter(tids)))
                        }
                        E::CustomStart((tx_commit_messages, _)) => {
                            pin.queued_events.push_back(RpcEvent::ReadyToCommit {
                                query,
                                tx_commit_messages,
                            });
                        }
                        E::SendRequests((commits, _)) => {
                            for msg in commits {
                                match msg {
                                    CommitMessage::Send(cr) => {
                                        let (_, tid) = pin.io.request(
                                            cr.command,
                                            cr.target,
                                            cr.value,
                                            cr.peer.into(),
                                            Some(cr.query_id),
                                            Some(cr.token),
                                        );
                                        if let C::Custom(prog @ P::Sending(_)) =
                                            &mut query.write().unwrap().commit
                                        {
                                            prog.sent_tid(tid);
                                        }
                                    }
                                    CommitMessage::Done => {
                                        match &mut query.write().unwrap().commit {
                                            C::Custom(prog @ P::Sending(_)) => {
                                                // Done should only be emitted last. Any
                                                // further rquests sent with `Send` are
                                                // dropped
                                                prog.transition_to_awaiting();
                                                if prog.all_replies_recieved() {
                                                    // if we'd already recieved all replies,
                                                    // we're done
                                                    *prog = Progress::Done;
                                                }
                                            }
                                            _ => {
                                                // We expect that only `Custom` sends
                                                // SendRequests. and only sends Done while
                                                // in `Sending`
                                                todo!()
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        E::Done => {
                            todo!("Commit Done!")
                        }
                    }
                }
                QueryPoolEvent::Waiting(Some((query, event))) => {
                    let id = query.read().unwrap().id();
                    pin.inject_query_event(id, event);
                }
                QueryPoolEvent::Finished(q) => {
                    trace!(
                        "QueryPoolEvent::Finished. Query::id = {:?}",
                        q.try_read().map(|x| x.id)
                    );
                    if let Some(event) = pin.query_finished(&q) {
                        pin.queued_events.push_back(event);
                    }
                }
                QueryPoolEvent::Timeout(q) => {
                    let event = pin.query_timeout(&q);
                    trace!("{event:#?}");
                    if let Some(event) = event {
                        pin.queued_events.push_back(event);
                    }
                }
                QueryPoolEvent::Waiting(None) | QueryPoolEvent::Idle => break,
            }
        }

        // Whatever turned up belongs to the `Stream` consumer, which is often not the task
        // that drove us here. Only that task knows how to answer a request.
        if pin.queued_events.len() > queued_before {
            pin.wakers.wake_others(cx.waker());
        }
    }

    fn enque_stream_event(&mut self, event: RpcEvent) {
        self.queued_events.push_back(event);
        self.wakers.wake_all();
    }

    /// Note the address a peer reported seeing us at, and settle on an id if the answers
    /// we have now agree.
    fn sample_own_address(&mut self, to: &Peer) {
        let SocketAddr::V4(addr) = to.addr else {
            // An id is the hash of a v4 address; there is nothing to derive from a v6 one.
            return;
        };
        self.nat.add(addr);
        self.maybe_settle_id();
    }

    fn maybe_settle_id(&mut self) {
        if !self.may_settle || self.firewalled {
            return;
        }
        let Some(addr) = self.nat.addr() else {
            return;
        };
        let id = IdBytes::from(cenc::calculate_peer_id(&Peer::new(SocketAddr::V4(addr))));
        if id == self.id.get() && !self.io.is_ephemeral() {
            return;
        }
        self.settle_on_id(id, addr);
    }

    /// Take up the id derived from `addr` and rebuild everything keyed on the old one.
    ///
    /// Until this happens a node answers without an id, which is what keeps it out of
    /// other nodes' routing tables: they check that a claimed id really is the hash of the
    /// address it came from (`validate_id`), so a node that guessed would just be ignored.
    fn settle_on_id(&mut self, id: IdBytes, addr: SocketAddrV4) {
        debug!(
            addr =? addr,
            id =? id,
            was_ephemeral = self.io.is_ephemeral(),
            "settling on an id derived from our own address"
        );

        self.id.set(id);
        self.io.refresh_id();
        self.io.set_ephemeral(false);
        self.queries.set_local_id(id);

        // Distance is measured from our id, so every bucket a node sits in is decided by
        // an id that just changed. Rebuild around the new one rather than leave the table
        // sorted by an id we no longer have.
        let mut old = std::mem::replace(
            &mut self.kbuckets,
            KBucketsTable::new(id, self.kbucket_pending_timeout),
        );
        let nodes: Vec<(IdBytes, Node)> = old
            .iter()
            .map(|entry| (*entry.node.key, entry.node.value.clone()))
            .collect();
        for (key, node) in nodes {
            if key == id {
                continue;
            }
            if let Entry::Absent(entry) = self.kbuckets.entry(&key) {
                let _ = entry.insert(node, NodeStatus::Connected);
            }
        }

        // Nobody can route to us under an id they have never seen, so go around again.
        if self.bootstrapped {
            self.bootstrap();
        } else {
            self.resettle_bootstrap = true;
        }
    }
    pub async fn with_config(config: DhtConfig) -> crate::Result<Self> {
        // A node's id is the hash of its address, and it does not know its address yet -
        // NAT means it cannot just read it off the socket. So it starts on a random id,
        // like JS dht-rpc does, and stays ephemeral (claiming no id on the wire) until it
        // has heard its address back from enough other nodes to settle on one.
        //
        // A caller that pins `local_id` is overriding all of that, so take them at their
        // word and never re-derive it.
        let pinned_id = config.local_id.is_some();
        let bites = config.local_id.unwrap_or_else(thirty_two_random_bytes);
        let id_bytes = IdBytes::from(bites);
        let local_id = id_bytes;
        let id = State::new(local_id);

        let socket = config
            .socket
            .map(Result::Ok)
            .unwrap_or_else(MessageDataStream::default_bind)?;

        let stays_ephemeral = config.io_config.ephemeral;
        let mut io_config = config.io_config;
        io_config.ephemeral = stays_ephemeral || !pinned_id;
        let io = IoHandler::new(id.view(), socket, io_config);

        let mut dht = Self {
            id,
            kbuckets: KBucketsTable::new(local_id, config.kbucket_pending_timeout),
            io,
            bootstrap_job: PeriodicJob::new(config.bootstrap_interval),
            ping_job: PeriodicJob::new(config.ping_interval),
            queries: QueryPool::new(local_id, config.query_config),
            commands: config.commands,
            queued_events: Default::default(),
            bootstrap_nodes: config.bootstrap_nodes,
            bootstrapped: false,
            down_hints_in_progress: Vec::new(),
            pending_requests: Default::default(),
            wakers: Default::default(),
            fan_out: None,
            nat: NatSampler::default(),
            may_settle: !stays_ephemeral && !pinned_id,
            firewalled: config.firewalled,
            kbucket_pending_timeout: config.kbucket_pending_timeout,
            resettle_bootstrap: false,
            bootstrap_query: None,
            pending_queries: Default::default(),
            pending_bootstrap: Default::default(),
            holepunch_inboxes: Default::default(),
            pending_query_streams: Default::default(),
        };

        // A node nobody talks to first can never learn its address by listening, so a
        // bootstrap node has to be told what it is.
        if let Some(addr) = config.address {
            dht.nat.add(addr);
            dht.maybe_settle_id();
        }

        dht.bootstrap();
        Ok(dht)
    }

    pub fn is_ephemeral(&self) -> bool {
        self.io.is_ephemeral()
    }

    /// Returns the local address that this listener is bound to.
    pub fn local_addr(&self) -> crate::Result<SocketAddr> {
        self.io.local_addr()
    }
    pub fn socket(&self) -> udx::UdxSocket {
        self.io.socket()
    }
    pub fn bootstrap(&mut self) {
        // Already introducing ourselves. A second concurrent round would race the first
        // over which of them gets to declare the bootstrap done.
        if self.bootstrap_query.is_some() {
            return;
        }
        if !self.bootstrap_nodes.is_empty() {
            let target = self.id.get();
            let peers = self
                .kbuckets
                .closest(&target)
                .take(usize::from(K_VALUE))
                .map(|e| PeerId::new(e.node.value.addr, e.node.key))
                .collect::<Vec<_>>();
            let bootstrap_nodes: Vec<Peer> = self.bootstrap_nodes.iter().map(Peer::from).collect();
            self.bootstrap_query = Some(self.queries.bootstrap(target, peers, bootstrap_nodes));
        } else if !self.bootstrapped {
            let e = Arc::new(Bootstrapped {
                stats: QueryStats::empty(),
            });
            if let Some(tx) = self.pending_bootstrap.take() {
                _ = tx.send(e.clone());
            }

            self.enque_stream_event(RpcEvent::Bootstrapped(e));
            self.bootstrapped = true;
        }
    }

    pub fn is_bootstrapped(&self) -> bool {
        self.bootstrapped
    }

    #[instrument(skip(self, args))]
    pub fn query(&mut self, args: QueryArgs) -> QueryId {
        // Use routing table peers for QueryTable (commit tracking)
        let peers = self
            .kbuckets
            .closest(&args.target)
            .take(usize::from(K_VALUE))
            .map(|e| PeerId::new(e.node.value.addr, e.node.key))
            .collect::<Vec<_>>();

        // Use closest_nodes if provided, otherwise fall back to bootstrap_nodes
        let bootstrap: Vec<Peer> = args
            .closest_nodes
            .unwrap_or_else(|| self.bootstrap_nodes.iter().map(Peer::from).collect());

        let commit = args.commit.unwrap_or(Commit::No);

        self.queries.add_stream(
            args.command,
            peers,
            args.target,
            args.value,
            bootstrap,
            commit,
        )
    }

    pub fn request(&mut self, req: OutRequestBuilder) -> Tid {
        self.io.request_from_builder(req).1
    }

    pub fn ping(&mut self, peer: &Peer) -> QueryAndTid {
        self.io.request(
            Command::Internal(InternalCommand::Ping),
            None,
            None,
            peer.clone(),
            None,
            None,
        )
    }

    fn ping_some(&mut self) -> Vec<QueryAndTid> {
        let cnt = if self.queries.len() > 2 { 3 } else { 5 };
        let now = Instant::now();
        let mut out = vec![];
        let ping_interval = self.ping_job.interval;
        for peer in self
            .kbuckets
            .iter()
            .filter_map(|entry| {
                if now > entry.node.value.last_seen + ping_interval {
                    Some(Peer::from(entry.node.value.addr))
                } else {
                    None
                }
            })
            .take(cnt)
            .collect::<Vec<_>>()
        {
            out.push(self.ping(&peer));
        }
        out
    }

    /// Handle the event generated from the underlying IO
    fn inject_event(&mut self, event: IoHandlerEvent) -> Result<Option<RpcEvent>> {
        match event {
            IoHandlerEvent::OutResponse { .. } => {}
            IoHandlerEvent::OutSocketErr { .. } => {}
            IoHandlerEvent::InRequest {
                message,
                peer,
                socket,
            } => {
                return self.on_request(message, peer, socket);
            }
            IoHandlerEvent::InMessageErr { .. } => {}
            IoHandlerEvent::InSocketErr { .. } => {}
            IoHandlerEvent::InResponseBadRequestId { message, peer } => {
                // Most often a late reply to a request that has already timed out. JS
                // ignores these too.
                debug!(tid = message.tid, peer =? peer, "reply matches no in-flight request");
            }
            IoHandlerEvent::OutRequest { .. } => {
                // sent a request
            }
            IoHandlerEvent::InResponse(resp) => {
                self.on_response(resp);
            }
            IoHandlerEvent::RequestTimeout {
                message,
                query_id,
                socket,
                waited,
            } => {
                self.on_request_timeout(&message, query_id, socket, waited);
            }
            IoHandlerEvent::ChanneledResponse(tid) => {
                trace!(tid = tid, "Passed io response through channel")
            }
            IoHandlerEvent::InHolepunch { socket, from } => {
                // The main socket is the node, and nothing punches through to a node: it is
                // either reachable or it takes part in punching from a socket of its own.
                // JS dht-rpc ignores these too (`rpc/index.js:118`).
                if socket == SocketId::MAIN {
                    trace!(from =? from, "ignoring a holepunch datagram on the main socket");
                    return Ok(None);
                }
                // Kept for the socket's holder, who takes them with `Rpc::poll_holepunch`
                // whether or not anyone is consuming the node's events. A punch only has to
                // get through once, so a holder that has fallen far behind loses the oldest.
                if let Some(inbox) = self.holepunch_inboxes.get_mut(&socket) {
                    if inbox.len() == HOLEPUNCH_INBOX_LEN {
                        inbox.pop_front();
                    }
                    inbox.push_back(from);
                    self.wakers.wake_all();
                }
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// Process a response.
    #[instrument(skip_all)]
    fn on_response(&mut self, resp_data: Arc<InResponse>) {
        if let Some(tx) = self.pending_requests.remove(&resp_data.request.tid) {
            let _ = tx
                .send(Ok(resp_data.clone()))
                .inspect_err(|e| error!("Failed to send result to pending request: {e:?}"));
        }
        // An attached socket's traffic is external: its `to` is that socket's address, not
        // ours, and a peer met through it is a connection's business, not the routing
        // table's. JS draws the same line in `_addNodeFromNetwork(!external, ..)`.
        if resp_data.socket != SocketId::MAIN {
            return;
        }

        // A reply's `to` is where the responder actually saw our packet come from, which
        // makes it the one trustworthy report of our own address.
        self.sample_own_address(&resp_data.response.to);

        if let Some(id) = validate_id(&resp_data.response.id, &resp_data.peer) {
            self.add_node(
                id,
                resp_data.peer.clone(),
                None,
                Some(SocketAddr::from(&resp_data.response.to)),
            );
        }
        match resp_data.query_id {
            Some(query_id) => {
                if let Some(query) = self.queries.get(&query_id) {
                    if let Some(resp) = query.write().unwrap().inject_response(resp_data) {
                        // TODO remove ResponoseResult here and relpace downstream with
                        // QueryResponse
                        self.enque_stream_event(RpcEvent::ResponseResult(Ok(
                            ResponseOk::Response(resp.clone()),
                        )));
                        self.enque_stream_event(RpcEvent::QueryResponse(resp.clone()));
                        if let Some(tx) = self.pending_query_streams.get(&query_id) {
                            let _ = tx.clone().try_send(resp.clone()).inspect_err(|e| {
                                error!("Failed to send response to query stream: {e:?}")
                            });
                        }
                    }
                } else {
                    debug!(
                        "Recieved response for missing query with id: {:?}. It could have been removed already",
                        resp_data.query_id
                    );
                }
            }
            None => match resp_data.request.command {
                Command::Internal(InternalCommand::Ping) => {
                    self.on_pong(&resp_data.response, resp_data.peer.clone());
                }
                // Whoever asked has it already, through `pending_requests` above. It is meant
                // to arrive on another socket, so one here came back through a mapping, which
                // is the firewall check's business, not the node's.
                Command::Internal(InternalCommand::PingNat) => {}
                Command::External(_) => {
                    self.enque_stream_event(RpcEvent::ResponseResult(Ok(ResponseOk::Response(
                        resp_data,
                    ))));
                }
                Command::Internal(_) => {
                    todo!("I think this happens whene there is request that should be a query")
                }
            },
        }
    }

    /// A request went unanswered. Like JS `_ontimeout`, the node it went to leaves the
    /// routing table: it is most likely gone, and we would otherwise keep handing it out.
    ///
    /// Whoever is awaiting it hears [`Error::Timeout`] now, rather than waiting on a timer of
    /// their own.
    ///
    /// A request from an attached socket leaves the routing table alone, like the rest of that
    /// socket's traffic: it may have been sent only once, and a node that misses one datagram
    /// is not therefore gone.
    fn on_request_timeout(
        &mut self,
        request: &RequestMsgData,
        query_id: Option<QueryId>,
        socket: SocketId,
        waited: Duration,
    ) {
        if let Some(tx) = self.pending_requests.remove(&request.tid) {
            let _ = tx.send(Err(Error::Timeout(waited)));
        }
        if let Some(query) = query_id.and_then(|id| self.queries.get(&id)) {
            query.write().unwrap().on_timeout(request);
        }
        if socket == SocketId::MAIN {
            self.remove_peer(&IdBytes::from(cenc::calculate_peer_id(&request.to)));
        }
    }

    /// Handle an incoming request.
    ///
    /// Eventually send a response.
    fn on_request(
        &mut self,
        request: RequestMsgData,
        peer: Peer,
        socket: SocketId,
    ) -> Result<Option<RpcEvent>> {
        // External traffic stays out of the routing table. See `on_response`.
        if socket == SocketId::MAIN
            && let Some(id) = validate_id(&request.id, &peer)
        {
            self.add_node(id, peer.clone(), None, Some(SocketAddr::from(&request.to)));
        }

        match request.command {
            Command::Internal(cmd) => match cmd {
                InternalCommand::Ping => self.on_ping(&request, &peer, socket),
                InternalCommand::FindNode => self.on_find_node(&request, &peer, socket),
                InternalCommand::PingNat => self.on_ping_nat(&request, peer, socket),
                InternalCommand::DownHint => self.on_down_hint(&request, peer, socket),
            },
            Command::External(command) => {
                return Ok(Some(RpcEvent::CustomRequest(CustomCommandRequest {
                    request: Box::new(request),
                    peer,
                    command,
                    socket,
                })));
            }
        }
        Ok(None)
    }

    fn add_node(
        &mut self,
        id: IdBytes,
        peer: Peer,
        roundtrip_token: Option<Vec<u8>>,
        to: Option<SocketAddr>,
    ) {
        match self.kbuckets.entry(&id) {
            Entry::Present(mut entry, _) => {
                entry.value().last_seen = Instant::now();
            }
            Entry::Pending(mut entry, _) => {
                let n = entry.value();
                n.addr = peer.addr;
                n.last_seen = Instant::now();
            }
            Entry::Absent(entry) => {
                let node = Node {
                    addr: peer.addr,
                    roundtrip_token,
                    to,
                    last_seen: Instant::now(),
                    referrers: vec![],
                    down_hint: false,
                    last_pinged: None,
                };

                use InsertResult as Ir;
                match entry.insert(node, NodeStatus::Connected) {
                    Ir::Inserted => {
                        self.enque_stream_event(RpcEvent::RoutingUpdated {
                            peer,
                            old_peer: None,
                        });
                    }
                    Ir::Full => {
                        debug!("Bucket full. Peer not added to routing table: {:?}", peer)
                    }
                    Ir::Pending { disconnected: _ } => {

                        // TODO dial remote
                    }
                }
            }
            Entry::SelfEntry => {}
        }
    }
    pub fn reply_command(&mut self, resp: CommandQueryResponse) {
        self.io.reply(resp.msg, SocketId::MAIN)
    }

    #[expect(unused)] // TODO FIXME
    fn reply(
        &mut self,
        error: usize,
        value: Option<Vec<u8>>,
        token: Option<[u8; 32]>,
        has_closer_nodes: bool,
        request: &RequestMsgData,
        peer: &Peer,
    ) {
        let closer_nodes: Vec<Peer> = match (has_closer_nodes, request.target) {
            (true, Some(key)) => self.closer_nodes(IdBytes::from(key), usize::from(K_VALUE)),
            _ => vec![],
        };
        let msg = ReplyMsgData {
            tid: request.tid,
            to: peer.clone(),
            id: None,
            token,
            closer_nodes,
            error,
            value,
        };
        self.io.reply(msg, SocketId::MAIN)
    }

    /// Handle a ping request
    fn on_ping(
        &mut self,
        msg: &RequestMsgData,
        peer: &Peer, /* peer who sent ping */
        socket: SocketId,
    ) {
        let msg = ReplyMsgData {
            tid: msg.tid,
            to: peer.clone(),
            id: (!self.is_ephemeral()).then(|| self.id.get().0),
            token: self.io.token(peer, 1).ok(),
            closer_nodes: vec![],
            error: 0,
            value: None,
        };
        self.io.reply(msg, socket)
    }

    /// Handle an incoming find peers request.
    ///
    /// Reply only if the remote provided a target to get the closest nodes for.
    fn on_find_node(&mut self, request: &RequestMsgData, peer: &Peer, socket: SocketId) {
        // TODO same as 582
        let closer_nodes: Vec<Peer> = match request.target {
            Some(t) => self.closer_nodes(IdBytes::from(t), usize::from(K_VALUE)),
            None => {
                // TODO emit an event about this
                warn!("Got FIND_NODE without a target. Msg: {request:?}");
                return;
            }
        };
        self.io.reply(
            ReplyMsgData {
                tid: request.tid,
                to: peer.clone(),
                id: (!self.is_ephemeral()).then(|| self.id.get().0),
                token: self.io.token(peer, 1).ok(),
                closer_nodes,
                error: 0,
                value: None,
            },
            socket,
        );
    }

    /// Get the `num` closest nodes in the bucket.
    fn closer_nodes(&mut self, key: IdBytes, num: usize) -> Vec<Peer> {
        self.kbuckets
            .closest(&key)
            .take(num)
            .map(|p| Peer::from(&p.node.value.addr))
            .collect::<Vec<_>>()
        //PeersEncoding::encode(&nodes)
    }
    fn on_down_hint(&mut self, request: &RequestMsgData, peer: Peer, socket: SocketId) {
        match &request.value {
            None => {
                // TODO emit an event about this
                warn!("Got DOWN_HINT with no value. Msg: {request:?}");
            }
            Some(value) => {
                if value.len() < 6 {
                    // TODO emit an event about this
                    warn!("Got DOWN_HINT with value too small. Msg: {request:?}");
                    return;
                }
                if self.down_hints_in_progress.len() < 10 {
                    let key = IdBytes::from(generic_hash(&value[..6]));
                    // NB: akwardness follows.
                    // We have to mutate some state to track the DownHint progress. but doing this
                    // is split up between outside and inside the match statement
                    //
                    // this happenes bc we take a mutable borrow of `self` entering the
                    // match statement. but in Pending/Present we want to mutate self in order
                    // track state related to DownHint. In these cases we return node.addr from the
                    // match, and use then do our self mutation.
                    //
                    // we can't return the node from the match because it's a reference.

                    // why a macro? we can't use a function because we can't take an immutable
                    // borrow of self to pass to the func
                    macro_rules! update_node_for_down_hint {
                        ($entry:tt) => {{
                            let node = $entry.value();
                            if node.pinged_within_last(Duration::from_millis(
                                crate::constants::TICK_INTERVAL_MS,
                            )) || !node.down_hint
                            {
                                node.down_hint = true;
                                node.ping_sent();
                                (node.addr, node.last_seen)
                            } else {
                                warn!(
                                    "Got DOWN_HINT for node already DOWN_HINT'd. Msg: {request:?}"
                                );
                                return;
                            }
                        }};
                    }

                    let (node_addr, last_seen) = match self.kbuckets.entry(&key) {
                        Entry::Pending(mut entry, _) => {
                            update_node_for_down_hint!(entry)
                        }
                        Entry::Present(mut entry, _) => {
                            update_node_for_down_hint!(entry)
                        }
                        _ => {
                            warn!("Got DOWN_HINT for node we don't have. Msg: {request:?}");
                            return;
                        }
                    };
                    // update self for down hint
                    let (_, tid) = self.ping(&Peer::from(node_addr));
                    self.down_hints_in_progress.push((tid, key, last_seen));
                }
                self.io.reply(
                    ReplyMsgData {
                        tid: request.tid,
                        token: self.io.token(&peer, 1).ok(),
                        to: peer,
                        id: (!self.is_ephemeral()).then(|| self.id.get().0),
                        closer_nodes: vec![],
                        error: 0,
                        value: None,
                    },
                    socket,
                )
            }
        };
    }

    fn on_ping_nat(&mut self, request: &RequestMsgData, mut peer: Peer, socket: SocketId) {
        let port = match &request.value {
            Some(port_buf) => {
                if port_buf.len() < 2 {
                    // TODO emit an event about this
                    warn!("Got PING_NAT with value too small. Msg: {request:?}");
                    return;
                }
                let port = u16::from_le_bytes([port_buf[0], port_buf[1]]);
                if port == 0 {
                    warn!("Got PING_NAT with port == 0. Msg: {request:?}");
                    return;
                }
                port
            }
            None => {
                // TODO emit an event about this
                warn!("Got PING_NAT without a value. Msg: {request:?}");
                return;
            }
        };
        peer.addr.set_port(port);
        let token = self.io.token(&peer, 1).ok();
        self.io.reply(
            ReplyMsgData {
                tid: request.tid,
                to: peer,
                id: (!self.is_ephemeral()).then(|| self.id.get().0),
                token,
                closer_nodes: vec![],
                error: 0,
                value: None,
            },
            socket,
        );
    }
    /// Handle a response for our Ping command
    fn on_pong(&mut self, msg: &ReplyMsgData, peer: Peer) {
        // check if pong was for a downhint ping
        if let Some(pos) = self
            .down_hints_in_progress
            .iter()
            .position(|&(tid, _, _)| tid == msg.tid)
        {
            let (_, key, last_seen) = self.down_hints_in_progress.remove(pos);
            if msg.error != 0 {
                self.remove_peer(&key);
            } else {
                // we received a good response from an address than was downhinted.
                // the node either isn't down, or it is a new node (with a new id)
                // if it isn't down, node.last_seen is already updated because we have
                // already called add_node on this message. otherwise last_seen
                // is the same as it was we we pinged the node
                self.remove_stale_peer(&key, last_seen);
            }
        }

        self.enque_stream_event(RpcEvent::ResponseResult(Ok(ResponseOk::Pong(peer))));
    }

    fn default_commit(&mut self, query: &Arc<RwLock<Query>>) -> Vec<Tid> {
        let q = query.read().unwrap();
        q.closest_replies
            .iter()
            .map(|rep| {
                self.io
                    .request(
                        q.cmd,
                        Some(q.peer_iter.target),
                        q.value.clone(),
                        rep.peer.clone(),
                        Some(q.id),
                        rep.response.token,
                    )
                    .1
            })
            .collect()
    }

    /// Delegate new query event to the io handler
    fn inject_query_event(&mut self, id: QueryId, event: QueryEvent) {
        match event {
            QueryEvent::Query {
                peer,
                command,
                target,
                value,
            } => {
                self.io
                    .request(command, Some(target), value, peer, Some(id), None);
            }
            QueryEvent::RemoveNode { id } => {
                self.remove_peer(&id);
            }
            QueryEvent::MissingRoundtripToken { peer } => {
                // TODO
                error!(
                    "TODO Idk what to do with QueryEvent::MissingRoundtripToken
peer: {peer:?}"
                )
            }
            QueryEvent::Commit(_) => {
                todo!()
            }
        }
    }

    /// Removes a peer from the routing table.
    ///
    /// Returns `None` if the peer was not in the routing table,
    /// not even pending insertion.
    fn remove_peer(&mut self, key: &IdBytes) -> Option<EntryView<Node>> {
        match self.kbuckets.entry(key) {
            Entry::Present(entry, _) => Some(entry.remove()),
            Entry::Pending(entry, _) => Some(entry.remove()),
            Entry::Absent(..) | Entry::SelfEntry => None,
        }
    }
    fn remove_stale_peer(&mut self, key: &IdBytes, last_seen: Instant) -> Option<EntryView<Node>> {
        match self.kbuckets.entry(key) {
            Entry::Present(mut entry, _) => {
                if entry.value().last_seen <= last_seen {
                    return Some(entry.remove());
                }
                None
            }
            Entry::Pending(mut entry, _) => {
                if entry.value().last_seen <= last_seen {
                    return Some(entry.remove());
                };
                None
            }
            Entry::Absent(..) | Entry::SelfEntry => None,
        }
    }

    /// Handles a finished query.
    #[instrument(skip_all)]
    fn query_finished(&mut self, query: &Arc<RwLock<Query>>) -> Option<RpcEvent> {
        let was_bootstrap = self.bootstrap_query == Some(query.read().unwrap().id());
        if was_bootstrap {
            self.bootstrap_query = None;
        }

        let result = query.read().unwrap().get_result();

        // add nodes to the table
        for (peer, state) in result.peers.iter() {
            match state {
                PeerState::Failed => {
                    debug!("peer.id = [{:?}] Failed - removing", peer.id);
                    self.remove_peer(&peer.id);
                }
                PeerState::Succeeded {
                    roundtrip_token,
                    to,
                } => {
                    debug!("peer.id = [{:?}] Succeeded", peer.id);
                    self.add_node(
                        peer.id,
                        Peer::from(peer.addr),
                        Some(roundtrip_token.clone()),
                        *to,
                    );
                }
                PeerState::NotContacted => {
                    trace!("peer.id = [{:?}] NotContacted", peer.id);
                }
            }
        }

        // the `find_node` query issued as bootstrap
        if was_bootstrap && !self.bootstrapped {
            // If we worked out our own id somewhere in the middle of that query, then for
            // most of it we were an id-less stranger and nobody kept us. Introduce
            // ourselves once more before calling the bootstrap done - the same second pass
            // JS dht-rpc makes. `take` caps it at one extra round.
            if std::mem::take(&mut self.resettle_bootstrap) {
                debug!("settled on an id mid-bootstrap - going round again so peers see it");
                self.bootstrap();
                return None;
            }

            debug!("Bootstrap process's FindNode query finished");
            self.bootstrapped = true;
            let e = Arc::new(Bootstrapped {
                stats: result.stats,
            });
            if let Some(tx) = self.pending_bootstrap.take() {
                _ = tx.send(e.clone());
            }

            Some(RpcEvent::Bootstrapped(e))
        } else {
            let result = Arc::new(result);
            if let Some(tx) = self.pending_queries.remove(&result.query_id) {
                if let Some(mut stream_tx) = self.pending_query_streams.remove(&result.query_id) {
                    stream_tx.close_channel();
                }
                let _ = tx
                    .send(result.clone())
                    .inspect_err(|e| error!("Failed to send result of pending query: {e:?}"));
            }

            debug!(
                cmd = tracing::field::display(result.cmd),
                "Query result ready"
            );
            Some(RpcEvent::QueryResult(result))
        }
    }
    /// Handles a query that timed out.
    fn query_timeout(&mut self, query: &Arc<RwLock<Query>>) -> Option<RpcEvent> {
        self.query_finished(query)
    }

    pub fn new_tid(&self) -> Tid {
        self.io.new_tid()
    }
    /// Returns the id used to identify this node.
    pub fn id(&self) -> IdBytes {
        self.io.id()
    }
}

#[derive(Debug)]
pub enum RpcEvent {
    /// Result wrapping an incomming Request
    /// Only emits Ok on custom/external commands. Errs on any request error (custom or non-custom)
    CustomRequest(CustomCommandRequest),
    /// Result wrapping an incomming Response
    /// Emits for any valid response
    ResponseResult(ResponseResult),
    /// The routing table has been updated.
    RoutingUpdated {
        /// The ID of the peer that was added or updated.
        peer: Peer,
        /// The ID of the peer that was evicted from the routing table to make
        /// room for the new peer, if any.
        old_peer: Option<Peer>,
    },
    /// Emitted when bootstrapping is complete
    Bootstrapped(Arc<Bootstrapped>),

    /// Only emitted when Query is made with Commit::Custom
    ReadyToCommit {
        /// The query we are commiting for
        query: Arc<RwLock<Query>>,
        tx_commit_messages: mpsc::Sender<CommitMessage>,
    },
    /// A completed query.
    ///
    /// No more responses are expected for this query
    QueryResult(Arc<QueryResult>),
    /// A single response for a request made for a query
    QueryResponse(Arc<InResponse>),
}

#[derive(Debug)]
pub struct Bootstrapped {
    /// Execution statistics from the bootstrap query.
    pub stats: QueryStats,
}

/// Custom incoming request to a registered command
///
/// # Note
///
/// Custom commands are not automatically replied to and need to be answered
/// manually
/// The query we received and need to respond to
#[derive(Debug)]
pub struct CustomCommandRequest {
    pub request: Box<RequestMsgData>,
    /// Peer that sent th erequest
    pub peer: Peer, // maybe peerid? or SocketAddr
    pub command: ExternalCommand,
    /// The socket the request arrived on. Reply from it unless there is a reason not to.
    pub socket: SocketId,
}

#[derive(Debug)]
pub enum RequestError {
    /// Received a query with a custom command that is not registered
    UnsupportedCommand {
        /// The unknown command
        command: String,
        /// The message we received from the peer.
        msg: RequestMsgData,
        /// The peer the message originated from.
        peer: Peer,
    },
    /// The `target` field of message was required but was empty
    MissingTarget { msg: RequestMsgData, peer: Peer },
    /// Received a message with an unknown type
    InvalidType {
        ty: i32,
        msg: RequestMsgData,
        peer: Peer,
    },
    /// Received a request with no command attached.
    MissingCommand { peer: Peer },
    /// Ignored Request due to message's value being this peer's id.
    InvalidValue { msg: RequestMsgData, peer: Peer },
}

pub type ResponseResult = std::result::Result<ResponseOk, ResponseError>;

#[derive(Debug)]
pub enum ResponseOk {
    /// Received a pong response to our ping request.
    Pong(Peer),
    /// A remote peer successfully responded to our query
    Response(Arc<InResponse>),
}

#[derive(Debug)]
pub enum ResponseError {
    /// We received a bad pong to our ping request
    InvalidPong(Peer),
}

impl Stream for RpcInner {
    type Item = RpcEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let pin = self.get_mut();
        Pin::new(&mut *pin).poll_engine(cx);
        match pin.queued_events.pop_front() {
            Some(event) => Poll::Ready(Some(event)),
            None => Poll::Pending,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Peer {
    pub id: Option<[u8; 32]>,
    pub addr: SocketAddr,
    /// Referrer that told us about this node.
    pub referrer: Option<SocketAddr>,
}

impl Peer {
    /// Encoded size of a peer: 4 bytes for a Ipv4Addr and 2 bytes for a u16.
    const ENCODED_SIZE: usize = 6;

    pub fn socketv4(&self) -> Result<&SocketAddrV4> {
        socket_into_v4(&self.addr)
    }
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            id: None,
            addr,
            referrer: None,
        }
    }
    pub fn with_id(mut self, id: Option<[u8; 32]>) -> Self {
        self.id = id;
        self
    }
    pub fn with_referrer(mut self, referrer: Option<SocketAddr>) -> Self {
        self.referrer = referrer;
        self
    }
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug_struct = f.debug_struct("Peer");
        if let Some(bytes) = &self.id {
            debug_struct.field("id", &format_args!("Some({})", pretty_bytes(bytes)));
        }
        if self.referrer.is_some() {
            debug_struct.field("referrer", &self.referrer);
        }
        debug_struct.field("addr", &self.addr).finish()
    }
}

impl FromStr for Peer {
    type Err = crate::Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let addr: SocketAddr = s.parse()?;
        Ok(Peer {
            addr,
            id: None,
            referrer: None,
        })
    }
}

// TODO DRY
impl From<&SocketAddr> for Peer {
    fn from(value: &SocketAddr) -> Self {
        Peer {
            id: None,
            addr: *value,
            referrer: None,
        }
    }
}
impl From<&Peer> for SocketAddr {
    fn from(value: &Peer) -> Self {
        value.addr
    }
}

impl From<SocketAddr> for Peer {
    fn from(value: SocketAddr) -> Self {
        Peer {
            id: None,
            addr: value,
            referrer: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Node {
    /// Address of the peer.
    pub addr: SocketAddr,
    /// last roundtrip token in a req/resp exchanged with the peer
    pub roundtrip_token: Option<Vec<u8>>,
    /// Decoded address of the `to` message field
    pub to: Option<SocketAddr>,
    /// When a new ping is due
    pub last_seen: Instant,
    /// Known referrers available for holepunching
    pub referrers: Vec<SocketAddr>,
    /// If this node recieved a down hint
    pub down_hint: bool,
    /// Last time a ping was sent to this node
    pub last_pinged: Option<Instant>,
}

impl Node {
    fn pinged_within_last(&self, delta: Duration) -> bool {
        if let Some(x) = self.last_pinged {
            return Instant::now().duration_since(x) > delta;
        }
        true
    }

    fn ping_sent(&mut self) {
        self.last_pinged = Some(Instant::now())
    }
}

/// A 32 byte identifier for a node participating in the DHT.
#[derive(Clone, Hash, PartialOrd, PartialEq, Eq, Copy)]
pub struct IdBytes(pub [u8; ID_BYTES_LENGTH]);

impl IdBytes {
    /// Create new 32 byte array with random bytes.
    pub fn random() -> Self {
        let mut key = [0u8; 32];
        fill_random_bytes(&mut key);
        Self(key)
    }

    pub fn to_vec(self) -> Vec<u8> {
        self.0.to_vec()
    }
    pub fn distance(&self, other: impl AsRef<[u8]>) -> Distance {
        distance(&self.0, other.as_ref())
    }
}

impl std::fmt::Debug for IdBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IdBytes({})", pretty_bytes(&self.0))
    }
}

impl Borrow<[u8]> for IdBytes {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl From<IdBytes> for [u8; ID_BYTES_LENGTH] {
    fn from(value: IdBytes) -> Self {
        value.0
    }
}
impl From<[u8; ID_BYTES_LENGTH]> for IdBytes {
    fn from(value: [u8; ID_BYTES_LENGTH]) -> Self {
        Self(value)
    }
}

impl AsRef<[u8]> for IdBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for IdBytes {
    type Error = std::array::TryFromSliceError;

    fn try_from(buf: &[u8]) -> std::result::Result<Self, Self::Error> {
        Ok(Self(buf.try_into()?))
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct PeerId {
    pub addr: SocketAddr,
    pub id: IdBytes,
}

impl PeerId {
    pub fn new(addr: SocketAddr, id: IdBytes) -> Self {
        Self { addr, id }
    }
}

impl Borrow<[u8]> for PeerId {
    fn borrow(&self) -> &[u8] {
        self.id.borrow()
    }
}

/// Fill the slice with random bytes
#[inline]
pub fn fill_random_bytes(dest: &mut [u8]) {
    use rand::{
        RngCore, SeedableRng,
        rngs::{OsRng, StdRng},
    };
    let mut rng = StdRng::from_rng(OsRng).unwrap();
    rng.fill_bytes(dest)
}

fn socket_into_v4(addr: &SocketAddr) -> Result<&SocketAddrV4> {
    let SocketAddr::V4(addr) = &addr else {
        return Err(Error::Ipv6NotSupported);
    };
    Ok(addr)
}
