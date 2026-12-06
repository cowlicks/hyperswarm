use std::{net::SocketAddr, sync::Arc, task::Waker};

use crate::{IdBytes, Result, cenc::validate_id};
use fnv::FnvHashMap;
use futures::{
    Sink, Stream,
    task::{Context, Poll},
};
use rand::Rng;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    pin::Pin,
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};
use tokio::sync::oneshot::{self, Receiver, Sender};
use tracing::{debug, error, trace};
use wasm_timer::{Delay, Instant};

use super::{
    Command, Peer, QueryAndTid,
    cenc::{generic_hash, generic_hash_with_key},
    message::{MsgData, ReplyMsgData, RequestMsgData},
    query::QueryId,
    stateobserver::Observer,
    stream::{Incoming, MessageDataStream},
    thirty_two_random_bytes,
};

const ROTATE_INTERVAL: u64 = 300_000;

/// How long to wait for a reply before resending a request. Same as JS.
const REQUEST_RESEND_INTERVAL: Duration = Duration::from_secs(1);
/// How many times a request is sent before it times out. JS calls this `retries`, but it
/// counts the first send too.
const MAX_REQUEST_SENDS: u32 = 3;

pub type Tid = u16;

/// Which of this node's sockets a message arrived on, or is to leave from.
///
/// [`SocketId::MAIN`] is the socket the node was created with: the one its id is the hash of,
/// and the one the rest of the DHT knows it by. Other sockets exist so a single connection can
/// talk from an address of its own, which is what holepunching needs. JS dht-rpc does the same
/// by passing a socket in a request's or reply's options (`opts.socket`), and a reply goes back
/// out the socket its request came in on unless told otherwise.
///
/// Any other id comes from [`crate::Rpc::attach_socket`], and ids are never reused, so a
/// stale one names nothing rather than some later socket.
///
/// Traffic on any socket but the main one is *external*, as JS dht-rpc calls it: it carries
/// no node id, because an id is the hash of the main socket's address and would fail any
/// peer's check, and it never feeds the routing table or the node's view of its own address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SocketId(u32);

impl SocketId {
    pub const MAIN: SocketId = SocketId(0);
}

/// TODO hide secrets in fmt::Debug
#[derive(Debug)]
pub struct Secrets {
    _rotate_counter: usize,
    // NB starts null in js. Not initialized until token call.
    // so my behavior diverges when drain called until token
    // bc drain checks if secrets initialized
    secrets: [[u8; 32]; 2],
    _rotation: Duration,
    _last_rotation: Instant,
}

impl Default for Secrets {
    fn default() -> Self {
        Self {
            _rotate_counter: 10,
            _rotation: Duration::from_millis(ROTATE_INTERVAL),
            _last_rotation: Instant::now(),
            secrets: [thirty_two_random_bytes(), thirty_two_random_bytes()],
        }
    }
}

impl Secrets {
    fn _rotate_secrets(&mut self) -> Result<()> {
        let tmp = self.secrets[0];
        self.secrets[0] = self.secrets[1];
        self.secrets[1] = generic_hash(&tmp);
        Ok(())
    }

    fn _drain(&mut self) -> Result<()> {
        self._rotate_counter -= 1;
        if self._rotate_counter == 0 {
            self._rotate_counter = 10;
            self._rotate_secrets()?;
        }
        Ok(())
    }

    pub fn token(&self, peer: &Peer, secret_index: usize) -> Result<[u8; 32]> {
        generic_hash_with_key(
            &peer.socketv4()?.ip().octets()[..],
            &self.secrets[secret_index],
        )
    }
}

/// Recied response data along with metadata
#[derive(Debug, Clone)]
pub struct InResponse {
    pub request: Box<RequestMsgData>,
    pub response: ReplyMsgData,
    /// [`Peer`] who sent the response
    pub peer: Peer,
    pub query_id: Option<QueryId>,
    /// The socket the response arrived on. The response's `to` is the address the responder
    /// saw *this* socket at, so it says nothing about any other socket's address.
    pub socket: SocketId,
}

impl InResponse {
    pub fn tid(&self) -> Tid {
        self.request.tid
    }
    pub fn cmd(&self) -> Command {
        self.request.command
    }

    pub fn valid_peer_id(&self) -> Option<IdBytes> {
        validate_id(&self.response.id, &self.peer)
    }

    fn new(
        request: Box<RequestMsgData>,
        response: ReplyMsgData,
        peer: Peer,
        query_id: Option<QueryId>,
        socket: SocketId,
    ) -> Self {
        Self {
            request,
            response,
            peer,
            query_id,
            socket,
        }
    }
}

#[derive(Debug)]
pub struct OutRequestBuilder {
    peer: Peer,
    command: Command,
    tid: Option<u16>,
    id: Option<[u8; 32]>,
    query_id: Option<QueryId>,
    token: Option<[u8; 32]>,
    target: Option<IdBytes>,
    value: Option<Vec<u8>>,
    socket: SocketId,
    max_sends: u32,
}

macro_rules! setter {
    ($name:ident, $type:ty) => {
        pub fn $name(mut self, $name: $type) -> Self {
            self.$name = Some($name);
            self
        }
    };
}
impl OutRequestBuilder {
    pub fn new(peer: Peer, command: Command) -> Self {
        Self {
            peer,
            command,
            tid: None,
            query_id: None,
            token: None,
            target: None,
            value: None,
            id: None,
            socket: SocketId::MAIN,
            max_sends: MAX_REQUEST_SENDS,
        }
    }
    /// Give up after the first send instead of resending an unanswered request, so it times
    /// out after one resend interval (1 s) rather than three. JS's `retry: false`, which NAT
    /// sampling uses: a node that does not answer at once is not worth waiting on.
    pub fn send_once(mut self) -> Self {
        self.max_sends = 1;
        self
    }
    pub fn peer(mut self, peer: Peer) -> Self {
        self.peer = peer;
        self
    }
    /// Send from `socket` rather than [`SocketId::MAIN`]. The reply is expected back on it.
    pub fn socket(mut self, socket: SocketId) -> Self {
        self.socket = socket;
        self
    }
    setter!(tid, u16);
    setter!(query_id, QueryId);
    setter!(token, [u8; 32]);
    setter!(target, IdBytes);
    setter!(value, Vec<u8>);
}

/// OutMessage contains outgoing messages data, including local metadata for managing messages
#[derive(Debug)]
pub enum OutMessage {
    /// A request, and how many times to send it before giving up.
    Request((Option<QueryId>, RequestMsgData, Option<Sender<()>>, u32)),
    Reply((Option<Sender<()>>, ReplyMsgData)),
    /// A request forwarded on someone else's behalf. Sent once and never tracked, because its
    /// reply goes to whoever sent the original. See [`IoHandler::relay`].
    Relay((RequestMsgData, Option<Sender<()>>)),
    /// Send the in-flight request with this tid again, unless it was answered meanwhile.
    Resend(Tid),
}

impl OutMessage {
    fn into_sendable(self) -> (MsgData, SocketAddr, Option<Sender<()>>) {
        match self {
            OutMessage::Request((_query_id, msg, tx, _max_sends)) => {
                let dest = SocketAddr::from(&msg.to);
                (MsgData::Request(msg), dest, tx)
            }
            OutMessage::Reply((tx, msg)) => {
                let dest = SocketAddr::from(&msg.to);
                (MsgData::Reply(msg), dest, tx)
            }
            OutMessage::Relay((msg, tx)) => {
                let dest = SocketAddr::from(&msg.to);
                (MsgData::Request(msg), dest, tx)
            }
            OutMessage::Resend(_) => unreachable!("resolved into a Request before sending"),
        }
    }
}

/// A request to queue for sending. See [`IoHandler::enqueue_request`].
#[derive(Debug)]
pub struct QueuedRequest {
    pub query_id: Option<QueryId>,
    pub message: RequestMsgData,
    /// Fires once the request has gone out.
    pub sent_tx: Option<Sender<()>>,
    pub socket: SocketId,
    /// Give up once it has been sent this many times.
    pub max_sends: u32,
}

#[derive(Debug)]
struct InflightRequest {
    /// The message send
    message: RequestMsgData,
    /// When the request was last sent, or queued to be resent
    last_sent: Instant,
    times_sent: u32,
    /// Give up once it has been sent this many times.
    max_sends: u32,
    // Identifier for the query this request is used with
    query_id: Option<QueryId>,
    /// Where it was sent from, so a resend leaves from the same place.
    socket: SocketId,
}

#[derive(Debug)]
pub struct IoHandler {
    id: Observer<IdBytes>,
    ephemeral: bool,
    /// The main socket. See [`SocketId::MAIN`].
    message_stream: MessageDataStream,
    /// Sockets attached with [`IoHandler::attach_socket`].
    attached_streams: BTreeMap<SocketId, MessageDataStream>,
    /// The number behind the next [`SocketId`] handed out. Only ever goes up.
    next_socket_number: u32,
    /// Messages to send, and the socket each leaves from
    pending_send: VecDeque<(SocketId, OutMessage)>,
    /// Current message
    pending_flush: Option<(SocketId, OutMessage)>,
    /// Sent requests we currently wait for a response
    pending_recv: FnvHashMap<Tid, InflightRequest>,
    secrets: Secrets,
    tid: AtomicU16,
    stream_waker: Option<Waker>,
    /// Wakes us at the earliest deadline in `pending_recv`.
    request_timer: Delay,
    request_timer_deadline: Option<Instant>,
    name: String,
}

impl IoHandler {
    pub fn new(id: Observer<IdBytes>, message_stream: MessageDataStream, config: IoConfig) -> Self {
        Self {
            id,
            ephemeral: config.ephemeral,
            message_stream,
            attached_streams: Default::default(),
            next_socket_number: SocketId::MAIN.0 + 1,
            pending_send: Default::default(),
            pending_flush: None,
            pending_recv: Default::default(),
            secrets: config.secrets,
            tid: AtomicU16::new(rand::thread_rng().r#gen()),
            stream_waker: Default::default(),
            request_timer: Delay::new(REQUEST_RESEND_INTERVAL),
            request_timer_deadline: None,
            name: random_name(),
        }
    }
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// A node stops being ephemeral once it has an id to stand behind - see
    /// [`crate::RpcInner::adopt_address`].
    pub fn set_ephemeral(&mut self, ephemeral: bool) {
        self.ephemeral = ephemeral;
    }

    /// Take up the id the node has since settled on. Our [`Observer`] only moves when it
    /// is asked to, so this has to be called after the id changes.
    pub fn refresh_id(&mut self) {
        self.id.update();
    }

    pub fn id(&self) -> IdBytes {
        *self.id.get()
    }

    pub fn local_addr(&self) -> crate::Result<SocketAddr> {
        self.message_stream.local_addr()
    }
    pub fn socket(&self) -> udx::UdxSocket {
        self.message_stream.socket()
    }

    /// Start reading `socket` and allow sending from it. See [`crate::Rpc::attach_socket`].
    pub fn attach_socket(&mut self, socket: udx::UdxSocket) -> SocketId {
        let id = SocketId(self.next_socket_number);
        self.next_socket_number = self
            .next_socket_number
            .checked_add(1)
            .expect("ran out of socket ids");
        self.attached_streams
            .insert(id, MessageDataStream::new(socket));
        // Whoever polls us has to poll once more for the new socket to register its waker.
        self.maybe_wake();
        id
    }

    /// Stop reading `socket` and drop our handle on it. Anything queued to go out on it is
    /// dropped, and so are its requests still awaiting a reply, whose tids are returned so
    /// the layer above can tell whoever is waiting on them. They are not counted as timeouts:
    /// the peer did nothing wrong, we just stopped listening.
    pub fn detach_socket(&mut self, socket: SocketId) -> Vec<Tid> {
        assert_ne!(
            socket,
            SocketId::MAIN,
            "the main socket is the node itself and cannot be detached"
        );
        if self.attached_streams.remove(&socket).is_none() {
            return vec![];
        }
        self.pending_send
            .retain(|(send_from, _)| *send_from != socket);
        if matches!(&self.pending_flush, Some((send_from, _)) if *send_from == socket) {
            self.pending_flush = None;
        }
        let abandoned: Vec<Tid> = self
            .pending_recv
            .iter()
            .filter(|(_, req)| req.socket == socket)
            .map(|(tid, _)| *tid)
            .collect();
        for tid in &abandoned {
            self.pending_recv.remove(tid);
        }
        abandoned
    }

    fn stream_mut(&mut self, socket: SocketId) -> Option<&mut MessageDataStream> {
        if socket == SocketId::MAIN {
            Some(&mut self.message_stream)
        } else {
            self.attached_streams.get_mut(&socket)
        }
    }
    /// TODO check this is correct.
    pub fn token(&self, peer: &Peer, secret_index: usize) -> crate::Result<[u8; 32]> {
        self.secrets.token(peer, secret_index)
    }

    pub fn new_tid(&self) -> Tid {
        self.tid.fetch_add(1, Ordering::Relaxed)
    }

    pub fn enqueue_reply(&mut self, msg: ReplyMsgData, tx: Option<Sender<()>>, socket: SocketId) {
        self.pending_send
            .push_back((socket, OutMessage::Reply((tx, msg))));
        self.maybe_wake();
    }

    pub fn request_from_builder(
        &mut self,
        OutRequestBuilder {
            tid,
            query_id,
            peer,
            command,
            token,
            target,
            value,
            id,
            socket,
            max_sends,
        }: OutRequestBuilder,
    ) -> QueryAndTid {
        let id = id.or_else(|| (!self.ephemeral).then(|| self.id().0));
        let tid = tid.unwrap_or_else(|| self.new_tid());
        self.enqueue_request(QueuedRequest {
            query_id,
            message: RequestMsgData {
                tid,
                to: peer,
                id,
                token,
                command,
                target: target.map(|x| x.into()),
                value,
            },
            sent_tx: None,
            socket,
            max_sends,
        });
        (query_id, tid)
    }

    pub fn request(
        &mut self,
        command: Command,
        target: Option<IdBytes>,
        value: Option<Vec<u8>>,
        peer: Peer,
        query_id: Option<QueryId>,
        token: Option<[u8; 32]>,
    ) -> QueryAndTid {
        let id = (!self.ephemeral).then(|| self.id().0);
        let tid = self.new_tid();
        self.enqueue_request(QueuedRequest {
            query_id,
            message: RequestMsgData {
                tid,
                to: peer,
                id,
                token,
                command,
                target: target.map(|x| x.0),
                value,
            },
            sent_tx: None,
            socket: SocketId::MAIN,
            max_sends: MAX_REQUEST_SENDS,
        });
        (query_id, tid)
    }

    pub fn enqueue_request(
        &mut self,
        QueuedRequest {
            query_id,
            message,
            sent_tx,
            socket,
            max_sends,
        }: QueuedRequest,
    ) {
        self.pending_send.push_back((
            socket,
            OutMessage::Request((query_id, message, sent_tx, max_sends)),
        ));
        self.maybe_wake();
    }
    pub fn error(
        &mut self,
        request: &RequestMsgData,
        error: usize,
        value: Option<Vec<u8>>,
        closer_nodes: Option<Vec<Peer>>,
        peer: &Peer,
        socket: SocketId,
    ) -> crate::Result<()> {
        let id = (!self.ephemeral).then(|| self.id().0);
        let token = Some(self.token(peer, 1)?);

        self.enqueue_reply(
            ReplyMsgData {
                tid: request.tid,
                to: peer.clone(),
                id,
                token,
                closer_nodes: closer_nodes.unwrap_or_default(),
                error,
                value,
            },
            None,
            socket,
        );
        Ok(())
    }

    /// Forward `request` to `to` with a new `value`, as JS dht-rpc's `req.relay` does. It keeps
    /// the request's tid, command and target, so the eventual reply matches the original sender's
    /// request. It is sent once and not tracked: nothing here waits for a reply to it, so it is
    /// never resent or timed out. The receiver fires once it has been sent.
    pub fn relay(
        &mut self,
        request: &RequestMsgData,
        value: Vec<u8>,
        to: &Peer,
        socket: SocketId,
    ) -> Receiver<()> {
        let (tx, rx) = oneshot::channel();
        let forwarded = RequestMsgData {
            tid: request.tid,
            to: to.clone(),
            command: request.command,
            id: (!self.ephemeral).then(|| self.id().0),
            token: None,
            target: request.target,
            value: Some(value),
        };
        self.pending_send
            .push_back((socket, OutMessage::Relay((forwarded, Some(tx)))));
        self.maybe_wake();
        rx
    }

    pub fn reply(&mut self, mut msg: ReplyMsgData, socket: SocketId) {
        if msg.token.is_none() {
            msg.token = self.token(&msg.to, 1).ok();
        }
        self.enqueue_reply(msg, None, socket)
    }

    /// Send `closer_nodes` verbatim. Working out what belongs in it is
    /// [`crate::Rpc::respond`]'s job - the routing table lives a layer up from here.
    pub fn response(
        &mut self,
        request: &RequestMsgData,
        value: Option<Vec<u8>>,
        closer_nodes: Vec<Peer>,
        peer: &Peer,
        socket: SocketId,
    ) -> crate::Result<Receiver<()>> {
        let id = (!self.ephemeral).then(|| self.id().0);
        let token = Some(self.token(peer, 1)?);
        let (tx, rx) = oneshot::channel();
        self.enqueue_reply(
            ReplyMsgData {
                tid: request.tid,
                to: peer.clone(),
                id,
                token,
                closer_nodes,
                error: 0,
                value,
            },
            Some(tx),
            socket,
        );
        Ok(rx)
    }

    fn on_response(&mut self, recv: ReplyMsgData, peer: Peer, socket: SocketId) -> IoHandlerEvent {
        if let Some(req) = self.pending_recv.remove(&recv.tid) {
            return IoHandlerEvent::InResponse(Arc::new(InResponse::new(
                Box::new(req.message),
                recv,
                peer,
                req.query_id,
                socket,
            )));
        }
        IoHandlerEvent::InResponseBadRequestId {
            peer,
            message: recv,
        }
    }
    /// A new `Message` was read from the socket.
    fn on_message(&mut self, msg: MsgData, rinfo: SocketAddr, socket: SocketId) -> IoHandlerEvent {
        let peer = Peer::from(&rinfo);
        match msg {
            MsgData::Request(req) => {
                trace!(name=self.name(), tid = req.tid, command =% req.command, from =? peer.addr, "RX:Request");
                IoHandlerEvent::InRequest {
                    message: req,
                    peer,
                    socket,
                }
            }
            MsgData::Reply(rep) => {
                trace!(name = self.name(), tid = rep.tid, from =? peer.addr, "RX:Reply");
                self.on_response(rep, peer, socket)
            }
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>) -> Option<IoHandlerEvent> {
        let msg = match self.pending_flush.take() {
            Some(m) => m,
            None => match self.pending_send.pop_front() {
                Some(m) => m,
                None => {
                    return match Sink::poll_flush(Pin::new(&mut self.message_stream), cx) {
                        Poll::Ready(_e) => None,
                        Poll::Pending => {
                            cx.waker().wake_by_ref();
                            None
                        }
                    };
                }
            },
        };
        if !Sink::poll_ready(Pin::new(&mut self.message_stream), cx).is_ready() {
            self.pending_flush = Some(msg);
            return None;
        }
        let (send_from, msg) = msg;
        let (send_from, msg, is_resend) = match msg {
            OutMessage::Resend(tid) => match self.pending_recv.get(&tid) {
                Some(req) => (
                    req.socket,
                    OutMessage::Request((req.query_id, req.message.clone(), None, req.max_sends)),
                    true,
                ),
                // Answered while the resend was queued.
                None => {
                    cx.waker().wake_by_ref();
                    return None;
                }
            },
            msg => (send_from, msg, false),
        };
        if self.stream_mut(send_from).is_none() {
            // Queued before its socket was detached. Dropping the message drops any sender
            // waiting on it too, so nobody is left waiting.
            debug!(name = self.name(), socket =? send_from, "dropping a message for a detached socket");
            cx.waker().wake_by_ref();
            return None;
        }
        let out = match &msg {
            OutMessage::Request((query_id, message, _tx, max_sends)) => {
                let tid = message.tid;
                if !is_resend {
                    self.pending_recv.insert(
                        message.tid,
                        InflightRequest {
                            message: message.clone(),
                            last_sent: Instant::now(),
                            times_sent: 1,
                            max_sends: *max_sends,
                            query_id: *query_id,
                            socket: send_from,
                        },
                    );
                }
                IoHandlerEvent::OutRequest { tid }
            }
            OutMessage::Reply((_tx, message)) => {
                let peer = message.to.clone();
                IoHandlerEvent::OutResponse {
                    message: message.clone(),
                    peer,
                }
            }
            OutMessage::Relay((message, _tx)) => IoHandlerEvent::OutRequest { tid: message.tid },
            OutMessage::Resend(_) => unreachable!("resolved above"),
        };

        let (mut msg, socket, tx) = msg.into_sendable();
        if send_from != SocketId::MAIN {
            // External traffic carries no id. See [`SocketId`].
            match &mut msg {
                MsgData::Request(m) => m.id = None,
                MsgData::Reply(m) => m.id = None,
            }
        }
        match &msg {
            MsgData::Request(m) => {
                trace!(name=self.name(), tid = m.tid, cmd =% m.command, to=?socket, "TX:Request")
            }
            MsgData::Reply(m) => trace!(name = self.name(), tid = m.tid, to=?socket, "TX:Reply"),
        }
        let stream = self.stream_mut(send_from).expect("checked above");
        let out = match Sink::start_send(Pin::new(&mut *stream), (msg, socket)) {
            Ok(()) => {
                _ = Sink::poll_flush(Pin::new(stream), cx);
                if let Some(tx) = tx {
                    _ = tx.send(());
                }
                out
            }
            // The message could not be encoded. Only an address the wire format cannot carry
            // (IPv6) does that, and only a caller can supply one: peers' addresses arrive
            // already encoded as IPv4. Nothing was sent, so a request is not tracked for a
            // resend; dropping `tx` fails whoever awaits a reply or relay being sent.
            Err(err) => {
                let unsent_request = match out {
                    IoHandlerEvent::OutRequest { tid } => self.pending_recv.remove(&tid),
                    _ => None,
                };
                IoHandlerEvent::OutMessageErr {
                    err,
                    unsent_request: unsent_request
                        .map(|request| (request.message, request.query_id)),
                }
            }
        };

        if !self.pending_send.is_empty() {
            cx.waker().wake_by_ref();
        }
        Some(out)
    }

    /// Resend requests whose reply is overdue, and time out the first one that has been
    /// sent as many times as it may be ([`MAX_REQUEST_SENDS`] unless it asked for fewer). Arms `request_timer` for the next deadline.
    fn poll_request_timeouts(&mut self, cx: &mut Context<'_>) -> Option<IoHandlerEvent> {
        let now = Instant::now();
        let mut next_deadline: Option<Instant> = None;
        let mut timed_out = None;
        for (tid, req) in self.pending_recv.iter_mut() {
            let deadline = req.last_sent + REQUEST_RESEND_INTERVAL;
            if now < deadline {
                next_deadline = Some(next_deadline.map_or(deadline, |d| d.min(deadline)));
                continue;
            }
            if req.times_sent >= req.max_sends {
                timed_out = Some(*tid);
                break;
            }
            req.times_sent += 1;
            req.last_sent = now;
            self.pending_send
                .push_back((req.socket, OutMessage::Resend(*tid)));
            let deadline = now + REQUEST_RESEND_INTERVAL;
            next_deadline = Some(next_deadline.map_or(deadline, |d| d.min(deadline)));
        }

        if let Some(tid) = timed_out {
            let req = self.pending_recv.remove(&tid).expect("found above");
            debug!(name = self.name(), tid, to =? req.message.to.addr, "request timed out");
            // More may be due; the caller polls again after an event.
            return Some(IoHandlerEvent::RequestTimeout {
                message: req.message,
                query_id: req.query_id,
                socket: req.socket,
                waited: REQUEST_RESEND_INTERVAL * req.times_sent,
            });
        }

        if next_deadline != self.request_timer_deadline {
            if let Some(deadline) = next_deadline {
                self.request_timer.reset_at(deadline);
            }
            self.request_timer_deadline = next_deadline;
        }
        if self.request_timer_deadline.is_some()
            && Pin::new(&mut self.request_timer).poll(cx).is_ready()
        {
            self.request_timer_deadline = None;
            cx.waker().wake_by_ref();
        }
        None
    }

    fn maybe_wake(&mut self) {
        if let Some(w) = self.stream_waker.take() {
            w.wake()
        }
    }
}

#[derive(Debug, Default)]
pub struct IoConfig {
    pub secrets: Secrets,
    /// When true, the node won't expose its ID to remote peers.
    /// Defaults to false (non-ephemeral).
    pub ephemeral: bool,
}

impl Stream for IoHandler {
    type Item = IoHandlerEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let pin = self.get_mut();
        _ = pin.stream_waker.insert(cx.waker().clone());

        if let Some(out) = pin.poll_request_timeouts(cx) {
            return Poll::Ready(Some(out));
        }

        if let Some(out) = pin.poll_send(cx) {
            return Poll::Ready(Some(out));
        }

        // Read from the sockets, the main one first. One message per poll, so a flood on the
        // main socket would delay the others; fine while they carry a connection's handful of
        // messages, worth revisiting if that changes.
        let mut received = match Stream::poll_next(Pin::new(&mut pin.message_stream), cx) {
            Poll::Ready(Some(result)) => Some((SocketId::MAIN, result)),
            _ => None,
        };
        if received.is_none() {
            for (socket, stream) in pin.attached_streams.iter_mut() {
                if let Poll::Ready(Some(result)) = Stream::poll_next(Pin::new(stream), cx) {
                    received = Some((*socket, result));
                    break;
                }
            }
        }
        match received {
            Some((socket, Ok((Incoming::Message(msg), rinfo)))) => {
                let out = pin.on_message(msg, rinfo, socket);
                cx.waker().wake_by_ref();
                return Poll::Ready(Some(out));
            }
            Some((socket, Ok((Incoming::Holepunch, from)))) => {
                trace!(name = pin.name(), socket =? socket, from =? from, "RX:Holepunch");
                cx.waker().wake_by_ref();
                return Poll::Ready(Some(IoHandlerEvent::InHolepunch { socket, from }));
            }
            Some((socket, Err(err))) => {
                let out = IoHandlerEvent::InSocketErr { err };
                error!(name = pin.name(), socket =? socket, "{out:#?}");
                return Poll::Ready(Some(out));
            }
            None => {}
        }

        //if pin.last_rotation + pin.rotation > Instant::now() {
        //    pin.rotate_secrets();
        //}

        Poll::Pending
    }
}

/// Event generated by the IO handler
#[derive(Debug)]
pub enum IoHandlerEvent {
    ///  A response was sent
    OutResponse { message: ReplyMsgData, peer: Peer },
    /// A request was sent
    OutRequest { tid: Tid },
    /// A Response to a Query Message was recieved
    InResponse(Arc<InResponse>),
    /// A Request was receieved
    InRequest {
        message: RequestMsgData,
        peer: Peer,
        /// The socket it arrived on, which is where a reply goes by default.
        socket: SocketId,
    },
    /// A message could not be sent, because it could not be encoded. For a request, it and the
    /// query it belongs to, if any; it is no longer tracked.
    OutMessageErr {
        err: crate::Error,
        unsent_request: Option<(RequestMsgData, Option<QueryId>)>,
    },
    /// A request was sent [`MAX_REQUEST_SENDS`] times without a reply
    RequestTimeout {
        message: RequestMsgData,
        query_id: Option<QueryId>,
        /// The socket it was sent from.
        socket: SocketId,
        /// How long it went unanswered before we gave up.
        waited: Duration,
    },
    /// Error while decoding a message from socket
    /// TODO unused
    InMessageErr { err: io::Error, peer: Peer },
    /// Error while reading from socket
    InSocketErr { err: crate::Error },
    /// Received a response with a request id that was doesn't match any pending
    /// responses.
    InResponseBadRequestId { message: ReplyMsgData, peer: Peer },
    /// A Response to message handled by a request future
    ChanneledResponse(Tid),
    /// A holepunch datagram arrived. See [`Incoming::Holepunch`].
    InHolepunch { socket: SocketId, from: SocketAddr },
}

impl IoHandlerEvent {
    fn kind(&self) -> String {
        use IoHandlerEvent as Ihe;
        match self {
            Ihe::OutResponse { .. } => "OutResponse",
            Ihe::OutRequest { .. } => "OutRequest",
            Ihe::InResponse(_) => "InResponse",
            Ihe::InRequest { .. } => "InRequest",
            Ihe::OutMessageErr { .. } => "OutMessageErr",
            Ihe::RequestTimeout { .. } => "RequestTimeout",
            Ihe::InMessageErr { .. } => "InMessageErr",
            Ihe::InSocketErr { .. } => "InSocketErr",
            Ihe::InResponseBadRequestId { .. } => "InResponseBadRequestId",
            Ihe::ChanneledResponse(_) => "ChanneledResponse",
            Ihe::InHolepunch { .. } => "InHolepunch",
        }
        .to_string()
    }
}

impl std::fmt::Display for IoHandlerEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use IoHandlerEvent as Ihe;
        match self {
            Ihe::InResponse(x) => write!(
                f,
                "InRespInResponse(tid={}, cmd={})",
                x.request.tid, x.request.command
            ),
            _ => write!(f, "{}()", self.kind()),
        }
    }
}

/// return a Random String, 5 letters long containing only the letters a-zA-Z.
pub fn random_name() -> String {
    use rand::Rng;
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut rng = rand::thread_rng();
    (0..5)
        .map(|_| {
            let idx = rng.gen_range(0, CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

#[cfg(test)]
mod test {
    use crate::{InternalCommand, stateobserver::State, thirty_two_random_bytes};
    use futures::StreamExt;

    use super::*;

    fn new_io() -> IoHandler {
        let view = State::new(IdBytes::from(thirty_two_random_bytes())).view();
        let message_stream = MessageDataStream::default_bind().unwrap();
        IoHandler::new(view, message_stream, Default::default())
    }
    #[tokio::test]
    async fn test_iohandler_to_iohandler_messaging() -> crate::Result<()> {
        let mut a = new_io();
        let mut b = new_io();

        let to = Peer::from(&b.local_addr()?);
        let id = Some(thirty_two_random_bytes());
        let msg = RequestMsgData {
            tid: 42,
            to,
            id,
            token: None,
            command: InternalCommand::Ping.into(),
            target: None,
            value: None,
        };
        let query_id = Some(QueryId(42));
        a.enqueue_request(QueuedRequest {
            query_id,
            message: msg.clone(),
            sent_tx: None,
            socket: SocketId::MAIN,
            max_sends: MAX_REQUEST_SENDS,
        });
        a.next().await;
        let IoHandlerEvent::InRequest { message: res, .. } = b.next().await.unwrap() else {
            panic!()
        };
        assert_eq!(res, msg);
        Ok(())
    }

    /// JS dht-rpc's `req.relay`: forwarded once with its tid, and never waited on. Tracking it
    /// meant resending it every second, so a relayed handshake reached the server again and
    /// opened a second connection.
    #[tokio::test]
    async fn a_relayed_request_is_sent_once_and_not_tracked() -> crate::Result<()> {
        let mut relay = new_io();
        let mut destination = new_io();
        let from_client = RequestMsgData {
            tid: 7,
            to: Peer::from(&relay.local_addr()?),
            id: Some(thirty_two_random_bytes()),
            token: Some(thirty_two_random_bytes()),
            command: InternalCommand::Ping.into(),
            target: Some(thirty_two_random_bytes()),
            value: Some(b"from the client".to_vec()),
        };

        let flushed = relay.relay(
            &from_client,
            b"forwarded".to_vec(),
            &Peer::from(&destination.local_addr()?),
            SocketId::MAIN,
        );
        relay.next().await;
        flushed
            .await
            .expect("relay reports when the message was sent");

        let IoHandlerEvent::InRequest { message, .. } = destination.next().await.unwrap() else {
            panic!("the destination should receive the relayed request");
        };
        assert_eq!(message.tid, from_client.tid);
        assert_eq!(message.command, from_client.command);
        assert_eq!(message.target, from_client.target);
        assert_eq!(message.value.as_deref(), Some(&b"forwarded"[..]));
        assert_eq!(
            message.token, None,
            "the client's token is not ours to forward"
        );
        assert_eq!(message.id, (!relay.is_ephemeral()).then(|| relay.id().0));
        assert!(
            relay.pending_recv.is_empty(),
            "nothing waits on a relayed request, so nothing resends it"
        );
        Ok(())
    }
}
