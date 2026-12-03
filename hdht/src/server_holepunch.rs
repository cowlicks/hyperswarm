//! The server's side of a holepunch: one connection's state, from the handshake that promised
//! it until the client's first UDX packet arrives through the hole.
//!
//! Port of the punching half of `js/hyperdht/lib/server.js`: the `hs` a firewalled server
//! keeps per handshake and `_onpeerholepunch`, which answers the client's rounds. The
//! connection waits half-open on the puncher's socket. The client learns that socket's address
//! from our answers, punches to it, and connects; we connect back to wherever its first packet
//! came from, as JS does through libudx's `firewall` hook.
//!
//! JS answers a round from inside an `async` handler that awaits the NAT analysis. Here a
//! round that arrives before the analysis is ready waits in the pending holepunch, and the
//! node answers it from its own poll loop once the analysis lands.

use std::{
    net::{SocketAddr, SocketAddrV4},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use compact_encoding::CompactEncoding;
use dht_rpc::{Peer, RequestMsgData, Rpc, SocketId};
use tokio::{sync::mpsc, time::Sleep};
use tracing::{debug, info, warn};

use crate::{
    Result,
    cenc::{
        Firewall, HandshakeSteps, Holepunch, HolepunchPayload, HolepunchPayloadBuilder,
        holepunch_error,
    },
    nat::Nat,
    nat_sampler::NatSampler,
    next_router::connection::Connection,
    puncher::{Puncher, RandomPunchPermit, RandomPunches, RemoteAddress, is_random_punch},
    secure_payload::SecurePayload,
    socket_pool::{SocketPool, SocketRef},
};

/// How long a pending holepunch waits for the client to start punching. JS's
/// `HANDSHAKE_INITIAL_TIMEOUT`.
pub(crate) const HANDSHAKE_INITIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// A holepunch round from the client, as a relay forwarded it to us.
pub(crate) struct HolepunchRound {
    /// The forwarded request, kept to answer: the answer goes back carrying its tid.
    pub request: RequestMsgData,
    /// The relay that forwarded it, which gets the answer.
    pub relay: SocketAddr,
    /// Where the relay saw the client.
    pub client_address: SocketAddrV4,
    /// What the client said.
    pub remote: HolepunchPayload,
    /// Whether the relay is one we announced through. Only then is our token worth giving:
    /// the client echoing it back proves the client really is at the address that relay saw.
    pub through_our_relay: bool,
}

/// How a pending holepunch ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The client's traffic came through and the connection went to the listener.
    Connected,
    /// It gave up or was abandoned.
    GaveUp,
}

pub(crate) struct PendingHolepunch {
    pub id: usize,
    /// Waiting half-open on the puncher's socket for the client's first packet.
    connection: Connection,
    udx_remote_id: u32,
    listener: mpsc::Sender<Result<Connection>>,
    puncher: Puncher,
    /// The node's main socket: the client's first packet may arrive there instead.
    main_socket: SocketRef,
    /// For the birthday sockets, if our NAT is random.
    pool: SocketPool,
    random_punches: RandomPunches,
    /// Held while we punch with a random NAT on either side, so the node runs one at a time.
    random_punch: Option<RandomPunchPermit>,
    /// Until the analysis of the puncher's socket is in.
    sampler: Option<NatSampler>,
    analysis: Option<Nat>,
    payload: SecurePayload,
    /// The latest round the client has sent; older ones do not update what we know.
    round: usize,
    remote_firewall: Firewall,
    remote_punching: bool,
    /// Rounds that arrived before the analysis was ready.
    waiting_rounds: Vec<HolepunchRound>,
    /// Gives up unless punching has started by then.
    expires: Pin<Box<Sleep>>,
}

impl PendingHolepunch {
    #[expect(
        clippy::too_many_arguments,
        reason = "each is a distinct part of the state"
    )]
    pub fn new(
        id: usize,
        connection: Connection,
        udx_remote_id: u32,
        listener: mpsc::Sender<Result<Connection>>,
        puncher: Puncher,
        pool: SocketPool,
        random_punches: RandomPunches,
        sampler: NatSampler,
        payload: SecurePayload,
        remote_firewall: Firewall,
    ) -> Self {
        Self {
            id,
            connection,
            udx_remote_id,
            listener,
            puncher,
            main_socket: pool.main(),
            pool,
            random_punches,
            random_punch: None,
            sampler: Some(sampler),
            analysis: None,
            payload,
            round: 0,
            remote_firewall,
            remote_punching: false,
            waiting_rounds: Vec::new(),
            expires: Box::pin(tokio::time::sleep(HANDSHAKE_INITIAL_TIMEOUT)),
        }
    }

    /// Our half of the sealed negotiation. Exposed for opening the client's rounds.
    pub fn payload(&self) -> &SecurePayload {
        &self.payload
    }

    /// A round from the client: answer it now if the analysis is ready, else once it is.
    /// `Some` if this ended the holepunch.
    pub fn on_round(&mut self, round: HolepunchRound, rpc: &Rpc) -> Option<Ended> {
        if self.analysis.is_none() {
            self.waiting_rounds.push(round);
            return None;
        }
        self.answer(round, rpc)
    }

    /// Drive the analysis, the puncher, and the wait for the client's first packet.
    pub fn poll(&mut self, cx: &mut Context<'_>, rpc: &Rpc) -> Poll<Ended> {
        if let Some(sampler) = self.sampler.as_mut()
            && let Poll::Ready(analysis) = Pin::new(sampler).poll(cx)
        {
            debug!(id = self.id, firewall = ?analysis.firewall(), addresses = ?analysis.addresses(), "server puncher: analysis ready");
            self.sampler = None;
            self.analysis = Some(analysis);
            for round in std::mem::take(&mut self.waiting_rounds) {
                if let Some(ended) = self.answer(round, rpc) {
                    return Poll::Ready(ended);
                }
            }
        }

        match self.connection.poll_first_packet(cx) {
            Poll::Ready(Ok(first)) => return Poll::Ready(self.connect(first)),
            Poll::Ready(Err(error)) => {
                warn!(id = self.id, %error, "server puncher: lost the half-open connection");
                return Poll::Ready(Ended::GaveUp);
            }
            Poll::Pending => {}
        }

        if let Poll::Ready(None) = self.puncher.poll_next(cx) {
            debug!(id = self.id, "server puncher: probe ran out of rounds");
            return Poll::Ready(Ended::GaveUp);
        }

        if !self.puncher.is_probing() && self.expires.as_mut().poll(cx).is_ready() {
            debug!(
                id = self.id,
                "server puncher: the client never started punching"
            );
            return Poll::Ready(Ended::GaveUp);
        }
        Poll::Pending
    }

    /// Connect to the client on the socket its first packet came in on: one of the
    /// puncher's, if the punch worked, or the main one, if the client dialled us there.
    fn connect(&self, first: udx::FirstPacket) -> Ended {
        let client = first.from;
        let socket = self
            .puncher
            .sockets()
            .chain([&self.main_socket])
            .find(|socket| socket.socket().id() == first.arrived_on);
        let Some(socket) = socket else {
            warn!(id = self.id, %client, "server puncher: the client's first packet came in on a socket we do not know");
            return Ended::GaveUp;
        };
        if let Err(error) = self
            .connection
            .connect_on(socket, client, self.udx_remote_id)
        {
            warn!(id = self.id, %error, "server puncher: could not connect to the client");
            return Ended::GaveUp;
        }
        info!(id = self.id, %client, "server puncher: the client came through, connected");
        let _ = self.listener.try_send(Ok(self.connection.clone()));
        Ended::Connected
    }

    /// Answer a round with the analysis in hand. JS's `_onpeerholepunch` from its
    /// `await p.analyze()` on.
    fn answer(&mut self, round: HolepunchRound, rpc: &Rpc) -> Option<Ended> {
        let analysis = self
            .analysis
            .as_mut()
            .expect("answered only with the analysis in");
        let HolepunchRound {
            request,
            relay,
            client_address,
            remote,
            through_our_relay,
        } = round;

        if remote.error != holepunch_error::NONE {
            debug!(
                id = self.id,
                error = remote.error,
                "server puncher: the client gave up"
            );
            return Some(self.abort(&request, relay, client_address, rpc));
        }

        let token = self.payload.token(*client_address.ip());
        let echoed = through_our_relay && remote.remote_token == Some(token);
        if remote.round >= self.round {
            self.round = remote.round;
            self.remote_firewall = remote.firewall;
            self.remote_punching = remote.punching;
            let verified_host = echoed.then(|| *client_address.ip());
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
        }

        let local_firewall = analysis.firewall();
        let both_random =
            self.remote_firewall == Firewall::Random && local_firewall == Firewall::Random;
        let unstable = local_firewall == Firewall::Unknown || both_random;
        if unstable && !self.remote_punching {
            // JS re-rolls the socket here first (`analyze(true)`), hoping for a better NAT
            // mapping; not ported.
            debug!(
                id = self.id,
                ?local_firewall,
                remote_firewall = ?self.remote_firewall,
                "server puncher: {}",
                if both_random {
                    "both NATs are random, nothing to punch with"
                } else {
                    "our NAT is still unknown, nothing to punch with"
                }
            );
            return Some(self.abort(&request, relay, client_address, rpc));
        }

        // Fast mode: the client opened a session to the address we gave, so a quick punch back
        // now may let its first probe straight through.
        if local_firewall.is_predictable()
            && let Some(remote_address) = remote.remote_address
            && analysis.addresses().contains(&remote_address)
        {
            self.puncher.ping(SocketAddr::V4(client_address));
        }

        if self.remote_punching && !self.puncher.is_probing() {
            if is_random_punch(local_firewall, self.remote_firewall) && self.random_punch.is_none()
            {
                // JS would answer `TRY_LATER` and let the client come back, but only when a
                // blind relay holds the connection meanwhile (`relayToken`); Rust has none yet,
                // and without one JS gives up with `TRY_LATER` as the reason.
                let Some(permit) = self.random_punches.try_begin() else {
                    debug!(
                        id = self.id,
                        "server puncher: another random punch is running, or ended too recently"
                    );
                    return Some(self.abort_with(
                        holepunch_error::TRY_LATER,
                        &request,
                        relay,
                        client_address,
                        rpc,
                    ));
                };
                self.random_punch = Some(permit);
            }
            if !self
                .puncher
                .punch(local_firewall, self.remote_firewall, &self.pool)
            {
                debug!(id = self.id, ?local_firewall, remote_firewall = ?self.remote_firewall, "server puncher: no strategy for these NATs");
                return Some(self.abort(&request, relay, client_address, rpc));
            }
        }

        if local_firewall != Firewall::Unknown {
            analysis.freeze();
        }

        let reply = HolepunchPayloadBuilder::default()
            .firewall(local_firewall)
            .round(self.round)
            .punching(self.puncher.is_probing())
            .addresses(Some(analysis.addresses().to_vec()))
            .token(through_our_relay.then_some(token))
            .remote_token(remote.token)
            .build()
            .expect("every field has a default");
        let socket = self.puncher.socket().id();
        self.send_answer(&request, relay, client_address, &reply, socket, rpc);
        None
    }

    /// Tell the client we are giving up, and end. JS's `_abort`.
    fn abort(
        &self,
        request: &RequestMsgData,
        relay: SocketAddr,
        client_address: SocketAddrV4,
        rpc: &Rpc,
    ) -> Ended {
        self.abort_with(
            holepunch_error::ABORTED,
            request,
            relay,
            client_address,
            rpc,
        )
    }

    /// [`PendingHolepunch::abort`] with a reason other than `ABORTED`.
    fn abort_with(
        &self,
        error: usize,
        request: &RequestMsgData,
        relay: SocketAddr,
        client_address: SocketAddrV4,
        rpc: &Rpc,
    ) -> Ended {
        let reply = HolepunchPayloadBuilder::default()
            .error(error)
            .round(self.round)
            .build()
            .expect("every field has a default");
        self.send_answer(request, relay, client_address, &reply, SocketId::MAIN, rpc);
        Ended::GaveUp
    }

    /// Back to the relay as FROM_SERVER, carrying the client's tid; the relay hands it to the
    /// client as the reply to its request. Sent from the puncher's socket, so the relay tells
    /// the client where that socket is.
    fn send_answer(
        &self,
        request: &RequestMsgData,
        relay: SocketAddr,
        client_address: SocketAddrV4,
        reply: &HolepunchPayload,
        socket: SocketId,
        rpc: &Rpc,
    ) {
        let sealed = match self.payload.encrypt(reply) {
            Ok(sealed) => sealed,
            Err(error) => {
                warn!(id = self.id, %error, "server puncher: could not seal an answer");
                return;
            }
        };
        let envelope = Holepunch {
            mode: HandshakeSteps::FromServer,
            id: 0,
            payload: sealed,
            peer_address: Some(client_address),
        };
        match envelope.to_encoded_bytes() {
            Ok(value) => {
                rpc.relay(request, value.to_vec(), &Peer::from(relay), socket);
            }
            Err(error) => warn!(id = self.id, %error, "server puncher: could not encode an answer"),
        }
    }

    #[cfg(test)]
    pub fn remote_addresses(&self) -> &[RemoteAddress] {
        self.puncher.remote_addresses()
    }

    #[cfg(test)]
    pub fn set_analysis(&mut self, analysis: Nat) {
        self.sampler = None;
        self.analysis = Some(analysis);
    }
}
