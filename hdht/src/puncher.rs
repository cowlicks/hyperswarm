//! Punching a hole through two NATs from one connection's socket.
//!
//! Port of the punching half of `js/hyperdht/lib/holepuncher.js`. Each side sends one-byte
//! datagrams from its pooled socket at the addresses the other side's NAT analysis gave. A
//! datagram going out opens a mapping in the sender's own NAT; once both sides have sent,
//! each NAT has a mapping that lets the other side's datagrams in, and the first one to
//! arrive is the hole.
//!
//! That works when both NATs are consistent: each gives a socket the same external port
//! whoever it sends to, so the port the other side sampled is the port to aim at. A random
//! NAT gives a new port per destination, so nobody can know which port to aim at. With one
//! side random, JS plays the birthday paradox instead: the random side opens
//! [`BIRTHDAY_SOCKETS`] sockets toward the consistent side, so its NAT holds that many
//! mappings, and the consistent side aims at random ports on the random side's host until one
//! lands on one of them. Two random NATs have no strategy (slice G).
//!
//! JS runs the probe as a background loop that sleeps between rounds. Here it is a state
//! machine its owner polls, with the next round as a timer it checks rather than a sleep it
//! awaits, so nothing runs unless something is waiting on it.

use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use rand::{Rng, SeedableRng, rngs::StdRng};
use tokio::time::{Instant, Sleep};
use tracing::{debug, warn};

use crate::{
    cenc::Firewall,
    socket_pool::{SocketPool, SocketRef},
};

/// How many sockets the random side punches from, its own included. JS's `BIRTHDAY_SOCKETS`:
/// about the square root of the 64536 ports the other side guesses among, which is where the
/// birthday paradox makes a match likely.
pub const BIRTHDAY_SOCKETS: usize = 256;

/// The lowest port the consistent side guesses. JS's `randomPort()` draws from
/// `1000..65536`.
const LOWEST_GUESSED_PORT: u16 = 1000;

/// How often and how long to probe. Defaults are JS's; tests shrink them.
#[derive(Debug, Clone, Copy)]
pub struct PunchTiming {
    /// Between probe rounds. JS sleeps 1 s.
    pub probe_interval: Duration,
    /// Rounds before giving up. JS tries 10.
    pub probe_rounds: u32,
    /// Between sends when one NAT is random, on either side. JS sleeps 20 ms.
    pub random_interval: Duration,
    /// Sends before giving up when one NAT is random, on either side. JS tries 1750, about
    /// 35 s at 20 ms; at 256 open mappings out of 64536 ports that hits about 99.9% of the
    /// time.
    pub random_tries: u32,
    /// How long the random side waits after opening its birthday sockets before it starts
    /// keeping them alive. JS's 100 ms, to let the burst settle.
    pub birthday_pause: Duration,
    /// The least time between the end of one random punch and the start of the next. JS's
    /// `randomPunchInterval`, 20 s: each sends hundreds of datagrams from hundreds of
    /// sockets, which costs, and looks like a port scan.
    pub random_punch_interval: Duration,
}

impl Default for PunchTiming {
    fn default() -> Self {
        Self {
            probe_interval: Duration::from_secs(1),
            probe_rounds: 10,
            random_interval: Duration::from_millis(20),
            random_tries: 1750,
            birthday_pause: Duration::from_millis(100),
            random_punch_interval: Duration::from_secs(20),
        }
    }
}

/// How many random punches a node runs at once. JS's `_randomPunchLimit`, "set to one for
/// extra safety for now".
const RANDOM_PUNCH_LIMIT: usize = 1;

/// The node's random punches, client and server alike, so they stay within
/// [`RANDOM_PUNCH_LIMIT`] and [`PunchTiming::random_punch_interval`]. JS's `_randomPunches`
/// and `_lastRandomPunch` on the DHT. Cheap to clone; clones share the count.
#[derive(Clone)]
pub struct RandomPunches(Arc<Mutex<RandomPunchCount>>);

struct RandomPunchCount {
    running: usize,
    last_ended: Option<Instant>,
    interval: Duration,
}

impl RandomPunches {
    pub fn new(interval: Duration) -> Self {
        Self(Arc::new(Mutex::new(RandomPunchCount {
            running: 0,
            last_ended: None,
            interval,
        })))
    }

    /// Commit to a random punch, unless that would exceed the limit or come too soon after
    /// the last one. The punch counts until the permit is dropped.
    pub fn try_begin(&self) -> Option<RandomPunchPermit> {
        let mut count = self.0.lock().unwrap();
        let too_soon = count
            .last_ended
            .is_some_and(|ended| ended.elapsed() < count.interval);
        if count.running >= RANDOM_PUNCH_LIMIT || too_soon {
            debug!(
                running = count.running,
                too_soon, "puncher: a random punch would have to wait"
            );
            return None;
        }
        count.running += 1;
        Some(RandomPunchPermit(self.clone()))
    }
}

/// One random punch, counted until dropped. JS's `_incrementRandomized` and
/// `_decrementRandomized`, which also start the interval when the punch ends.
pub struct RandomPunchPermit(RandomPunches);

impl Drop for RandomPunchPermit {
    fn drop(&mut self) {
        let mut count = (self.0).0.lock().unwrap();
        count.running -= 1;
        count.last_ended = Some(Instant::now());
    }
}

/// Whether punching between these NATs takes the birthday paradox, and so a
/// [`RandomPunchPermit`]: either is random.
pub fn is_random_punch(local: Firewall, remote: Firewall) -> bool {
    local == Firewall::Random || remote == Firewall::Random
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
    /// The socket this puncher sends from, and once an initiator is through, the one the
    /// punch came in on.
    socket: SocketRef,
    /// The random side's other sockets, while it plays the birthday paradox. JS's
    /// `_allHolders` after the first.
    birthday_sockets: Vec<SocketRef>,
    role: Role,
    timing: PunchTiming,
    remote_addresses: Vec<RemoteAddress>,
    sending: Option<Sending>,
    /// Picks the ports the consistent side guesses. Seeded in tests, so a failure replays.
    port_guesser: StdRng,
    /// Where the first punch that got through came from. Only an initiator records it.
    reached: Option<SocketAddr>,
}

/// What the puncher sends, and when the next send falls due.
struct Sending {
    strategy: Strategy,
    /// Sends (rounds, for the consistent probe) made so far.
    sent: u32,
    next_send: Pin<Box<Sleep>>,
}

enum Strategy {
    /// Both NATs consistent: every remote address, once a round. JS's `_consistentProbe`.
    ConsistentProbe,
    /// Our NAT consistent, theirs random: one random port on their host per send. JS's
    /// `_randomProbes`.
    RandomPorts { remote_host: IpAddr },
    /// Our NAT random, theirs consistent: our sockets in turn, each at their address, the
    /// first pass at low TTL. JS's `_keepAliveRandomNat`.
    BirthdayKeepAlive {
        remote: SocketAddr,
        /// Index into our sockets, ours first then the birthday ones, of the next to send.
        next_socket: usize,
        /// Whether the current pass over the sockets is still the low-TTL one.
        low_ttl_pass: bool,
    },
}

impl Puncher {
    pub fn new(socket: SocketRef, role: Role, timing: PunchTiming) -> Self {
        Self {
            socket,
            birthday_sockets: Vec::new(),
            role,
            timing,
            remote_addresses: Vec::new(),
            sending: None,
            port_guesser: StdRng::from_entropy(),
            reached: None,
        }
    }

    /// Guess ports from a fixed sequence, so that a test replays.
    #[cfg(test)]
    pub fn seed_port_guesses(&mut self, seed: u64) {
        self.port_guesser = StdRng::seed_from_u64(seed);
    }

    /// The socket this puncher sends from. Once an initiator has been reached, the socket
    /// the punch came in on, which is the one to connect on.
    pub fn socket(&self) -> &SocketRef {
        &self.socket
    }

    /// Every socket a punch may come in on: ours, and the birthday ones while they last. A
    /// responder connects on whichever the initiator's first packet reached.
    pub fn sockets(&self) -> impl Iterator<Item = &SocketRef> {
        std::iter::once(&self.socket).chain(&self.birthday_sockets)
    }

    /// The addresses to aim at, from the other side's latest holepunch payload.
    pub fn update_remote(&mut self, remote_addresses: Vec<RemoteAddress>) {
        self.remote_addresses = remote_addresses;
    }

    #[cfg(test)]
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

    /// Pick the strategy for our NAT and theirs, and start it. `false` when there is none:
    /// both random, a NAT still unknown, nothing to aim at, or, with one random, no verified
    /// address to aim at. JS's `_punch`.
    ///
    /// A random punch also needs a [`RandomPunchPermit`]; that is the caller's to hold.
    pub fn punch(&mut self, local: Firewall, remote: Firewall, pool: &SocketPool) -> bool {
        if self.remote_addresses.is_empty() {
            return false;
        }
        if local.is_predictable() && remote.is_predictable() {
            self.start_consistent_probe();
            return true;
        }
        let Some(verified) = self.remote_addresses.iter().find(|remote| remote.verified) else {
            debug!(
                ?local,
                ?remote,
                "puncher: a random NAT, and no verified address to aim at"
            );
            return false;
        };
        let verified = verified.addr;
        match (local, remote) {
            (local, Firewall::Random) if local.is_predictable() => {
                self.start_random_probes(verified.ip());
                true
            }
            (Firewall::Random, remote) if remote.is_predictable() => {
                self.start_birthday(pool, verified);
                true
            }
            _ => false,
        }
    }

    /// Start probing the remote addresses, if not already. JS's `_consistentProbe`.
    ///
    /// The responder waits one interval first: it has just answered the probe round with a
    /// quick ping of its own (JS's "fast mode"), so the initiator's first round may already
    /// get through without it.
    pub fn start_consistent_probe(&mut self) {
        let first_round_at = match self.role {
            Role::Initiator => Instant::now(),
            Role::Responder => Instant::now() + self.timing.probe_interval,
        };
        self.start(Strategy::ConsistentProbe, first_round_at);
    }

    /// Our NAT is consistent and theirs is random: aim at random ports on `remote_host`, the
    /// host of their verified address, until one lands on a mapping their birthday sockets
    /// opened. JS's `_randomProbes`.
    pub fn start_random_probes(&mut self, remote_host: IpAddr) {
        self.start(Strategy::RandomPorts { remote_host }, Instant::now());
    }

    /// Our NAT is random and theirs is consistent: open sockets from `pool` until we punch
    /// from [`BIRTHDAY_SOCKETS`], each sending a low-TTL punch at `remote`, their verified
    /// address, so that our NAT holds a mapping toward them for each. Then keep those
    /// mappings alive and aimed at them while they guess ports. JS's `_openBirthdaySockets`
    /// followed by `_keepAliveRandomNat`.
    ///
    /// A pool that runs out of sockets leaves fewer mappings, so worse odds, not a failure.
    pub fn start_birthday(&mut self, pool: &SocketPool, remote: SocketAddr) {
        if self.sending.is_some() || self.reached.is_some() {
            return;
        }
        while self.birthday_sockets.len() + 1 < BIRTHDAY_SOCKETS {
            let socket = match pool.acquire() {
                Ok(socket) => socket,
                Err(error) => {
                    warn!(
                        %error,
                        opened = self.birthday_sockets.len(),
                        "puncher: out of sockets for the birthday paradox, punching from fewer"
                    );
                    break;
                }
            };
            socket.send_holepunch(remote, true);
            self.birthday_sockets.push(socket);
        }
        debug!(
            sockets = self.birthday_sockets.len() + 1,
            %remote,
            "puncher: birthday sockets open"
        );
        self.start(
            Strategy::BirthdayKeepAlive {
                remote,
                next_socket: 0,
                low_ttl_pass: true,
            },
            Instant::now() + self.timing.birthday_pause,
        );
    }

    fn start(&mut self, strategy: Strategy, first_send_at: Instant) {
        if self.sending.is_some() || self.reached.is_some() {
            return;
        }
        self.sending = Some(Sending {
            strategy,
            sent: 0,
            next_send: Box::pin(tokio::time::sleep_until(first_send_at)),
        });
    }

    pub fn is_probing(&self) -> bool {
        self.sending.is_some()
    }

    /// Answer punches and send as sends fall due.
    ///
    /// For an initiator, `Ready(Some(addr))` the first time a punch gets through, with where
    /// it came from: the hole. [`Puncher::socket`] is then the socket it came in on. A
    /// responder never reports one. `Ready(None)` once the sends have run out, or our own
    /// socket is gone. `Pending` otherwise.
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<SocketAddr>> {
        if let Some(poll) = self.poll_punches(cx) {
            return poll;
        }

        let Some(sending) = self.sending.as_mut() else {
            // Not sending: nothing ends this but its owner.
            return Poll::Pending;
        };
        let (budget, interval) = match sending.strategy {
            Strategy::ConsistentProbe => (self.timing.probe_rounds, self.timing.probe_interval),
            Strategy::RandomPorts { .. } | Strategy::BirthdayKeepAlive { .. } => {
                (self.timing.random_tries, self.timing.random_interval)
            }
        };
        while sending.next_send.as_mut().poll(cx).is_ready() {
            if sending.sent == budget {
                // The last send has had its interval to get an answer.
                debug!(sent = sending.sent, "puncher: out of sends, giving up");
                self.sending = None;
                return Poll::Ready(None);
            }
            sending.sent += 1;
            match &mut sending.strategy {
                Strategy::ConsistentProbe => {
                    for remote in &self.remote_addresses {
                        // JS's `(tries & 3) !== 0`: unverified addresses only on rounds 4, 8, ...
                        if remote.verified || sending.sent.is_multiple_of(4) {
                            self.socket.send_holepunch(remote.addr, false);
                        }
                    }
                }
                Strategy::RandomPorts { remote_host } => {
                    let port: u16 = self
                        .port_guesser
                        .gen_range(u32::from(LOWEST_GUESSED_PORT), 1 << 16)
                        .try_into()
                        .expect("below 1 << 16, so it fits");
                    self.socket
                        .send_holepunch(SocketAddr::new(*remote_host, port), false);
                }
                Strategy::BirthdayKeepAlive {
                    remote,
                    next_socket,
                    low_ttl_pass,
                } => {
                    let socket_count = 1 + self.birthday_sockets.len();
                    if *next_socket == socket_count {
                        *next_socket = 0;
                        *low_ttl_pass = false;
                    }
                    let socket = match *next_socket {
                        0 => &self.socket,
                        i => &self.birthday_sockets[i - 1],
                    };
                    socket.send_holepunch(*remote, *low_ttl_pass);
                    *next_socket += 1;
                }
            }
            let next_send_at = Instant::now() + interval;
            sending.next_send.as_mut().reset(next_send_at);
        }
        Poll::Pending
    }

    /// Take every punch that got through on any of our sockets. `Some` when that ends the
    /// poll: an initiator reached, or our own socket gone.
    fn poll_punches(&mut self, cx: &mut Context<'_>) -> Option<Poll<Option<SocketAddr>>> {
        loop {
            match self.socket.poll_holepunch(cx) {
                Poll::Ready(Some(from)) => {
                    if let Some(reached) = self.on_punch(from, None) {
                        return Some(Poll::Ready(Some(reached)));
                    }
                }
                Poll::Ready(None) => return Some(Poll::Ready(None)),
                Poll::Pending => break,
            }
        }
        for i in 0..self.birthday_sockets.len() {
            // A birthday socket that is gone only takes its mapping with it.
            while let Poll::Ready(Some(from)) = self.birthday_sockets[i].poll_holepunch(cx) {
                if let Some(reached) = self.on_punch(from, Some(i)) {
                    return Some(Poll::Ready(Some(reached)));
                }
            }
        }
        None
    }

    /// A punch from `from` got through, on our own socket (`None`) or birthday socket
    /// `birthday`. Returns `from` if this initiator has just been reached. JS's
    /// `_onholepunchmessage`.
    fn on_punch(&mut self, from: SocketAddr, birthday: Option<usize>) -> Option<SocketAddr> {
        match self.role {
            Role::Responder => {
                // JS answers every one, from the socket it came in on: the initiator stops at
                // the first answer it gets.
                let socket = match birthday {
                    None => &self.socket,
                    Some(i) => &self.birthday_sockets[i],
                };
                socket.send_holepunch(from, false);
                None
            }
            Role::Initiator => {
                if self.reached.is_some() {
                    return None;
                }
                // Keep only the socket the punch came in on, as JS does: that is where the
                // hole is, and the rest go back to the pool.
                if let Some(i) = birthday {
                    self.socket = self.birthday_sockets.swap_remove(i);
                }
                self.birthday_sockets.clear();
                self.reached = Some(from);
                self.sending = None;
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
    use crate::{nat_sampler::NatSampler, socket_pool::SocketPool};

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    const PUBLIC_NODES: u8 = 5;

    fn fast() -> PunchTiming {
        PunchTiming {
            probe_interval: Duration::from_millis(50),
            random_interval: Duration::from_millis(1),
            birthday_pause: Duration::from_millis(5),
            ..Default::default()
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

    /// Client behind a consistent NAT, server behind a random one: the client guesses ports,
    /// the server opens birthday sockets. One of the guesses lands on a birthday mapping, and
    /// the server's answer from that socket reaches the client.
    #[tokio::test]
    async fn a_consistent_client_guesses_its_way_through_to_a_random_server() -> Result<()> {
        let outcome = punch_with_one_random_nat(Side::Server, fast()).await?;
        let reached = outcome.client_reached.expect("a guess should land");
        assert_eq!(reached.ip(), outcome.random_host);
        Ok(())
    }

    /// The other way round: the client opens the birthday sockets and the server guesses. The
    /// client is reached on one of its birthday sockets and keeps that one.
    #[tokio::test]
    async fn a_random_client_is_reached_on_one_of_its_birthday_sockets() -> Result<()> {
        let outcome = punch_with_one_random_nat(Side::Client, fast()).await?;
        let reached = outcome.client_reached.expect("a guess should land");
        assert_eq!(reached, outcome.consistent_external);
        assert_ne!(
            outcome.client_socket_after, outcome.client_socket_before,
            "reached on a birthday socket, so the puncher should have switched to it"
        );
        Ok(())
    }

    /// With only a handful of guesses, nothing lands, and the puncher gives up when they run
    /// out rather than going on.
    #[tokio::test]
    async fn a_random_punch_gives_up_when_its_guesses_run_out() -> Result<()> {
        let timing = PunchTiming {
            random_tries: 5,
            ..fast()
        };
        let outcome = punch_with_one_random_nat(Side::Server, timing).await?;
        assert_eq!(outcome.client_reached, None);
        Ok(())
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Side {
        Client,
        Server,
    }

    struct RandomOutcome {
        client_reached: Option<SocketAddr>,
        /// The random NAT's external host.
        random_host: IpAddr,
        /// The consistent side's sampled, verified address.
        consistent_external: SocketAddr,
        client_socket_before: std::net::SocketAddr,
        client_socket_after: std::net::SocketAddr,
    }

    /// A public network; a client and a server each behind a NAT of its own, the one on
    /// `random_side` symmetric and the other a port-restricted cone. Each samples a pooled
    /// socket; the consistent side guesses ports on the random side's host, and the random
    /// side opens birthday sockets toward the consistent side's verified address.
    async fn punch_with_one_random_nat(
        random_side: Side,
        timing: PunchTiming,
    ) -> Result<RandomOutcome> {
        let net = Network::new();
        let bootstrap_addr = public_addr(0);
        let public = public_network(&net, bootstrap_addr).await?;

        tokio::select! {
            _ = futures::future::join_all(public.iter().cloned().map(drive)) => {
                unreachable!("a node's event loop never finishes")
            }
            result = async {
                futures::future::try_join_all(public[1..].iter().map(Rpc::bootstrap)).await?;
                let nat_for = |side| if side == random_side {
                    NatConfig::symmetric()
                } else {
                    NatConfig::port_restricted_cone()
                };
                let client = natted_node(&net, bootstrap_addr, nat_for(Side::Client), "203.0.113.1", 1).await?;
                let server = natted_node(&net, bootstrap_addr, nat_for(Side::Server), "203.0.113.2", 2).await?;
                let (random, consistent) = match random_side {
                    Side::Client => (&client, &server),
                    Side::Server => (&server, &client),
                };
                assert_eq!(random.nat.firewall(), Firewall::Random, "precondition");
                assert_eq!(consistent.nat.firewall(), Firewall::Consistent, "precondition");
                let random_host = random.mapping_toward_bootstrap.ip();
                let consistent_external = consistent.sampled_address();

                let client_socket_before = client.socket.local_addr()?;
                let mut client_puncher = Puncher::new(client.socket.clone(), Role::Initiator, timing);
                let mut server_puncher = Puncher::new(server.socket.clone(), Role::Responder, timing);
                client_puncher.seed_port_guesses(11);
                server_puncher.seed_port_guesses(12);
                let (random_puncher, random_pool, consistent_puncher) = match random_side {
                    Side::Client => (&mut client_puncher, &client.pool, &mut server_puncher),
                    Side::Server => (&mut server_puncher, &server.pool, &mut client_puncher),
                };
                random_puncher.start_birthday(random_pool, consistent_external);
                consistent_puncher.start_random_probes(random_host);

                let server_answering = async {
                    poll_fn(|cx| server_puncher.poll_next(cx)).await;
                    std::future::pending::<()>().await
                };
                let client_reached = tokio::select! {
                    reached = poll_fn(|cx| client_puncher.poll_next(cx)) => reached,
                    () = server_answering => unreachable!("the server answering never finishes"),
                };
                Ok::<_, Box<dyn std::error::Error>>(RandomOutcome {
                    client_reached,
                    random_host,
                    consistent_external,
                    client_socket_before,
                    client_socket_after: client_puncher.socket().local_addr()?,
                })
            } => result,
        }
    }

    /// One random punch at a time, and none until the interval has passed since the last
    /// ended. JS's `_randomPunchLimit` and `randomPunchInterval`.
    #[tokio::test]
    async fn random_punches_go_one_at_a_time_and_are_spaced_out() {
        let interval = Duration::from_millis(200);
        let random_punches = RandomPunches::new(interval);
        assert!(
            random_punches.try_begin().is_some(),
            "the first may start at once"
        );
        tokio::time::sleep(interval).await;
        let running = random_punches
            .try_begin()
            .expect("the last one ended long enough ago");
        assert!(random_punches.try_begin().is_none(), "one is running");
        drop(running);
        assert!(random_punches.try_begin().is_none(), "one only just ended");
        tokio::time::sleep(interval).await;
        assert!(
            random_punches.try_begin().is_some(),
            "the interval has passed"
        );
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
        let public = public_network(&net, bootstrap_addr).await?;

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

    /// [`PUBLIC_NODES`] reachable nodes, the first of them the bootstrap node at
    /// `bootstrap_addr`. Not yet bootstrapped or driven.
    async fn public_network(net: &Network, bootstrap_addr: SocketAddr) -> Result<Vec<Rpc>> {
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
        Ok(public)
    }

    struct NattedNode {
        _node: Rpc,
        pool: SocketPool,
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
        let pool = SocketPool::new(node.clone(), socket_factory);
        let socket = pool.acquire()?;
        let analysis = NatSampler::new(node.clone(), socket.clone(), true).await;
        let mapping_toward_bootstrap = net
            .external_addr_for(nat, socket.local_addr()?, bootstrap_addr)
            .expect("sampling sent through the NAT");
        Ok(NattedNode {
            _node: node,
            pool,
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
