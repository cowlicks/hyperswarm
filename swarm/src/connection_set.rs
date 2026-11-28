//! The swarm's connections, at most one per remote public key.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use dht_rpc::IdBytes;
use hyperdht::WeakConnection;

/// How long a connection a peer opened to us may go without receiving anything before we take
/// it for an orphan: a handshake we answered but the client never completed (its reply got
/// lost, say). A real client sends at once.
pub const ORPHANED_SERVER_CONNECTION_AFTER: Duration = Duration::from_secs(3);

/// One remote peer's connection, or our attempt at one.
#[derive(Debug)]
pub struct ConnectionInfo {
    /// Whether we initiated it (client) or accepted it (server).
    pub client: bool,
    /// The connection, held weakly so the application decides how long it lives. `None` while
    /// our own attempt is still in flight.
    pub connection: Option<WeakConnection>,
    /// When it was added.
    pub established: Instant,
}

impl ConnectionInfo {
    /// Our attempt to connect, not yet answered.
    pub fn pending_client() -> Self {
        Self {
            client: true,
            connection: None,
            established: Instant::now(),
        }
    }

    /// A connection that is up.
    pub fn connected(client: bool, connection: WeakConnection) -> Self {
        Self {
            client,
            connection: Some(connection),
            established: Instant::now(),
        }
    }

    /// Our own attempt, still in flight.
    pub fn is_pending_client(&self) -> bool {
        self.client && self.connection.is_none()
    }

    /// The connection is gone: every handle dropped, or closed from either end. An attempt
    /// still in flight is not closed.
    pub fn is_closed(&self) -> bool {
        self.connection
            .as_ref()
            .is_some_and(|connection| connection.is_closed())
    }

    /// A connection the peer opened to us that has received nothing for
    /// [`ORPHANED_SERVER_CONNECTION_AFTER`]: the client never completed it, so it only blocks
    /// the peer's next attempt until UDX gives up on it.
    pub fn looks_orphaned(&self) -> bool {
        !self.client
            && self.established.elapsed() >= ORPHANED_SERVER_CONNECTION_AFTER
            && self
                .connection
                .as_ref()
                .and_then(|connection| connection.upgrade())
                .is_some_and(|connection| connection.bytes_received() == 0)
    }
}

/// When a peer connects to us while we already have a connection (or an attempt) to it, whether
/// to keep the incoming one. Yes if the existing one is gone (closed, or an orphan: see
/// [`ConnectionInfo::looks_orphaned`]); otherwise, as in JS hyperswarm, keep the connection
/// initiated by the peer with the larger public key, which both peers work out the same way,
/// so they keep the same connection.
///
/// JS also keeps the new one when the existing one has moved bytes both ways, taken as the other
/// side having lost it and reconnecting. Not copied: in a simultaneous dial where both
/// connections already carry data, each side would keep a different one and both would die.
pub fn keep_incoming_connection(
    our_public_key: &IdBytes,
    remote_public_key: &IdBytes,
    existing_is_gone: bool,
) -> bool {
    existing_is_gone || our_public_key.0 < remote_public_key.0
}

/// The swarm's connections, at most one per remote public key.
#[derive(Debug, Default)]
pub struct ConnectionSet {
    connections: HashMap<IdBytes, ConnectionInfo>,
}

impl ConnectionSet {
    /// Create a new empty ConnectionSet
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether we have a connection, or an attempt in flight, to this peer
    pub fn has(&self, public_key: &IdBytes) -> bool {
        self.connections.contains_key(public_key)
    }

    /// The connection, or attempt, to this peer
    pub fn get(&self, public_key: &IdBytes) -> Option<&ConnectionInfo> {
        self.connections.get(public_key)
    }

    /// Record a connection or attempt, replacing whatever was there
    pub fn insert(&mut self, public_key: IdBytes, info: ConnectionInfo) {
        self.connections.insert(public_key, info);
    }

    /// Remove a connection
    pub fn remove(&mut self, public_key: &IdBytes) -> Option<ConnectionInfo> {
        self.connections.remove(public_key)
    }

    /// The peers whose connection has closed
    pub fn closed(&self) -> Vec<IdBytes> {
        self.connections
            .iter()
            .filter(|(_, info)| info.is_closed())
            .map(|(public_key, _)| *public_key)
            .collect()
    }

    /// Get the total number of connections, counting attempts in flight
    pub fn len(&self) -> usize {
        self.connections.len()
    }

    /// Check if the set is empty
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    /// Iterate over all public keys
    pub fn keys(&self) -> impl Iterator<Item = &IdBytes> {
        self.connections.keys()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_peers_keep_the_connection_the_larger_key_initiated() {
        let smaller = IdBytes([1; 32]);
        let larger = IdBytes([2; 32]);
        // The larger key's side rejects the smaller key's incoming connection (keeping its own),
        // and the smaller key's side keeps the larger key's incoming connection (dropping its
        // own). Either way the larger key's connection survives.
        assert!(!keep_incoming_connection(&larger, &smaller, false));
        assert!(keep_incoming_connection(&smaller, &larger, false));
    }

    #[test]
    fn an_incoming_connection_replaces_one_that_is_gone() {
        let smaller = IdBytes([1; 32]);
        let larger = IdBytes([2; 32]);
        assert!(keep_incoming_connection(&larger, &smaller, true));
    }

    #[test]
    fn a_pending_attempt_is_not_closed() {
        let mut set = ConnectionSet::new();
        let pk = IdBytes::random();
        set.insert(pk, ConnectionInfo::pending_client());
        assert!(set.get(&pk).unwrap().is_pending_client());
        assert!(set.closed().is_empty());
        assert!(set.remove(&pk).is_some());
        assert!(!set.has(&pk));
    }
}
