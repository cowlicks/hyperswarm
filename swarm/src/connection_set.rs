//! The swarm's connections, at most one per remote public key.

use std::{collections::HashMap, time::Instant};

use dht_rpc::IdBytes;
use hyperdht::WeakConnection;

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
}

/// When a peer connects to us while we already have a connection (or an attempt) to it, whether
/// to keep the incoming one. As in JS hyperswarm: yes if the existing one is gone; otherwise
/// keep the connection initiated by the peer with the larger public key, which both peers work
/// out the same way, so they keep the same connection. (JS also keeps the new one when the
/// existing one has moved bytes both ways, taken as the other side having lost it and
/// reconnecting; we don't count bytes.)
pub fn keep_incoming_connection(
    our_public_key: &IdBytes,
    remote_public_key: &IdBytes,
    existing_is_closed: bool,
) -> bool {
    existing_is_closed || our_public_key.0 < remote_public_key.0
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
