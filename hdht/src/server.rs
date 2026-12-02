use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
};

use dht_rpc::{IdBytes, generic_hash};
use futures::Stream;
use tokio::sync::mpsc;

use crate::{
    Keypair, Result, adht::DhtInner, announcer::Announcer, next_router::connection::Connection,
};

pub struct Server {
    rx: mpsc::Receiver<Result<Connection>>,
    dht: Arc<RwLock<DhtInner>>,
    announcer: Announcer,
    target: IdBytes,
}

impl Server {
    pub fn new(
        rx: mpsc::Receiver<Result<Connection>>,
        keypair: Keypair,
        dht: Arc<RwLock<DhtInner>>,
    ) -> Self {
        let target = IdBytes(generic_hash(&*keypair.public));
        let announcer = Announcer::new(dht.read().unwrap().get_rpc(), keypair, target);
        Self {
            rx,
            dht,
            announcer,
            target,
        }
    }

    /// Current relay addresses from the announcer (newest generation).
    pub fn relay_addresses(&self) -> Vec<SocketAddr> {
        self.announcer.relay_addresses()
    }
}

impl Stream for Server {
    type Item = Result<Connection>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        _ = Pin::new(&mut *self.dht.write().unwrap()).poll_next(cx);
        _ = Pin::new(&mut self.announcer).poll_next(cx);
        // A firewalled server's handshakes offer these relays to clients that need to punch.
        let (relays, all_relay_addresses) = (
            self.announcer.relays(),
            self.announcer.all_relay_addresses(),
        );
        self.dht
            .write()
            .unwrap()
            .set_listener_relays(&self.target, relays, all_relay_addresses);
        Pin::new(&mut self.rx).poll_recv(cx)
    }
}
