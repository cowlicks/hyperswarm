use std::{
    mem::replace,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, RwLock, Weak},
    task::{Context, Poll, Waker},
};

use async_compat::Compat;
use dht_rpc::Rpc;
use futures::{Sink, Stream};
use hypercore_handshake::{Cipher, CipherEvent, CipherIo, CipherTrait};
use udx::{HalfOpenStreamHandle, UdxStream};
use uint24le_framing::Uint24LELengthPrefixedFraming;

use crate::{Error, socket_pool::SocketRef};

#[derive(Debug)]
pub enum ConnStep {
    /// Initial State
    Start(HalfOpenStreamHandle),
    /// Handshake Ready
    Ready,
    // Handshake failed
    Failed,
}

pub struct ConnectionInner {
    pub handshake: Cipher,
    pub udx_local_id: u32,
    pub step: ConnStep,
    /// Optional RPC to poll for flushing responses (used by server-side connections)
    pub rpc: Option<Rpc>,
    /// The UDX stream under the handshake's framing, once connected, kept so the connection can
    /// be closed ([`Connection::destroy`]) and its closing seen ([`Connection::is_closed`]).
    pub udx_stream: Option<UdxStream>,
    /// The socket the connection rides on. Held so the node keeps reading it, and keeps it
    /// attached, for as long as the connection lives.
    pub socket: SocketRef,
}

impl std::fmt::Debug for ConnectionInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionInner")
            .field("handshake", &self.handshake)
            .field("udx_local_id", &self.udx_local_id)
            .field("step", &self.step)
            .field("socket", &self.socket)
            //.field("rpc", &self.rpc)
            .finish()
    }
}

impl ConnectionInner {
    pub fn receive_next(&mut self, noise: Vec<u8>) -> Result<CipherEvent, Error> {
        self.handshake.receive_next(noise);
        Ok(self
            .handshake
            .next_decrypted_message()?
            .expect("recieved msg above"))
    }
    pub fn handshake_ready(&self) -> bool {
        self.handshake.ready()
    }
    pub fn udx_local_id(&self) -> u32 {
        self.udx_local_id
    }
    pub fn handshake_set_io(&mut self, io: Box<dyn CipherIo<Error = std::io::Error>>) {
        self.handshake.set_io(io)
    }
    pub fn set_step(&mut self, step: ConnStep) {
        self.step = step;
    }

    fn connect(&mut self, addr: SocketAddr, remote_id: u32) -> Result<(), Error> {
        let socket = self.socket.clone();
        self.connect_on(&socket, addr, remote_id)
    }

    fn connect_on(
        &mut self,
        socket: &SocketRef,
        addr: SocketAddr,
        remote_id: u32,
    ) -> Result<(), Error> {
        let ConnStep::Start(half_stream) = replace(&mut self.step, ConnStep::Failed) else {
            todo!()
        };
        let stream = half_stream.connect_on(socket.socket(), addr, remote_id)?;
        self.socket = socket.clone();

        let framed_udx_stream = Uint24LELengthPrefixedFraming::new(Compat::new(stream.clone()));
        self.handshake_set_io(Box::new(framed_udx_stream));
        self.udx_stream = Some(stream);
        self.step = ConnStep::Ready;
        // Send what the handshake left queued, the secret stream's setup message, now rather
        // than at the application's first poll: JS's stream writes it the moment it connects,
        // and a peer waiting for our first packet (a JS server that is reachable, or either
        // side of a holepunch) hears nothing from us until it does. Flushing only queues what
        // arrives meanwhile, so the application misses nothing; the no-op waker means nothing
        // waits on it, and whatever udx cannot take yet goes at the next poll.
        let _ = Pin::new(&mut self.handshake).poll_flush(&mut Context::from_waker(Waker::noop()));
        Ok(())
    }
}

impl Stream for ConnectionInner {
    type Item = CipherEvent;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(ref mut rpc) = self.rpc {
            while Pin::new(&mut *rpc).poll_next(cx).is_ready() {
                // Keep polling to flush responses
            }
        }
        Pin::new(&mut self.handshake).poll_next(cx)
    }
}
impl Sink<Vec<u8>> for ConnectionInner {
    type Error = std::io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.handshake).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        Pin::new(&mut self.handshake).start_send(item)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.handshake).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.handshake).poll_close(cx)
    }
}
#[derive(Clone)]
pub struct Connection {
    pub inner: Arc<RwLock<ConnectionInner>>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.inner.try_read() {
            Ok(x) => f.debug_struct("Connection").field("inner", &x).finish(),
            Err(_) => f.debug_struct("Connection").field("inner", &()).finish(),
        }
    }
}

macro_rules! w {
    ($self:expr) => {
        $self.inner.write().unwrap()
    };
}
macro_rules! r {
    ($self:expr) => {
        $self.inner.read().unwrap()
    };
}

impl Connection {
    /// A connection whose UDX stream will ride on `socket`.
    pub(crate) fn new(
        handshake: Cipher,
        udx_local_id: u32,
        socket: &SocketRef,
    ) -> std::io::Result<Self> {
        Self::with_rpc(handshake, udx_local_id, socket, None)
    }

    /// As [`Connection::new`], polling `rpc` too, so the server's reply gets flushed.
    pub(crate) fn new_with_rpc(
        handshake: Cipher,
        udx_local_id: u32,
        socket: &SocketRef,
        rpc: Rpc,
    ) -> std::io::Result<Self> {
        Self::with_rpc(handshake, udx_local_id, socket, Some(rpc))
    }

    fn with_rpc(
        handshake: Cipher,
        udx_local_id: u32,
        socket: &SocketRef,
        rpc: Option<Rpc>,
    ) -> std::io::Result<Self> {
        let half_stream = socket.socket().create_stream(udx_local_id)?;
        Ok(Self {
            inner: Arc::new(RwLock::new(ConnectionInner {
                handshake,
                udx_local_id,
                step: ConnStep::Start(half_stream),
                rpc,
                udx_stream: None,
                socket: socket.clone(),
            })),
        })
    }
    pub fn receive_next(&self, noise: Vec<u8>) -> Result<CipherEvent, Error> {
        w!(self).handshake.receive_next(noise);
        Ok(w!(self)
            .handshake
            .next_decrypted_message()?
            .expect("recieved msg above"))
    }
    pub fn step_ready(&self) -> bool {
        matches!(r!(self).step, ConnStep::Ready)
    }
    pub fn handshake_ready(&self) -> bool {
        r!(self).handshake.ready()
    }
    pub fn udx_local_id(&self) -> u32 {
        r!(self).udx_local_id
    }
    pub fn handshake_set_io(&self, io: Box<dyn CipherIo<Error = std::io::Error>>) {
        w!(self).handshake.set_io(io)
    }
    pub fn set_step(&self, step: ConnStep) {
        w!(self).step = step;
    }
    /// The first UDX packet for this connection while it is not connected yet: who sent it
    /// and which socket it arrived on. A holepunching peer connects to wherever the other's
    /// traffic comes from, on the socket it came in on, as JS's does through libudx's
    /// `firewall` hook. Any socket that shares half-open streams with this connection's can
    /// receive it (`udx::UdxSocket::share_streams_with`). An error once connected.
    pub(crate) fn poll_first_packet(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<udx::FirstPacket, Error>> {
        match &self.inner.read().unwrap().step {
            ConnStep::Start(half_open) => half_open.poll_first_packet(cx).map_err(Error::from),
            ConnStep::Ready | ConnStep::Failed => Poll::Ready(Err(Error::PeerHandshakeFailed(
                "the connection is no longer waiting for its first packet".into(),
            ))),
        }
    }

    /// Connect on `socket` rather than the one the connection was created on. It must share
    /// half-open streams with that one, as every pooled socket shares the main socket's. The
    /// connection then holds `socket`, keeping it attached for as long as it lives.
    pub(crate) fn connect_on(
        &self,
        socket: &SocketRef,
        addr: SocketAddr,
        remote_id: u32,
    ) -> Result<(), Error> {
        self.inner
            .write()
            .unwrap()
            .connect_on(socket, addr, remote_id)
    }

    pub fn connect(&self, addr: SocketAddr, remote_id: u32) -> Result<(), Error> {
        w!(self).connect(addr, remote_id)
    }

    /// Get the remote peer's static public key (from Noise handshake).
    ///
    /// For server-side connections (responder), this returns the initiator's public key.
    /// For client-side connections (initiator), returns None (client already knows the server key).
    pub fn get_remote_static(&self) -> Option<[u8; 32]> {
        r!(self).handshake.get_remote_static()
    }

    /// Get the handshake hash.
    ///
    /// This is a unique identifier for this encrypted session, the same on both sides.
    /// Used for capability verification in hypercore replication.
    ///
    /// Returns `None` until the handshake is complete.
    pub fn handshake_hash(&self) -> Option<Vec<u8>> {
        r!(self).handshake.handshake_hash().map(|h| h.to_vec())
    }

    /// Close the connection, for every handle to it: the remote sees it end, and reads here
    /// end too. Does nothing before the connection is connected. JS's `conn.destroy()`.
    pub fn destroy(&self) {
        if let Some(udx_stream) = &r!(self).udx_stream {
            // Closing starts at once; the returned future only reports when it has drained.
            drop(udx_stream.close());
        }
    }

    /// Whether the connection has closed, from either end. `false` before it is connected.
    pub fn is_closed(&self) -> bool {
        r!(self)
            .udx_stream
            .as_ref()
            .is_some_and(|udx_stream| udx_stream.closed())
    }

    /// Bytes received on the connection's UDX stream so far. 0 before it is connected.
    pub fn bytes_received(&self) -> usize {
        r!(self)
            .udx_stream
            .as_ref()
            .map_or(0, |udx_stream| udx_stream.stats().rx_bytes)
    }

    /// A handle that does not keep the connection open: once every [`Connection`] is dropped,
    /// the connection closes and [`WeakConnection::upgrade`] returns `None`.
    pub fn downgrade(&self) -> WeakConnection {
        WeakConnection(Arc::downgrade(&self.inner))
    }
}

/// A [`Connection`] handle that does not keep it open. See [`Connection::downgrade`].
#[derive(Clone, Debug)]
pub struct WeakConnection(Weak<RwLock<ConnectionInner>>);

impl WeakConnection {
    /// The connection, if some [`Connection`] handle still keeps it open.
    pub fn upgrade(&self) -> Option<Connection> {
        self.0.upgrade().map(|inner| Connection { inner })
    }

    /// Whether the connection is gone: every handle dropped, or closed from either end.
    pub fn is_closed(&self) -> bool {
        self.upgrade()
            .is_none_or(|connection| connection.is_closed())
    }
}

impl Stream for Connection {
    type Item = CipherEvent;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut inner = self.inner.write().unwrap();
        // Poll the RPC to flush any pending responses
        if let Some(ref mut rpc) = inner.rpc {
            while Pin::new(&mut *rpc).poll_next(cx).is_ready() {
                // Keep polling to flush responses
            }
        }
        Pin::new(&mut inner.handshake).poll_next(cx)
    }
}
impl Sink<Vec<u8>> for Connection {
    type Error = std::io::Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner.write().unwrap().handshake).poll_ready(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        Pin::new(&mut self.inner.write().unwrap().handshake).start_send(item)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner.write().unwrap().handshake).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner.write().unwrap().handshake).poll_close(cx)
    }
}

impl CipherTrait for Connection {
    fn remote_public_key(&self) -> Option<[u8; hypercore_handshake::state_machine::PUBLIC_KEYLEN]> {
        self.inner.read().unwrap().handshake.get_remote_static()
    }

    fn local_public_key(&self) -> [u8; hypercore_handshake::state_machine::PUBLIC_KEYLEN] {
        self.inner.read().unwrap().handshake.get_local_public_key()
    }

    fn handshake_hash(&self) -> Option<Vec<u8>> {
        self.inner
            .read()
            .unwrap()
            .handshake
            .handshake_hash()
            .map(|h| h.to_vec())
    }
    fn is_initiator(&self) -> bool {
        self.inner.read().unwrap().handshake.is_initiator()
    }
}
