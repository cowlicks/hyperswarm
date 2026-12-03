use std::{
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use compact_encoding::CompactEncoding;
use futures::{Future, Sink, Stream};
use udx::{RecvFuture, UdxSocket};

use crate::Result;

use super::message::MsgData;

// Wrapper struct around UdxSocket that handles Messages
pub struct MessageDataStream {
    socket: UdxSocket,
    next_message: Option<RecvFuture>,
}

impl MessageDataStream {
    pub fn new(socket: UdxSocket) -> Self {
        Self {
            socket,
            next_message: Default::default(),
        }
    }
    pub fn bind<A: std::net::ToSocketAddrs>(addr: A) -> Result<Self> {
        let socket = UdxSocket::bind(addr)?;
        Ok(MessageDataStream::new(socket))
    }
    /// Every interface, on a port the OS picks, as JS dht-rpc binds. A socket bound to
    /// loopback cannot send off the machine at all (Linux refuses with `EINVAL`), so a node on
    /// one could reach nothing but local nodes.
    pub fn default_bind() -> Result<Self> {
        Ok(MessageDataStream::new(UdxSocket::bind("0.0.0.0:0")?))
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    pub fn socket(&self) -> UdxSocket {
        self.socket.clone()
    }
}

/// What arrived on a socket.
#[derive(Debug, Clone, PartialEq)]
#[expect(
    clippy::large_enum_variant,
    reason = "nearly every datagram is a `Message`, so boxing it would add an allocation per \
              message to save space only on the rare holepunch"
)]
pub enum Incoming {
    /// An rpc message.
    Message(MsgData),
    /// A datagram of one byte or less. A holepuncher sends these to open a NAT mapping, and
    /// the only thing they say is that a packet from the sender's address got through. JS
    /// draws the line the same way: anything longer goes to dht-rpc (`buf.byteLength > 1`).
    Holepunch,
}

/// The longest datagram that is a holepunch rather than an rpc message.
const MAX_HOLEPUNCH_LEN: usize = 1;

impl Stream for MessageDataStream {
    type Item = Result<(Incoming, SocketAddr)>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Keep the receive future between polls: it holds our place in the socket's queue, and
        // the socket wakes the waker it registered when a datagram arrives.
        let mut next_message = self
            .next_message
            .take()
            .unwrap_or_else(|| self.socket.recv());
        match Pin::new(&mut next_message).poll(cx) {
            Poll::Ready(Ok((addr, buff))) if buff.len() <= MAX_HOLEPUNCH_LEN => {
                Poll::Ready(Some(Ok((Incoming::Holepunch, addr))))
            }
            Poll::Ready(Ok((addr, buff))) => match MsgData::decode(&buff) {
                Ok((msg, _rest)) => {
                    debug_assert!(_rest.is_empty());
                    Poll::Ready(Some(Ok((Incoming::Message(msg), addr))))
                }
                // TODO we should pass through the address that we got this error from
                // but to do that we need to add a new: enum MsgDataStreamError and use it here
                Err(e) => Poll::Ready(Some(Err(e.into()))),
            },
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e.into()))),
            Poll::Pending => {
                self.next_message = Some(next_message);
                Poll::Pending
            }
        }
    }
}

impl Sink<(MsgData, SocketAddr)> for MessageDataStream {
    type Error = crate::Error;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: (MsgData, SocketAddr)) -> Result<()> {
        let (message, addr) = item;
        let buff = message.to_encoded_bytes()?;
        self.socket.send(addr, &buff);
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        // No buffering in UdxSocket, so no need to flush
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        // No special cleanup needed
        Poll::Ready(Ok(()))
    }
}

impl std::fmt::Debug for MessageDataStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageDataStream")
            .field("socket", &self.socket)
            .field("next_message", &self.next_message.is_some())
            .finish()
    }
}
#[cfg(test)]
mod test {
    use crate::{Peer, message::ReplyMsgData};
    use futures::{SinkExt, StreamExt};

    use super::*;
    #[tokio::test]
    async fn bar() -> Result<()> {
        let mut one = MessageDataStream::default_bind()?;
        let mut two = MessageDataStream::default_bind()?;
        let expected = MsgData::Reply(ReplyMsgData {
            tid: 0,
            to: Peer {
                id: None,
                addr: "0.0.0.0:666".parse()?,
                referrer: None,
            },
            id: None,
            token: None,
            closer_nodes: vec![],
            error: 0,
            value: None,
        });
        one.send((expected.clone(), two.local_addr()?)).await?;
        let (result, _sender) = two.next().await.unwrap()?;
        assert_eq!(result, Incoming::Message(expected));

        Ok(())
    }
}
