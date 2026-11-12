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
    pub fn defualt_bind() -> Result<Self> {
        Ok(MessageDataStream::new(UdxSocket::bind("127.0.0.1:0")?))
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    pub fn socket(&self) -> UdxSocket {
        self.socket.clone()
    }
}

impl Stream for MessageDataStream {
    type Item = Result<(MsgData, SocketAddr)>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Keep the receive future between polls: it holds our place in the socket's queue, and
        // the socket wakes the waker it registered when a datagram arrives.
        let mut next_message = self
            .next_message
            .take()
            .unwrap_or_else(|| self.socket.recv());
        match Pin::new(&mut next_message).poll(cx) {
            Poll::Ready(Ok((addr, buff))) => match MsgData::decode(&buff) {
                Ok((msg, _rest)) => {
                    debug_assert!(_rest.is_empty());
                    Poll::Ready(Some(Ok((msg, addr))))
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
        let mut one = MessageDataStream::defualt_bind()?;
        let mut two = MessageDataStream::defualt_bind()?;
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
        assert_eq!(result, expected);

        Ok(())
    }
}
