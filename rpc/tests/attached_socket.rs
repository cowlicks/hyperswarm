//! A node can talk from sockets besides its main one, as JS dht-rpc does when handed
//! `opts.socket`. Holepunching needs this: each connection gets a socket, and so a NAT
//! mapping, of its own, and negotiates the punch from it.
//!
//! The rule that makes this safe is that such traffic is *external*. The main socket is the
//! node: its address is what the node id is the hash of, and what the routing table knows
//! it by. Another socket has a different address, so a message from it must not claim the
//! node's id, and what peers report seeing on it must not change who the node thinks it is.

mod common;

use std::time::{Duration, Instant};

use common::{Result, bootstrapper, drive, joined_node, v4};
use dht_rpc::{
    Error, MessageDataStream, MsgData, OutRequestBuilder, Peer, Rpc, SocketId, commands,
    id_from_address,
};
use futures::StreamExt;
use udx::UdxSocket;

/// The request leaves from the attached socket, and its reply comes back to it.
#[tokio::test]
async fn a_request_from_an_attached_socket_is_answered_on_it() -> Result<()> {
    let bootstrap = bootstrapper().await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = async {
            let node = joined_node(bootstrap_addr).await?;
            let attached = UdxSocket::bind("127.0.0.1:0")?;
            let attached_addr = attached.local_addr()?;
            let socket = node.attach_socket(attached);

            let response = ping(&node, bootstrap_addr, socket).await?;

            assert_eq!(response.socket, socket, "the reply should arrive on the attached socket");
            assert_eq!(
                response.response.to.addr, attached_addr,
                "the responder should have seen the request come from the attached socket"
            );
            assert_ne!(response.response.to.addr, node.local_addr()?);
            Ok::<_, Box<dyn std::error::Error>>(())
        } => result?,
    }
    Ok(())
}

/// What peers report seeing on an attached socket is that socket's address, and must never
/// be taken for the node's own.
///
/// Forty replies is more than the 32 samples the node keeps of its own address, so if they
/// were counted the attached address would win outright and the node would re-settle on it.
#[tokio::test]
async fn an_attached_socket_does_not_move_the_node_id() -> Result<()> {
    let bootstrap = bootstrapper().await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = async {
            let node = joined_node(bootstrap_addr).await?;
            let settled_id = id_from_address(v4(node.local_addr()?));
            assert_eq!(node.id(), settled_id, "precondition: the node settled on its address");

            let attached = UdxSocket::bind("127.0.0.1:0")?;
            let attached_addr = attached.local_addr()?;
            let socket = node.attach_socket(attached);
            for _ in 0..40 {
                ping(&node, bootstrap_addr, socket).await?;
            }

            assert_eq!(
                node.id(),
                settled_id,
                "replies on an attached socket moved the node's id"
            );
            assert!(
                !bootstrap
                    .closer_nodes(id_from_address(v4(attached_addr)))
                    .iter()
                    .any(|peer| peer.addr == attached_addr),
                "the peer took the attached socket into its routing table"
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        } => result?,
    }
    Ok(())
}

/// A node id is the hash of the main socket's address, so a message from any other socket
/// claiming it would fail the receiver's check. JS sends none from those sockets.
#[tokio::test]
async fn requests_carry_the_node_id_only_from_the_main_socket() -> Result<()> {
    let bootstrap = bootstrapper().await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = async {
            let node = joined_node(bootstrap_addr).await?;
            let socket = node.attach_socket(UdxSocket::bind("127.0.0.1:0")?);

            assert_eq!(
                id_sent_from(&node, SocketId::MAIN).await?,
                Some(node.id().0),
                "control: the main socket should send the node's id"
            );
            assert_eq!(
                id_sent_from(&node, socket).await?,
                None,
                "an attached socket sent the node's id"
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        } => result?,
    }
    Ok(())
}

/// Detaching a socket abandons the requests still waiting for a reply on it. They fail at
/// once, rather than after the ~3 seconds of resends a timeout would take.
#[tokio::test]
async fn detaching_fails_requests_still_in_flight() -> Result<()> {
    let bootstrap = bootstrapper().await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = async {
            let node = joined_node(bootstrap_addr).await?;
            let socket = node.attach_socket(UdxSocket::bind("127.0.0.1:0")?);
            let mut silent = MessageDataStream::defualt_bind()?;

            let mut request = std::pin::pin!(node.request_from_builder(
                OutRequestBuilder::new(Peer::new(silent.local_addr()?), commands::PING)
                    .socket(socket),
            ));
            // Drive the request until it has really gone out.
            tokio::select! {
                _ = &mut request => panic!("nobody answers, so the request cannot finish yet"),
                received = silent.next() => { received.expect("socket closed")?; }
            }

            let started = Instant::now();
            node.detach_socket(socket);
            let outcome = tokio::time::timeout(Duration::from_millis(500), request)
                .await
                .expect("an abandoned request should fail at once, not wait for a timeout");

            assert!(
                matches!(outcome, Err(Error::RecvError(_))),
                "expected the request to be abandoned, got {outcome:?}"
            );
            assert!(started.elapsed() < Duration::from_millis(500));
            Ok::<_, Box<dyn std::error::Error>>(())
        } => result?,
    }
    Ok(())
}

async fn ping(
    node: &Rpc,
    to: std::net::SocketAddr,
    socket: SocketId,
) -> dht_rpc::Result<std::sync::Arc<dht_rpc::InResponse>> {
    node.request_from_builder(OutRequestBuilder::new(Peer::new(to), commands::PING).socket(socket))
        .await
}

/// Send a ping from `socket` to a bare listener, and report the id it carried.
async fn id_sent_from(node: &Rpc, socket: SocketId) -> Result<Option<[u8; 32]>> {
    let mut listener = MessageDataStream::defualt_bind()?;
    let request = node.request_from_builder(
        OutRequestBuilder::new(Peer::new(listener.local_addr()?), commands::PING).socket(socket),
    );
    tokio::select! {
        _ = request => panic!("the listener never answers, so the request cannot finish"),
        received = listener.next() => {
            let (message, _from) = received.expect("socket closed")?;
            let MsgData::Request(request) = message else {
                panic!("expected a request, got {message:?}");
            };
            Ok(request.id)
        }
    }
}
