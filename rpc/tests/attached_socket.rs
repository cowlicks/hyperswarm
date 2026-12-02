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
    Command, Error, ExternalCommand, Incoming, MessageDataStream, MsgData, OutRequestBuilder, Peer,
    RequestMsgData, Rpc, RpcEvent, SocketId, commands, id_from_address,
};
use futures::{SinkExt, StreamExt};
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

/// A holepunch is a datagram of one byte, and all it says is that a packet from its sender
/// got through to this socket. The node reports which socket and which sender, so whoever
/// owns the socket can tell its punch has landed.
#[tokio::test]
async fn a_holepunch_on_an_attached_socket_is_reported() -> Result<()> {
    // Nothing consumes the node's events here: the socket's holder hears its punches anyway.
    let node = bootstrapper().await?;
    let attached = UdxSocket::bind("127.0.0.1:0")?;
    let attached_addr = attached.local_addr()?;
    let socket = node.attach_socket(attached);
    let other = node.attach_socket(UdxSocket::bind("127.0.0.1:0")?);

    let puncher = UdxSocket::bind("127.0.0.1:0")?;
    puncher.send(attached_addr, &[0]);

    // The deadline checked first: `timeout` polls the waiting future again when it expires,
    // which would hide a missing wake-up behind the delay.
    let from = tokio::select! {
        biased;
        () = tokio::time::sleep(Duration::from_millis(500)) => {
            panic!("the holepunch never woke the socket's holder")
        }
        from = std::future::poll_fn(|cx| node.poll_holepunch(socket, cx)) => from,
    };
    assert_eq!(
        from,
        Some(puncher.local_addr()?),
        "reported the wrong sender"
    );
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(node.poll_holepunch(other, cx)))
            .await
            .is_pending(),
        "reported on a socket it did not reach"
    );
    Ok(())
}

/// A detached socket has nothing more to report, and says so rather than waiting forever.
#[tokio::test]
async fn a_detached_socket_reports_no_more_holepunches() -> Result<()> {
    let node = bootstrapper().await?;
    let socket = node.attach_socket(UdxSocket::bind("127.0.0.1:0")?);
    node.detach_socket(socket);
    let polled =
        std::future::poll_fn(|cx| std::task::Poll::Ready(node.poll_holepunch(socket, cx))).await;
    assert_eq!(polled, std::task::Poll::Ready(None));
    Ok(())
}

/// The main socket is the node itself, and nothing punches through to it, so a holepunch
/// there is dropped, as JS dht-rpc drops it. Before this it failed to decode and was logged
/// as a socket error.
///
/// A request sent right after it is the marker. Both leave from one socket, whose send queue
/// keeps them in order, and arrive on one socket, so the marker cannot be reported before the
/// holepunch would have been. (Two sending sockets would race: each has a driver of its own.)
#[tokio::test]
async fn a_holepunch_on_the_main_socket_is_ignored() -> Result<()> {
    let mut node = bootstrapper().await?;
    let node_addr = node.local_addr()?;

    let mut sender = MessageDataStream::defualt_bind()?;
    sender.socket().send(node_addr, &[0]);
    let marker = RequestMsgData {
        tid: 1,
        to: Peer::new(node_addr),
        command: MARKER_COMMAND,
        id: None,
        token: None,
        target: None,
        value: None,
    };
    sender.send((MsgData::Request(marker), node_addr)).await?;

    let event = tokio::time::timeout(Duration::from_secs(1), next_notable_event(&mut node))
        .await
        .expect("the marker request was never reported");
    assert!(
        matches!(event, RpcEvent::CustomRequest(_)),
        "a holepunch on the main socket was reported: {event:?}"
    );
    Ok(())
}

/// A node that misses one request from an attached socket keeps its place in the routing
/// table. Such requests may be sent only once (NAT sampling does), and one lost datagram is
/// no evidence a node has gone. The same timeout on the main socket does evict it: that is
/// the control, and the rule since a node that stops answering is most likely gone.
#[tokio::test]
async fn a_timeout_on_an_attached_socket_leaves_the_routing_table_alone() -> Result<()> {
    let bootstrap = bootstrapper().await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = async {
            let departing = joined_node(bootstrap_addr).await?;
            let departing_addr = departing.local_addr()?;
            let departing_id = departing.id();
            // Keep the departing node answering until the node has met it directly: its reply
            // carries its id, which is what puts it in the routing table.
            let node = tokio::select! {
                _ = drive(departing.clone()) => unreachable!("a node's event loop never finishes"),
                node = async {
                    let node = joined_node(bootstrap_addr).await?;
                    node.ping(Peer::new(departing_addr)).await?;
                    Ok::<_, Box<dyn std::error::Error>>(node)
                } => node?,
            };
            let knows_departing =
                || node.closer_nodes(departing_id).iter().any(|p| p.addr == departing_addr);
            assert!(knows_departing(), "precondition: the node should know the departing one");
            drop(departing);

            let socket = node.attach_socket(UdxSocket::bind("127.0.0.1:0")?);
            let once_from = |socket| {
                let request = node.request_from_builder(
                    OutRequestBuilder::new(Peer::new(departing_addr), commands::PING)
                        .socket(socket)
                        .send_once(),
                );
                async move {
                    tokio::time::timeout(Duration::from_secs(3), request)
                        .await
                        .expect("a send-once request should time out after about 1 s")
                }
            };

            assert!(matches!(once_from(socket).await, Err(Error::Timeout(_))));
            assert!(
                knows_departing(),
                "one timeout on an attached socket evicted the node"
            );

            assert!(matches!(once_from(SocketId::MAIN).await, Err(Error::Timeout(_))));
            assert!(
                !knows_departing(),
                "control: a timeout on the main socket should evict the node"
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        } => result?,
    }
    Ok(())
}

/// Any external command will do: the node has no handler, so it just surfaces as an event.
const MARKER_COMMAND: Command = Command::External(ExternalCommand(7));

/// The next incoming request, skipping the node's routine events.
async fn next_notable_event(node: &mut Rpc) -> RpcEvent {
    loop {
        match node.next().await {
            Some(event @ RpcEvent::CustomRequest(_)) => {
                return event;
            }
            Some(_) => continue,
            None => panic!("a node's event stream never ends"),
        }
    }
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
            let Incoming::Message(MsgData::Request(request)) = message else {
                panic!("expected a request, got {message:?}");
            };
            Ok(request.id)
        }
    }
}
