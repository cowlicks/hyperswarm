//! A node must not lose incoming requests while it drives a query of its own.
//!
//! Every future handed out by [`Rpc`] - a query, a request, a bootstrap - drives the same
//! state machine, because that is the only way for anything to make progress. So a node
//! that is busy with its own query is still the node that has to answer other peers, and
//! an [`RpcEvent`] that comes out of the state machine while a query happens to be the
//! thing polling it belongs to whoever polls [`Rpc`] as a `Stream`, not to the query.
//! Dropping it strands the requester on a reply that never comes.

use std::{net::SocketAddr, time::Duration};

use dht_rpc::{
    Command, DhtConfig, ExternalCommand, IdBytes, Peer, QueryArgs, Rpc, RpcEvent, commands,
};
use futures::StreamExt;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const REQUESTS: usize = 5;
/// Any external command will do - the point is that it surfaces as an event.
const TEST_COMMAND: Command = Command::External(ExternalCommand(7));
/// Long enough for five localhost round trips, short enough to keep the test quick.
const HAMMER_TIME: Duration = Duration::from_millis(400);

#[tokio::test]
async fn incoming_requests_survive_a_concurrent_query() -> Result<()> {
    assert_none_dropped_while(Busy::Querying).await
}

/// The same with a lone request in flight. A request future used to pop the node's next
/// event off the queue and throw it away, rather than just driving the node the way the
/// query and bootstrap futures do.
#[tokio::test]
async fn incoming_requests_survive_a_concurrent_request() -> Result<()> {
    assert_none_dropped_while(Busy::Requesting).await
}

/// What keeps the server's state machine polled, in place of its own event loop.
#[derive(Clone, Copy)]
enum Busy {
    Querying,
    Requesting,
}

async fn assert_none_dropped_while(busy: Busy) -> Result<()> {
    let bootstrap = Rpc::with_config(
        DhtConfig::default()
            .set_firewalled(false)
            .empty_bootstrap_nodes()
            .bind("127.0.0.1:0")?,
    )
    .await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    let received = tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = scenario(bootstrap_addr, busy) => result?,
    };

    assert_eq!(
        received, REQUESTS,
        "a request that arrived while the node was busy with its own was dropped instead of \
         being surfaced as an RpcEvent"
    );
    Ok(())
}

async fn scenario(bootstrap_addr: SocketAddr, busy: Busy) -> Result<usize> {
    let server = node(bootstrap_addr).await?;
    let client = node(bootstrap_addr).await?;
    let server_addr = server.local_addr()?;

    // Both join at once, with both being polled. Joining them one after the other would
    // leave the first one deaf while the second one tries to route through it, and the
    // second would just sit there until the peer timeout gave up on it.
    tokio::select! {
        _ = futures::future::join_all([server.clone(), client.clone()].map(drive)) => {
            unreachable!("a node's event loop never finishes")
        }
        result = futures::future::try_join(server.bootstrap(), client.bootstrap()) => {
            result?;
        }
    }

    // The server's state machine is polled *only* by its own query or request for the whole
    // window the client is sending in. Nothing here polls the server as a `Stream` yet, so
    // every arriving datagram is read by that poll - which is exactly the case that used to
    // lose events.
    let keep_busy = async {
        match busy {
            Busy::Querying => query_continuously(&server).await,
            Busy::Requesting => request_continuously(&server).await,
        }
    };
    tokio::select! {
        _ = keep_busy => unreachable!("the busy loop runs until cancelled"),
        _ = tokio::time::timeout(HAMMER_TIME, hammer(&client, server_addr)) => {}
    }

    // Now play the part of the node's request handler and count what actually got through.
    let mut events = server.clone();
    let mut received = 0;
    while received < REQUESTS {
        match tokio::time::timeout(Duration::from_millis(500), events.next()).await {
            Ok(Some(RpcEvent::CustomRequest(_))) => received += 1,
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    Ok(received)
}

/// Keep a query in flight so that the node is never idle and never polled as a `Stream`.
async fn query_continuously(rpc: &Rpc) {
    loop {
        let mut query = rpc.query(QueryArgs::new(commands::FIND_NODE, IdBytes::random()));
        while query.next().await.is_some() {}
        let _ = query.await;
    }
}

/// Keep a request in flight to a peer that never answers, so it stays pending throughout.
async fn request_continuously(rpc: &Rpc) {
    // Bound, so the requests go nowhere rather than bouncing off a closed port.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a silent socket");
    let silent_addr = silent.local_addr().expect("silent socket address");
    loop {
        let _ = rpc
            .request(commands::PING, None, None, Peer::new(silent_addr), None)
            .await;
    }
}

/// Send requests the server has no handler for. They are never answered - all we care
/// about is whether the server sees them at all.
async fn hammer(rpc: &Rpc, server_addr: SocketAddr) {
    let destination = Peer::new(server_addr);
    let mut pending: futures::stream::FuturesUnordered<_> = (0..REQUESTS)
        .map(|i| {
            rpc.request(
                TEST_COMMAND,
                Some(IdBytes::random()),
                Some(vec![i as u8]),
                destination.clone(),
                None,
            )
        })
        .collect();
    while pending.next().await.is_some() {}
}

async fn node(bootstrap_addr: SocketAddr) -> Result<Rpc> {
    Ok(Rpc::with_config(
        DhtConfig::default()
            .set_firewalled(false)
            .add_bootstrap_node(bootstrap_addr)
            .bind("127.0.0.1:0")?,
    )
    .await?)
}

async fn drive(mut rpc: Rpc) {
    while rpc.next().await.is_some() {}
}
