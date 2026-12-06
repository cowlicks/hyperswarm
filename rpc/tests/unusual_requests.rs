//! Requests a node is asked to make outside its own queries, where a reply or a send failure
//! has no query to go to and used to reach a `todo!()`.

use std::{
    net::{Ipv6Addr, SocketAddr},
    time::Duration,
};

use dht_rpc::{Error, IdBytes, Peer, commands};

mod common;
use common::{Result, bootstrapper, drive};

/// A reply to a `FIND_NODE` sent with `Rpc::request` rather than by a query goes to the
/// request, and the node carries on.
#[tokio::test]
async fn a_find_node_outside_a_query_gets_its_reply() -> Result<()> {
    let server = bootstrapper().await?;
    let client = bootstrapper().await?;
    let server_address = server.local_addr()?;

    let request = client.request(
        commands::FIND_NODE,
        Some(IdBytes::random()),
        None,
        Peer::new(server_address),
        None,
    );
    let response = tokio::select! {
        _ = drive(server.clone()) => unreachable!("a node's event loop never finishes"),
        response = request => response?,
    };
    assert_eq!(response.peer.addr, server_address);

    // The client is still alive and answering.
    let ping = server.ping(Peer::new(client.local_addr()?));
    tokio::select! {
        _ = drive(client.clone()) => unreachable!("a node's event loop never finishes"),
        pong = ping => { pong?; }
    }
    Ok(())
}

/// The wire format carries only IPv4 addresses, so a request to an IPv6 peer cannot be sent.
/// The request fails at once with the reason, instead of panicking the node or waiting out a
/// timeout for a message that never left.
#[tokio::test]
async fn a_request_that_cannot_be_encoded_fails_at_once() -> Result<()> {
    let node = bootstrapper().await?;
    let ipv6_peer = Peer::new(SocketAddr::from((Ipv6Addr::LOCALHOST, 9)));

    let result = tokio::time::timeout(
        Duration::from_millis(500),
        node.request(commands::PING, None, None, ipv6_peer, None),
    )
    .await
    .expect("an unsendable request should fail at once, not wait for a timeout");
    assert!(
        matches!(&result, Err(Error::CompactEncoding(e)) if e.to_string().contains("Ipv6")),
        "expected an encoding error naming IPv6, got {result:?}"
    );
    Ok(())
}
