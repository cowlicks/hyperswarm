//! A request to a node that never answers has to give up, and the query that sent it has to
//! count that node as failed and move on. JS resends a request every second and gives up
//! after the third send, so one dead node costs a query about 3 seconds.
//!
//! Dead nodes are the normal case, not an edge case: any node that has left the network is
//! still in other nodes' routing tables until they notice, and gets handed out as a closer
//! node in the meantime.

use std::{
    net::{SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use dht_rpc::{DhtConfig, Error, OutRequestBuilder, Peer, Rpc, commands, id_from_address};
use futures::StreamExt;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// A node joins and leaves, so the bootstrap node still has it in its routing table and
/// hands it to the next node that bootstraps. That bootstrap should only lose a few seconds
/// per round to the dead node, not wait for it indefinitely.
#[tokio::test]
async fn bootstrapping_past_a_node_that_left_does_not_stall() -> Result<()> {
    let bootstrap = bootstrapper().await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = async {
            let departed = joined_node(bootstrap_addr).await?;
            let departed_addr = departed.local_addr()?;
            // The introduction that sticks lands partway through the node's own bootstrap.
            let mut known = false;
            for _ in 0..40 {
                known = bootstrap
                    .closer_nodes(departed.id())
                    .iter()
                    .any(|peer| peer.addr == departed_addr);
                if known {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                known,
                "precondition: the bootstrap node should know the node that is about to leave"
            );
            drop(departed);

            let started = Instant::now();
            joined_node(bootstrap_addr).await?;
            let took = started.elapsed();
            // Two FindNode rounds, each of which can meet the dead node: ~3s apiece.
            assert!(
                took < Duration::from_secs(8),
                "bootstrapping past one dead node took {took:?}"
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        } => result?,
    }
    Ok(())
}

/// A request nobody answers is sent three times, a second apart, and fails with
/// `Error::Timeout` the moment the node gives up, not on some timer of the caller's.
#[tokio::test]
async fn an_unanswered_request_is_sent_three_times_then_times_out() -> Result<()> {
    let (waited, elapsed, sends) = time_an_unanswered_request(|request| request).await?;
    assert_eq!(sends, 3, "an unanswered request should be sent three times");
    assert_eq!(waited, Duration::from_secs(3));
    assert!(
        (Duration::from_millis(2900)..Duration::from_secs(4)).contains(&elapsed),
        "gave up after {elapsed:?}, expected about 3 s"
    );
    Ok(())
}

/// JS's `retry: false`: sent once, given up on after one resend interval.
#[tokio::test]
async fn a_send_once_request_is_sent_once_then_times_out() -> Result<()> {
    let (waited, elapsed, sends) = time_an_unanswered_request(OutRequestBuilder::send_once).await?;
    assert_eq!(sends, 1, "a send-once request was resent");
    assert_eq!(waited, Duration::from_secs(1));
    assert!(
        (Duration::from_millis(900)..Duration::from_secs(2)).contains(&elapsed),
        "gave up after {elapsed:?}, expected about 1 s"
    );
    Ok(())
}

/// Ping a socket that never answers. Report the timeout the request failed with, how long
/// that took, and how many times the request reached the silent socket.
async fn time_an_unanswered_request(
    configure: impl FnOnce(OutRequestBuilder) -> OutRequestBuilder,
) -> Result<(Duration, Duration, usize)> {
    let node = bootstrapper().await?;
    let silent = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let request = configure(OutRequestBuilder::new(
        Peer::new(silent.local_addr()?),
        commands::PING,
    ));

    let started = Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(6), node.request_from_builder(request))
        .await
        .expect("the request was never resolved: nothing woke it when the node gave up");
    let elapsed = started.elapsed();
    let waited = match outcome {
        Err(Error::Timeout(waited)) => waited,
        other => panic!("expected a timeout, got {other:?}"),
    };

    silent.set_nonblocking(true)?;
    let mut sends = 0;
    let mut buf = [0u8; 2048];
    while silent.recv(&mut buf).is_ok() {
        sends += 1;
    }
    Ok((waited, elapsed, sends))
}

/// The first node on a network has nobody to learn its address from, so it is told.
async fn bootstrapper() -> Result<Rpc> {
    let rpc = Rpc::with_config(
        DhtConfig::default()
            .set_firewalled(false)
            .empty_bootstrap_nodes()
            .bind("127.0.0.1:0")?,
    )
    .await?;
    let addr = v4(rpc.local_addr()?);
    rpc.set_address(addr);
    assert_eq!(rpc.id(), id_from_address(addr));
    Ok(rpc)
}

async fn joined_node(bootstrap_addr: SocketAddr) -> Result<Rpc> {
    let rpc = Rpc::with_config(
        DhtConfig::default()
            .set_firewalled(false)
            .add_bootstrap_node(bootstrap_addr)
            .bind("127.0.0.1:0")?,
    )
    .await?;
    rpc.bootstrap().await?;
    Ok(rpc)
}

fn v4(addr: SocketAddr) -> SocketAddrV4 {
    match addr {
        SocketAddr::V4(addr) => addr,
        SocketAddr::V6(addr) => panic!("bound a v6 address: {addr}"),
    }
}

/// Internal commands are answered from inside the state machine, so a node that only has
/// to reply to pings and find-nodes just needs polling.
async fn drive(mut rpc: Rpc) {
    while rpc.next().await.is_some() {}
}
