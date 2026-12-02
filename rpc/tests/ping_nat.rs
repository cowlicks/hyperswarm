//! `PING_NAT` asks a node to send its reply to another port on the asker's host. The
//! firewall check uses it to see whether a socket that never sent anything can be reached.

mod common;

use common::{Result, bootstrapper, drive, joined_node};
use dht_rpc::{InResponse, OutRequestBuilder, Peer, Rpc, SocketId, commands};
use std::{net::SocketAddr, sync::Arc};
use udx::UdxSocket;

async fn ping_nat(node: &Rpc, to: SocketAddr, reply_to_port: u16) -> Result<Arc<InResponse>> {
    Ok(node
        .request_from_builder(
            OutRequestBuilder::new(Peer::new(to), commands::PING_NAT)
                .value(reply_to_port.to_le_bytes().to_vec()),
        )
        .await?)
}

/// Asked from the main socket, answered at the port named, on the same host.
#[tokio::test]
async fn the_reply_goes_to_the_port_asked_for() -> Result<()> {
    let bootstrap = bootstrapper().await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = async {
            let node = joined_node(bootstrap_addr).await?;
            let silent = UdxSocket::bind("127.0.0.1:0")?;
            let silent_port = silent.local_addr()?.port();
            let silent_id = node.attach_socket(silent);

            let reply = ping_nat(&node, bootstrap_addr, silent_port).await?;

            assert_eq!(reply.socket, silent_id);
            assert_eq!(reply.response.to.addr.port(), silent_port);
            Ok::<_, Box<dyn std::error::Error>>(())
        } => result?,
    }
    Ok(())
}

/// A reply that comes back to the main socket is handed to whoever asked, and the node carries
/// on. It used to reach a `todo!()` for internal-command replies.
#[tokio::test]
async fn a_reply_on_the_main_socket_does_not_take_the_node_down() -> Result<()> {
    let bootstrap = bootstrapper().await?;
    let bootstrap_addr = bootstrap.local_addr()?;

    tokio::select! {
        _ = drive(bootstrap.clone()) => unreachable!("a node's event loop never finishes"),
        result = async {
            let node = joined_node(bootstrap_addr).await?;
            let main_port = node.local_addr()?.port();

            let reply = ping_nat(&node, bootstrap_addr, main_port).await?;
            assert_eq!(reply.socket, SocketId::MAIN);

            node.ping(Peer::new(bootstrap_addr)).await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        } => result?,
    }
    Ok(())
}
