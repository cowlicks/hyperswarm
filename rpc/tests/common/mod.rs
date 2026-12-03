//! Helpers shared by the integration tests. Each test binary compiles this module on its
//! own and uses only some of it, hence the `allow`.
#![allow(dead_code)]

use std::net::{SocketAddr, SocketAddrV4};

use dht_rpc::{DhtConfig, Rpc, id_from_address};
use futures::StreamExt;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The first node on a loopback network: it joins nothing, and is told its own address so
/// that it has an id.
pub async fn bootstrapper() -> Result<Rpc> {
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

/// A node that has bootstrapped off `bootstrap_addr`, and so settled on an id.
pub async fn joined_node(bootstrap_addr: SocketAddr) -> Result<Rpc> {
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

pub fn v4(addr: SocketAddr) -> SocketAddrV4 {
    match addr {
        SocketAddr::V4(addr) => addr,
        SocketAddr::V6(addr) => panic!("bound a v6 address: {addr}"),
    }
}

/// Internal commands are answered from inside the state machine, so a node that only has
/// to reply to pings and find-nodes just needs polling.
pub async fn drive(mut rpc: Rpc) {
    while rpc.next().await.is_some() {}
}
