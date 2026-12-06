# dht-rpc
# ⚠️ WARNING 🚧 Work in Progress ⚒️ Unstable 👷

[![crates.io](https://img.shields.io/crates/v/dht-rpc.svg)](https://crates.io/crates/dht-rpc)
[![docs.rs](https://docs.rs/dht-rpc/badge.svg)](https://docs.rs/dht-rpc)

Rust implementation of [dht-rpc](https://github.com/holepunchto/dht-rpc), the Kademlia DHT
underneath [hyperdht](https://crates.io/crates/hyperdht) and
[hyperswarm](https://crates.io/crates/hyperswarm). It speaks JS dht-rpc's wire protocol, so Rust
and JS nodes share one DHT.

## Example

A node answers a custom command, and another node sends it one. Nothing runs in the
background: a node only does work while something polls it, here the server's event loop and
the client's request future.

```rust
use dht_rpc::{Command, DhtConfig, ExternalCommand, Peer, Rpc, RpcEvent};
use futures::StreamExt;

const ECHO: Command = Command::External(ExternalCommand(1));

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), dht_rpc::Error> {
    let loopback_node = || {
        DhtConfig::default()
            .set_firewalled(false)
            .empty_bootstrap_nodes()
            .bind("127.0.0.1:0")
    };
    let server = Rpc::with_config(loopback_node()?).await?;
    let client = Rpc::with_config(loopback_node()?).await?;
    let server_address = server.local_addr()?;

    // The server's event loop: echo back whatever an ECHO request carries.
    let mut server_events = server.clone();
    let serve = async {
        while let Some(event) = server_events.next().await {
            if let RpcEvent::CustomRequest(request) = event {
                let value = request.request.value.clone();
                server.respond(&request.request, value, Some(vec![]), &request.peer, request.socket)?;
            }
        }
        Ok::<_, dht_rpc::Error>(())
    };

    let request = client.request(ECHO, None, Some(b"hello".to_vec()), Peer::new(server_address), None);
    let response = tokio::select! {
        result = serve => unreachable!("the server's event loop ended: {result:?}"),
        response = request => response?,
    };
    assert_eq!(response.response.value.as_deref(), Some(&b"hello"[..]));
    Ok(())
}
```

On the real network, a node joins through bootstrap nodes (`DhtConfig::add_bootstrap_node`,
then `Rpc::bootstrap`) and finds peers near a target with `Rpc::query`.

## Status

Requests, replies, queries, commits, the routing table, request timeouts and retries, the
firewall check, and the extra sockets holepunching uses, all interoperable with JS. Not yet
implemented: IPv6. A few paths not yet handled still panic with `todo!()`.

The Kademlia implementation is based on
[rust-libp2p/kad](https://github.com/libp2p/rust-libp2p/tree/e9952ea9e348fcc607dac0607ab532cc16208066/).

## License

MIT
