# hyperdht
# ⚠️ WARNING 🚧 Work in Progress ⚒️ Unstable 👷

[![crates.io](https://img.shields.io/crates/v/hyperdht.svg)](https://crates.io/crates/hyperdht)
[![docs.rs](https://docs.rs/hyperdht/badge.svg)](https://docs.rs/hyperdht)

Rust implementation of [hyperdht](https://github.com/holepunchto/hyperdht): find peers by public
key on a DHT, and connect to them with end-to-end encrypted streams, holepunching through NATs
when needed. Built on [dht-rpc](https://crates.io/crates/dht-rpc), and interoperable with the JS
hyperdht, so Rust and JS peers share one network and connect to each other.

## Example

A server listens on a keypair, and a client connects to it and says hello. Nothing runs in the
background: a node only does work while something polls it, here the server's listener and the
client's handshake.

```rust
use dht_rpc::DhtConfig;
use futures::{SinkExt, StreamExt};
use hyperdht::{Keypair, adht::{Dht, PeerHandshakeArgs}};
use hypercore_handshake::CipherEvent;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), hyperdht::Error> {
    // Two nodes on loopback, joining no network. Reachable as they are, so they connect
    // directly instead of holepunching.
    let loopback_node = || {
        DhtConfig::default()
            .empty_bootstrap_nodes()
            .set_firewalled(false)
            .bind("127.0.0.1:0")
    };
    let server_node = Dht::with_config(loopback_node()?).await?;
    let client_node = Dht::with_config(loopback_node()?).await?;

    let server_keypair = Keypair::default();
    let mut listener = server_node.listen(server_keypair.clone());

    let serve = async {
        let mut connection = listener.next().await.expect("the listener never ends")?;
        let Some(CipherEvent::Message(message)) = connection.next().await else {
            panic!("expected a message");
        };
        Ok::<_, hyperdht::Error>((connection, message))
    };
    // On a real network the client would find the server with `connect(public_key, ..)`;
    // here it handshakes with the server's address directly.
    let connect = async {
        let mut connection = client_node
            .peer_handshake(PeerHandshakeArgs::new(
                server_keypair.public.clone(),
                server_node.local_addr()?,
            ))
            .await?;
        connection.send(b"hello".to_vec()).await?;
        Ok::<_, hyperdht::Error>(connection)
    };

    let (served, _client_connection) = futures::try_join!(serve, connect)?;
    assert_eq!(served.1, b"hello");
    Ok(())
}
```

On a real network, a node joins through the public bootstrap nodes (the default), a server
announces itself by listening, and a client connects with `Dht::connect(public_key, None)`.

## Status

Announcing, lookups, connecting (directly, through one or two relays, by holepunching through
consistent and random NATs, and over the LAN when both peers share a NAT), the firewall check,
and serving as a relay for others, all interoperable with JS. Not yet implemented: blind relays,
mutable and immutable storage, and IPv6. See the
[CHANGELOG](https://github.com/cowlicks/hyperswarm/blob/master/hdht/CHANGELOG.md).

## License

MIT
