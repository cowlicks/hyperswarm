# hyperswarm
# ⚠️ WARNING 🚧 Work in Progress ⚒️ Unstable 👷

[![crates.io](https://img.shields.io/crates/v/hyperswarm.svg)](https://crates.io/crates/hyperswarm)
[![docs.rs](https://docs.rs/hyperswarm/badge.svg)](https://docs.rs/hyperswarm)

Rust implementation of [hyperswarm](https://github.com/holepunchto/hyperswarm): join a topic and
get encrypted connections to the other peers on it. Built on
[hyperdht](https://crates.io/crates/hyperdht), and interoperable with JS hyperswarm and hyperdht.

## Example

Join a topic and greet every peer that connects. Nothing runs in the background: the swarm does
its work (announcing, looking up, connecting) while its connection stream is polled.

```rust,no_run
use futures::{SinkExt, StreamExt};
use hyperswarm::{JoinOpts, Swarm, Topic};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Joins the public DHT through its bootstrap nodes.
    let swarm = Swarm::default_config().await?;
    let mut connections = swarm.connections();

    // Peers find each other by agreeing on a 32-byte topic, usually a hash.
    let topic = Topic::from(*b"an example topic, 32 bytes long!");
    swarm.join(topic, JoinOpts::Both);

    let mut open_connections = vec![];
    while let Some(event) = connections.next().await {
        let mut connection = event?.connection;
        connection.send(b"hello".to_vec()).await?;
        open_connections.push(connection);
    }
    Ok(())
}
```

## Status

Joining and leaving topics, announcing and looking up, connecting to discovered peers with retries,
one connection per pair of peers, and holepunching between firewalled peers. Not yet implemented:
`leave` doesn't unannounce, and there is no `refresh`, peer banning or IPv6. See the
[CHANGELOG](https://github.com/cowlicks/hyperswarm/blob/master/swarm/CHANGELOG.md).

## License

MIT
