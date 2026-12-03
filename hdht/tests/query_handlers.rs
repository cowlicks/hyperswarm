//! Pure-Rust tests for DHT query handlers (on_announce, on_lookup, on_find_peer, on_unannounce).
//!
//! These tests use a pure-Rust swarm without JavaScript dependencies.

use std::{net::SocketAddr, time::Duration};

use dht_rpc::{Commit, DhtConfig, IdBytes, generic_hash};
use futures::StreamExt;
use hyperdht::{Keypair, adht::Dht};
use rusty_nodejs_repl::wait;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// A pure-Rust DHT testnet for testing query handlers.
pub struct RustTestnet {
    /// The bootstrap node - other nodes connect through this
    pub bootstrap: Dht,
    pub bootstrap_addr: SocketAddr,
    /// Additional DHT nodes in the swarm
    pub nodes: Vec<Dht>,
}

impl RustTestnet {
    /// Create a new testnet with the specified number of nodes (in addition to the bootstrap node).
    pub async fn new(node_count: usize) -> Result<Self> {
        // Create bootstrap node bound to localhost with no external bootstrap. It has nobody
        // to ask whether strangers can reach it, so it is told, as JS's bootstrapper is.
        let mut bootstrap = Dht::with_config(
            DhtConfig::default()
                .set_firewalled(false)
                .empty_bootstrap_nodes()
                .bind("127.0.0.1:0")?,
        )
        .await?;
        let bootstrap_addr = bootstrap.local_addr()?;
        // Nobody introduces the first node to itself, so it is told its own address. Its
        // id is the hash of that, and without one no peer will keep it in a routing table.
        let SocketAddr::V4(v4) = bootstrap_addr else {
            panic!("bound a v4 address")
        };
        bootstrap.set_address(v4);
        bootstrap.drive();

        // Create additional nodes that bootstrap from the first
        let mut nodes = Vec::with_capacity(node_count);
        for _ in 0..node_count {
            let mut node = Dht::with_config(
                DhtConfig::default()
                    .add_bootstrap_node(bootstrap_addr)
                    .bind("127.0.0.1:0")?,
            )
            .await?;
            node.bootstrap().await?;
            node.drive();
            nodes.push(node);
        }

        // Allow routing tables to stabilize
        tokio::time::sleep(Duration::from_millis(50)).await;

        Ok(Self {
            bootstrap,
            bootstrap_addr,
            nodes,
        })
    }
}

/// Test on_announce and on_lookup: one node announces, another looks up.
#[tokio::test]
async fn rs_swarm_announce_lookup() -> Result<()> {
    let tn = RustTestnet::new(3).await?;
    let announcer = &tn.nodes[0];
    let looker = &tn.nodes[1];

    let topic = IdBytes(generic_hash(b"test-topic"));
    let keypair = Keypair::default();

    // Announcer announces to the swarm
    announcer.announce(topic, keypair.clone(), vec![]).await?;

    // Looker does lookup
    let mut lookup = looker.lookup(topic, Commit::No)?;
    let mut found_keys = vec![];
    while let Some(result) = lookup.next().await {
        if let Ok(Some(resp)) = result {
            found_keys.extend(resp.peers.iter().map(|p| p.public_key.clone()));
        }
    }

    assert!(
        found_keys.contains(&keypair.public),
        "Expected to find announced public key in lookup results"
    );

    Ok(())
}

/// A node that strangers can reach finds that out after bootstrapping, so its handshakes say
/// `Open`. Every node here is on loopback, with nothing in the way.
#[tokio::test]
async fn rs_swarm_a_reachable_node_stops_being_firewalled() -> Result<()> {
    let tn = RustTestnet::new(2).await?;
    let node = &tn.nodes[0];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while node.firewalled() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "still firewalled 5 s after bootstrapping"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// Test on_find_peer: server listens (self-announce), client finds.
#[tokio::test]
async fn rs_swarm_find_peer() -> Result<()> {
    let tn = RustTestnet::new(3).await?;
    let server = &tn.nodes[0];
    let client = &tn.nodes[1];

    let keypair = Keypair::default();
    let mut _listener = server.listen(keypair.clone());
    tokio::spawn(async move {
        loop {
            wait!(10);
            _ = _listener.next().await;
        }
    });

    // Wait for announce to propagate
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Client does find_peer
    let mut query = client.find_peer(&keypair.public, None)?;
    let mut found = false;
    // Drain the whole query: nodes that hold no record still answer, and an empty answer
    // says nothing about the ones still to come.
    while let Some(result) = query.next().await {
        if let Ok(Some(resp)) = result
            && resp.peer.public_key == keypair.public
        {
            found = true;
        }
    }

    assert!(found, "Expected to find server's public key via find_peer");

    Ok(())
}

/// Test on_unannounce: announce, verify found, unannounce, verify gone.
#[tokio::test]
async fn rs_swarm_unannounce() -> Result<()> {
    let tn = RustTestnet::new(3).await?;
    let announcer = &tn.nodes[0];
    let looker = &tn.nodes[1];

    let topic = IdBytes(generic_hash(b"unannounce-topic"));
    let keypair = Keypair::default();

    // Step 1: Announce
    announcer.announce(topic, keypair.clone(), vec![]).await?;

    // Step 2: Verify found via lookup
    let mut lookup = looker.lookup(topic, Commit::No)?;
    let mut found_before = false;
    // Drain the whole query: nodes that hold no record still answer, and an empty answer
    // says nothing about the ones still to come.
    while let Some(result) = lookup.next().await {
        if let Ok(Some(resp)) = result
            && resp.peers.iter().any(|p| p.public_key == keypair.public)
        {
            found_before = true;
        }
    }
    assert!(found_before, "Expected to find key after announce");

    // Step 3: Unannounce
    announcer.unannounce(topic, keypair.clone()).await?;

    // Step 4: Verify gone via lookup
    let mut lookup = looker.lookup(topic, Commit::No)?;
    let mut found_after = false;
    while let Some(result) = lookup.next().await {
        if let Ok(Some(resp)) = result
            && resp.peers.iter().any(|p| p.public_key == keypair.public)
        {
            found_after = true;
        }
    }
    assert!(!found_after, "Expected key to be gone after unannounce");

    Ok(())
}
