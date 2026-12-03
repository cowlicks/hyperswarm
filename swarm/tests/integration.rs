//! Integration tests for hyperswarm

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use dht_rpc::IdBytes;
use futures::{Sink, SinkExt, Stream, StreamExt, join};
use hypercore_handshake::CipherEvent;
use hyperdht::{Connection, adht::Dht};
use hyperswarm::{DhtConfig, Error, JoinOpts, Swarm, SwarmConfig};
use test_utils::{Result, Testnet, rusty_nodejs_repl::wait};

use hypercore::{HypercoreBuilder, PartialKeypair, Storage};

macro_rules! timeout {
    ($fut:expr, $ms:expr) => {{
        let connection_result =
            tokio::time::timeout(std::time::Duration::from_millis($ms), $fut).await;
        connection_result
    }};
    ($fut:expr) => {{
        let out = timeout!($fut, 300);
        out
    }};
}

#[tokio::test]
async fn replicate_with_hypercore() -> Result<()> {
    let topic = IdBytes::random();

    let writer = HypercoreBuilder::new(Storage::new_memory().await.unwrap())
        .build()
        .await
        .unwrap();
    let public_key = writer.key_pair().public;
    let reader = HypercoreBuilder::new(Storage::new_memory().await.unwrap())
        .key_pair(PartialKeypair {
            public: public_key,
            secret: None,
        })
        .build()
        .await
        .unwrap();

    // Bound to loopback, so its `local_addr` is an address the swarms can use.
    let mut bs = Dht::with_config(
        DhtConfig::default()
            .empty_bootstrap_nodes()
            .set_address("127.0.0.1:0".parse().unwrap())
            .bind("127.0.0.1:0")?,
    )
    .await?;
    let bs_addr = bs.local_addr()?;

    tokio::spawn(async move { while bs.next().await.is_some() {} });

    let swarm_a = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let swarm_b = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;

    let mut da = swarm_a.clone();
    let mut db = swarm_b.clone();
    tokio::spawn(async move { while da.next().await.is_some() {} });
    tokio::spawn(async move { while db.next().await.is_some() {} });

    // Grab connection streams before joining so no events are missed.
    let a_conns = swarm_a
        .connections()
        .filter_map(|r| async move { r.ok().map(|e| e.connection) });
    let b_conns = swarm_b
        .connections()
        .filter_map(|r| async move { r.ok().map(|e| e.connection) });

    // both swarms join the topic, and connect to the bootstrap node
    swarm_a.join(topic, JoinOpts::Server);
    swarm_a.flush().await?;
    swarm_b.join(topic, JoinOpts::Client);
    swarm_b.flush().await?;

    // writer runs in the background to drive replication
    tokio::spawn(writer.replicator().with_connection_stream(a_conns));
    // reader attaches replicator to drive replication forward when it calls `.get(..).await`
    reader.attach_replicator(reader.replicator().with_connection_stream(b_conns));

    writer.append(b"hello").await?;
    let block = tokio::time::timeout(std::time::Duration::from_secs(9), reader.get(0))
        .await
        .expect("timed out waiting for replication")
        .unwrap();
    assert_eq!(block, Some(b"hello".to_vec()));
    Ok(())
}

/// Server announces and client discovers via lookup
#[tokio::test]
async fn server_announces_client_discovers() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;

    let topic = IdBytes::random();

    // Swarm A: server - listens and announces on topic
    let swarm_a = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let _server_conns = swarm_a.connections();
    swarm_a.join(topic, JoinOpts::Server);
    swarm_a.flush().await?;

    // Swarm B: client - discovers peers on topic
    let swarm_b = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    swarm_b.join(topic, JoinOpts::Client);
    swarm_b.flush().await?;

    // B should have discovered A
    assert!(
        swarm_b.peers_count() > 0,
        "swarm_b should have discovered peers"
    );

    Ok(())
}

/// Multiple servers announce, client discovers all
#[tokio::test]
async fn multiple_servers_discovered() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;

    let topic = IdBytes::random();

    // Create two servers announcing on same topic
    let swarm_a = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let _server_a = swarm_a.connections();
    swarm_a.join(topic, JoinOpts::Server);
    swarm_a.flush().await?;

    let swarm_b = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let _server_b = swarm_b.connections();
    swarm_b.join(topic, JoinOpts::Server);
    swarm_b.flush().await?;

    // Client discovers
    let swarm_c = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    swarm_c.join(topic, JoinOpts::Client);
    swarm_c.flush().await?;

    // C should have found both A and B
    let peers = swarm_c.peers_count();
    assert!(
        peers >= 2,
        "should discover multiple peers, found {}",
        peers
    );

    Ok(())
}

/// Two peers connect and exchange messages
#[tokio::test]
async fn peers_connect_and_exchange_messages() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;

    let topic = IdBytes::random();

    // Swarm A: server - listens and announces on topic
    let swarm_a = Swarm::new(
        DhtConfig::default()
            .empty_bootstrap_nodes()
            .set_address("127.0.0.1:0".parse().unwrap())
            .add_bootstrap_node(bs_addr)
            .bind("127.0.0.1:0")?,
    )
    .await?;
    swarm_a.bootstrap().await?;
    let mut server_conns = swarm_a.connections();
    let server_addr = swarm_a.local_addr()?;
    swarm_a.join(topic, JoinOpts::Server);
    swarm_a.flush().await?;

    let mut da = swarm_a.clone();
    tokio::spawn(async move { while da.next().await.is_some() {} });
    // Swarm B: client - connects to A directly using known address and public key
    let swarm_b = Swarm::new(
        DhtConfig::default()
            .empty_bootstrap_nodes()
            .set_address("127.0.0.1:0".parse().unwrap())
            .add_bootstrap_node(swarm_a.local_addr().unwrap())
            .add_bootstrap_node(bs_addr),
    )
    .await?;
    swarm_b.bootstrap().await?;
    let server_pub_key = swarm_a.keypair().public;

    // Run connect and accept in parallel
    let (mut client_conn, server_event) = join!(
        async {
            swarm_b
                .peer_handshake(server_pub_key.clone(), server_addr)
                .await
                .unwrap()
        },
        async { server_conns.next().await.unwrap().unwrap() }
    );
    let mut server_conn = server_event.connection;

    // Server sends first
    server_conn.send(b"hello from server".into()).await?;
    let CipherEvent::Message(msg) = client_conn.next().await.unwrap() else {
        panic!("Expected message from server");
    };
    assert_eq!(msg.as_slice(), b"hello from server");

    // Client sends back
    client_conn.send(b"hello from client".into()).await?;
    let CipherEvent::Message(msg) = server_conn.next().await.unwrap() else {
        panic!("Expected message from client");
    };
    assert_eq!(msg.as_slice(), b"hello from client");

    Ok(())
}

/// Test that discovery finds peers and enqueues them for connection
#[tokio::test]
async fn discovery_enqueues_peers_for_connection() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;

    let topic = IdBytes::random();

    // Swarm A: server - listens and announces on topic
    let config_a = SwarmConfig::new(DhtConfig::default().add_bootstrap_node(bs_addr));
    let swarm_a = Swarm::with_config(config_a).await?;
    swarm_a.bootstrap().await?;
    let _server_a = swarm_a.connections();
    swarm_a.join(topic, JoinOpts::Server);
    swarm_a.flush().await?;

    // Swarm B: client with auto-connect enabled (default)
    let config_b = SwarmConfig::new(DhtConfig::default().add_bootstrap_node(bs_addr));
    let swarm_b = Swarm::with_config(config_b).await?;
    swarm_b.bootstrap().await?;

    // Join as client - should auto-discover peers
    swarm_b.join(topic, JoinOpts::Client);
    swarm_b.flush().await?;

    // Should have discovered the server peer
    assert!(
        swarm_b.peers_count() > 0,
        "client should have discovered at least one peer"
    );

    Ok(())
}

/// Test that auto-connect actually establishes connections to discovered peers
#[tokio::test]
#[ignore]
async fn auto_connect_establishes_connection() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;

    let topic = IdBytes::random();

    let swarm_a = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let swarm_b = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;

    let mut da = swarm_a.clone();
    let mut db = swarm_b.clone();
    tokio::spawn(async move {
        loop {
            let _ = da.next().await;
        }
    });
    tokio::spawn(async move {
        loop {
            let _ = dbg!(db.next().await);
        }
    });
    swarm_b.bootstrap().await?;
    swarm_a.bootstrap().await?;

    let mut server_conns = swarm_a.connections();
    swarm_a.join(topic, JoinOpts::Server);
    swarm_a.flush().await?;

    // Get connection stream to receive auto-connect events
    let mut client_conns = swarm_b.connections();

    // Join as client - should auto-discover and auto-connect
    swarm_b.join(topic, JoinOpts::Client);
    swarm_b.flush().await?;

    let a = tokio::spawn(async move {
        let Some(Ok(client_event)) = timeout!(client_conns.next()).unwrap() else {
            todo!()
        };
        let mut client_conn = client_event.connection;
        let Some(CipherEvent::Message(msg)) = client_conn.next().await else {
            todo!()
        };
        assert_eq!(msg, b"from server");
        client_conn.send(b"from client".into()).await.unwrap();
        wait!(100);
    });
    let b = tokio::spawn(async move {
        let Some(Ok(server_event)) = timeout!(server_conns.next(), 1000).unwrap() else {
            todo!()
        };
        let mut server_conn = server_event.connection;
        server_conn.send(b"from server".into()).await.unwrap();
        let Some(CipherEvent::Message(msg)) = server_conn.next().await else {
            todo!()
        };
        assert_eq!(msg, b"from client");
        wait!(100);
    });
    _ = join!(a, b);
    Ok(())
}

/// Test that ConnectionEvent contains the discovered topics for client connections
#[tokio::test]
async fn connection_event_has_topics() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;

    let topic = IdBytes::random();

    let swarm_a = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let swarm_b = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;

    swarm_a.bootstrap().await?;
    swarm_b.bootstrap().await?;

    // Server joins topic
    let mut server_conns = swarm_a.connections();
    swarm_a.join(topic, JoinOpts::Server);
    swarm_a.flush().await?;

    // Client joins topic - should discover server and auto-connect
    let mut client_conns = swarm_b.connections();
    swarm_b.join(topic, JoinOpts::Client);
    swarm_b.flush().await?;

    // Both streams must be polled for auto-connect to complete
    let client_task = tokio::spawn(async move {
        let Some(Ok(conn_event)) = timeout!(client_conns.next(), 1000).unwrap() else {
            panic!("Expected client connection");
        };
        assert!(conn_event.client, "should be a client connection");
        assert!(
            conn_event.topics.contains(&topic),
            "connection event should contain the discovered topic, got {:?}",
            conn_event.topics
        );
        wait!(100);
    });

    let client_pub_key = swarm_b.public_key();
    let server_task = tokio::spawn(async move {
        let Some(Ok(conn_event)) = timeout!(server_conns.next(), 1000).unwrap() else {
            panic!("Expected server connection");
        };
        assert!(!conn_event.client, "should be a server connection");
        assert!(
            conn_event.topics.is_empty(),
            "server connection should have empty topics"
        );
        // Server should know the client's public key from Noise handshake
        assert_eq!(
            conn_event.remote_public_key, client_pub_key,
            "server should have client's public key"
        );
        wait!(100);
    });

    _ = join!(client_task, server_task);
    Ok(())
}

async fn two_connected_swarms() -> Result<(Testnet, (Swarm, Swarm))> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;

    let topic = IdBytes::random();

    let swarm_a = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let swarm_b = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;

    swarm_a.bootstrap().await?;
    swarm_b.bootstrap().await?;

    // Server joins topic
    swarm_a.join(topic, JoinOpts::Server);
    swarm_a.flush().await?;

    // Client joins topic - should discover server and auto-connect
    swarm_b.join(topic, JoinOpts::Client);
    swarm_b.flush().await?;
    Ok((tn, (swarm_a, swarm_b)))
}
pub struct MessageCipher(pub Connection);

impl Stream for MessageCipher {
    type Item = Vec<u8>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match Pin::new(&mut self.0).poll_next(cx) {
                Poll::Ready(Some(CipherEvent::Message(data))) => return Poll::Ready(Some(data)),
                Poll::Ready(Some(CipherEvent::HandshakePayload(_))) => continue,
                Poll::Ready(Some(CipherEvent::ErrStuff(_))) => continue,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl Sink<Vec<u8>> for MessageCipher {
    type Error = std::io::Error;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Pin::new(&mut self.0).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Vec<u8>) -> std::result::Result<(), Self::Error> {
        Pin::new(&mut self.0).start_send(item)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

/// just doing the same thincg as hypercore_protocol's 'basic_protocol' test
#[tokio::test]
#[ignore]
async fn protocol() -> Result<()> {
    use hypercore_protocol::{Event, Message, Protocol, schema};
    let (mut _tn, (swarm_i, swarm_r)) = two_connected_swarms().await?;

    let key = [3u8; 32];
    let i = tokio::spawn(async move {
        // get connection event
        let mut cstream = swarm_i.connections();
        let conn_event = cstream.next().await.unwrap().unwrap();

        // plug into Protocol
        let mut p = Protocol::new(Box::new(conn_event.connection));

        // get some events from protocol?
        assert!(matches!(p.next().await.unwrap()?, Event::Handshake(_)));
        p.open(key).await?;
        // NB: this is required. We need to a 'wake' in Protocol somewhere. k
        // that will trigger after the responder does an open
        wait!(1000);
        let Event::Channel(mut chan) = p.next().await.unwrap()? else {
            todo!()
        };
        chan.send(Message::Want(schema::Want {
            start: 0,
            length: 5,
        }))
        .await?;
        let pres = tokio::spawn(async move {
            assert!(matches!(p.next().await.unwrap().unwrap(), Event::Close(_)));
            println!("init RX close");
            //  TODO can't drop proto yet or the "Close" message will never get to the responder
            _ = timeout!(p.next(), 1000);
        });
        let cev = chan.next().await;
        assert!(matches!(
            cev.unwrap(),
            Message::Want(schema::Want {
                start: 10,
                length: 3
            })
        ));
        println!("init got chan message");
        chan.close().await?;
        println!("init sent close ");
        pres.await.unwrap();
        println!("init done close ");
        assert!(chan.closed());

        Ok::<_, Error>(())
    });

    let r = tokio::spawn(async move {
        // get connection event
        let mut cstream = swarm_r.connections();
        let conn_event = cstream.next().await.unwrap().unwrap();

        let mut p = Protocol::new(Box::new(conn_event.connection));

        // get some events from protocol?
        assert!(matches!(p.next().await.unwrap()?, Event::Handshake(_)));
        assert!(matches!(p.next().await.unwrap()?, Event::DiscoveryKey(_)));

        p.open(key).await?;
        let Event::Channel(mut chan) = p.next().await.unwrap()? else {
            todo!()
        };
        chan.send(Message::Want(schema::Want {
            start: 10,
            length: 3,
        }))
        .await?;
        let pres = tokio::spawn(async move {
            assert!(matches!(p.next().await.unwrap().unwrap(), Event::Close(_)));
            println!("resp RX close");
        });
        let cev = chan.next().await;
        assert!(matches!(
            cev.unwrap(),
            Message::Want(schema::Want {
                start: 0,
                length: 5
            })
        ));
        println!("resp got chan message");
        pres.await.unwrap();
        assert!(chan.closed());

        Ok::<_, Error>(())
    });

    let (ires, rres) = join!(i, r);
    ires??;
    rres??;

    Ok(())
}

/// A keypair passed in the config is the swarm's identity, so it can be kept across restarts.
#[tokio::test]
async fn a_swarm_uses_the_keypair_it_is_given() -> Result<()> {
    let keypair = hyperswarm::Keypair::default();
    let swarm = Swarm::with_config(
        SwarmConfig::new(DhtConfig::default().empty_bootstrap_nodes()).keypair(keypair.clone()),
    )
    .await?;
    assert_eq!(swarm.public_key(), IdBytes(*keypair.public));
    assert_eq!(*swarm.keypair().public, *keypair.public);
    Ok(())
}

/// A swarm that both announces and looks up a topic finds its own announcement. It must not
/// connect to itself: it used to, adding a pointless connection (in hrss, a replication channel
/// per core to itself). JS hyperswarm skips its own public key.
#[tokio::test]
async fn a_swarm_does_not_connect_to_itself() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;
    let topic = IdBytes::random();

    let swarm = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let mut driver = swarm.clone();
    let drive = tokio::spawn(async move { while driver.next().await.is_some() {} });
    swarm.bootstrap().await?;

    swarm.join(topic, JoinOpts::Both);
    swarm.flush().await?;
    // The first lookup can run before the announcement lands. Look up again, the way hrss
    // refreshes its lookups (leave, then join), so the announcement is found.
    swarm.leave(&topic);
    swarm.join(topic, JoinOpts::Both);
    swarm.flush().await?;
    wait!(1000);

    assert_eq!(
        swarm.peers_count(),
        0,
        "it took its own announcement for a peer"
    );
    assert_eq!(swarm.connections_count(), 0, "it connected to itself");
    drive.abort();
    Ok(())
}

/// Two swarms on one topic, each both announcing and looking up, so each dials the other.
/// Each pair of peers must end up agreeing on one connection: exactly one session (by handshake
/// hash) handed to the application on both sides. The other is closed. It used to keep both:
/// connections a peer opened to us were never checked for duplicates.
#[tokio::test]
async fn two_peers_that_dial_each_other_keep_one_connection() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;
    let topic = IdBytes::random();

    let mut swarms = vec![];
    let mut drivers = vec![];
    let mut sessions = vec![];
    for _ in 0..2 {
        let swarm = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
        let mut driver = swarm.clone();
        drivers.push(tokio::spawn(async move {
            while driver.next().await.is_some() {}
        }));
        swarm.bootstrap().await?;
        let mut connections = swarm.connections();
        // Every session handed to the application, by handshake hash. The connections are
        // kept: dropping every handle closes a connection, and the swarm would dial again.
        sessions.push(tokio::spawn(async move {
            let mut hashes = std::collections::BTreeSet::new();
            let mut kept = vec![];
            while let Ok(Some(Ok(event))) =
                tokio::time::timeout(std::time::Duration::from_secs(3), connections.next()).await
            {
                hashes.insert(event.connection.handshake_hash());
                kept.push(event.connection);
            }
            (hashes, kept)
        }));
        swarms.push(swarm);
    }
    // Join, then look up again (leave and join), so each finds the other's announcement.
    for _ in 0..2 {
        for swarm in &swarms {
            swarm.leave(&topic);
            swarm.join(topic, JoinOpts::Both);
        }
        for swarm in &swarms {
            swarm.flush().await?;
        }
    }

    let (first, _first_connections) = sessions.remove(0).await.unwrap();
    let (second, _second_connections) = sessions.remove(0).await.unwrap();
    let shared: Vec<_> = first.intersection(&second).collect();
    assert_eq!(
        shared.len(),
        1,
        "sessions handed out: first {} second {}, both sides have {}",
        first.len(),
        second.len(),
        shared.len()
    );
    for driver in drivers {
        driver.abort();
    }
    Ok(())
}

/// When a connection closes, the swarm forgets it and dials the peer again. It used to keep the
/// closed connection in its set forever, so it never reconnected.
#[tokio::test]
async fn a_closed_connection_is_dialed_again() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.bootstrap_addr().await?;
    let topic = IdBytes::random();

    let server = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let client = Swarm::new(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let mut drivers = vec![];
    for swarm in [&server, &client] {
        let mut driver = swarm.clone();
        drivers.push(tokio::spawn(async move {
            while driver.next().await.is_some() {}
        }));
        swarm.bootstrap().await?;
    }
    let mut server_connections = server.connections();
    let server_side = tokio::spawn(async move {
        // Keep what the server is handed, so only the client's side closes.
        let mut kept = vec![];
        while let Some(Ok(event)) = server_connections.next().await {
            kept.push(event.connection);
        }
    });
    server.join(topic, JoinOpts::Server);
    server.flush().await?;
    let mut client_connections = client.connections();
    client.join(topic, JoinOpts::Client);
    client.flush().await?;

    let first = timeout!(client_connections.next(), 5_000)
        .expect("the client never connected")
        .unwrap()?;
    first.connection.destroy();
    drop(first);

    let second = timeout!(client_connections.next(), 10_000)
        .expect("the client never connected again after its connection closed")
        .unwrap()?;
    assert_eq!(second.remote_public_key, server.public_key());

    server_side.abort();
    for driver in drivers {
        driver.abort();
    }
    Ok(())
}
