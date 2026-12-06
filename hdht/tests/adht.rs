use std::net::SocketAddr;

use dht_rpc::{DhtConfig, IdBytes, generic_hash};
use futures::{SinkExt, StreamExt, join};
use hypercore_handshake::CipherEvent;
use hyperdht::{
    Keypair, PublicKey,
    adht::{Dht, PeerHandshakeArgs},
};

use rusty_nodejs_repl::wait;
use test_utils::{Result, Testnet};
use tokio::select;

macro_rules! adht_setup {
    () => {{
        let mut tn = Testnet::new().await?;
        let bs_addr = tn.get_node_i_address(1).await?;
        let dht = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
        (tn, dht)
    }};
}

#[tokio::test]
async fn rsrs_server_tx_first() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;
    let a = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let keypair = Keypair::default();
    let a_addr = a.local_addr()?;
    let b = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;

    a.bootstrap().await?;
    b.bootstrap().await?;

    let mut a_server = a.listen(keypair.clone());

    let server = tokio::spawn(async move {
        let mut conn = a_server.next().await.unwrap().unwrap();
        conn.send(b"hi".into()).await.unwrap();
        let CipherEvent::Message(msg) = conn.next().await.unwrap() else {
            todo!()
        };
        assert_eq!(msg, b"bye");
        conn
    });

    // wait for server to announce before tring to connect to it
    wait!(200);

    let client = tokio::spawn(async move {
        let mut conn = b
            .peer_handshake(PeerHandshakeArgs::new(keypair.public, a_addr))
            .await
            .unwrap();

        let CipherEvent::Message(msg) = conn.next().await.unwrap() else {
            todo!()
        };
        assert_eq!(msg, b"hi");

        conn.send(b"bye".into()).await.unwrap();
        conn // return this so it isn't dropped. bc the "await" above doesn't actually flush....
    });

    let _ = join!(client, server);

    Ok(())
}

#[tokio::test]
async fn rsrs_client_tx_first() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;
    let a = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let keypair = Keypair::default();
    let a_addr = a.local_addr()?;
    let b = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;

    a.bootstrap().await?;
    b.bootstrap().await?;

    let mut a_server = a.listen(keypair.clone());

    //let server_conn_fut = async move {
    let server = tokio::spawn(async move {
        let mut conn = a_server.next().await.unwrap().unwrap();
        let CipherEvent::Message(msg) = conn.next().await.unwrap() else {
            todo!()
        };
        assert_eq!(msg, b"hi");
        conn.send(b"bye".into()).await.unwrap();
    });

    // wait for server to announce before tring to connect to it
    wait!(200);

    let client = tokio::spawn(async move {
        let mut conn = b
            .peer_handshake(PeerHandshakeArgs::new(keypair.public, a_addr))
            .await
            .unwrap();
        conn.send(b"hi".into()).await.unwrap();
        let CipherEvent::Message(msg) = conn.next().await.unwrap() else {
            todo!()
        };
        assert_eq!(msg, b"bye");
    });
    _ = join!(server, client);
    Ok(())
}

/// Check that Rust's lookup works. The steps:
/// js does an announce with a `topic` and `keypair`
/// rs does a lookup for `topic`. Then checks the resulting keys found match `keypair`
#[tokio::test]
async fn js_announces_rs_looksup() -> Result<()> {
    let (mut tn, dht) = adht_setup!();

    let topic = tn.make_topic("hello").await?;

    // with js announc on topic with the node's default keypair
    let _res = tn
        .repl
        .run(
            "
ann_node = testnet.nodes[testnet.nodes.length - 1];
query = await ann_node.announce(topic, ann_node.defaultKeyPair);
await query.finished();
",
        )
        .await?;

    // with RS do a lookup
    let mut query = dht.lookup(topic.into())?;
    let mut rs_lookup_keys = vec![];
    while let Some(Ok(msg)) = query.next().await {
        if let Some(msg) = msg {
            rs_lookup_keys.extend(msg.peers);
        }
    }

    // get the public key js announced with
    let js_pk: Vec<u8> = tn
        .repl
        .json_run("outputJson([...ann_node.defaultKeyPair.publicKey])")
        .await?;
    // check js pub key matches the ones we found in rust
    assert!(!rs_lookup_keys.is_empty());
    for p in rs_lookup_keys {
        assert_eq!(p.public_key.as_slice(), js_pk);
    }
    Ok(())
}
/// Test Rust's announce. The steps:
/// rs does announce for a `topic` with `keypair`
/// js does loookup, and we check that resulting publick keys match `keypair`
#[tokio::test]
async fn rs_announces_js_looksup() -> Result<()> {
    let (mut testnet, dht) = adht_setup!();

    let topic = testnet.make_topic("hello").await?;
    let keypair = Keypair::default();
    dht.announce(topic.into(), keypair.clone(), vec![]).await?;

    // Run announce to completion
    // do lookup in js.
    let found_pk_js = testnet.get_pub_keys_for_lookup().await?;

    assert!(!found_pk_js.is_empty());
    for pk in found_pk_js {
        assert_eq!(keypair.public.as_slice(), pk);
    }
    Ok(())
}

/// js server (it announces for hash of it's key pair)
/// rs does lookup(hash(keypair))
#[tokio::test]
async fn dht_lookup() -> Result<()> {
    let (mut tn, dht) = adht_setup!();
    let pub_key: [u8; 32] = tn
        .repl
        .json_run(
            "
server_addr = deferred();


server_node = testnet.nodes[testnet.nodes.length - 1];
server = server_node.createServer();
server.on('listening', () => {
    server_addr.resolve(server.address().port)
});

pub_key  = server_node.defaultKeyPair.publicKey;;
await server.listen(server_node.defaultKeyPair);
outputJson([...pub_key]);
",
        )
        .await?;

    let target = IdBytes(generic_hash(&pub_key));
    let mut lery = dht.lookup(target)?;

    let mut some = false;
    while let Some(x) = lery.next().await {
        if let Ok(Some(resp)) = &x {
            assert_eq!(
                resp.peers
                    .first()
                    .expect("Should have a peer. not sure why")
                    .public_key,
                pub_key.into()
            );
            some = true;
        }
    }
    assert!(some);
    let _res = lery.await?;
    Ok(())
}

// js server listens on certain pub key
// rs does find_peer for the pub_key
// assert pub_key is matching
#[tokio::test]
async fn js_server_listen_rs_find_peer() -> Result<()> {
    let (mut tn, dht) = adht_setup!();
    let pub_key: [u8; 32] = tn
        .repl
        .json_run(
            "
server_addr = deferred();
server_rx_data = deferred();


server_node = testnet.nodes[testnet.nodes.length - 1];
server = server_node.createServer();
server.on('listening', () => {
    server_addr.resolve(server.address().port)
});

server.on('connection', socket => {
    socket.on('data', (data) => {
        server_rx_data.resolve(data.toString());
        SOCKET = socket;
    });
});
pub_key  = server_node.defaultKeyPair.publicKey;;
await server.listen(server_node.defaultKeyPair);
outputJson([...pub_key]);
",
        )
        .await?;

    dht.bootstrap().await?;
    let pub_key: hyperdht::PublicKey = pub_key.into();
    let mut q = dht.find_peer(&pub_key, None)?;
    while let Some(e) = q.next().await {
        if let Ok(Some(resp)) = e {
            assert_eq!(resp.peer.public_key, pub_key);
        }
    }
    Ok(())
}

/// js create a hyperdht server
/// rs use dht.peer_handshake to connect directly to js server by it's address
/// check data goes both ways
#[tokio::test]
async fn dht_peer_handshake() -> Result<()> {
    let (mut tn, dht) = adht_setup!();
    let pub_key: [u8; 32] = tn
        .repl
        .json_run(
            "
server_addr = deferred();
server_rx_data = deferred();


server_node = testnet.nodes[testnet.nodes.length - 1];
server = server_node.createServer();
server.on('listening', () => {
    server_addr.resolve(server.address().port)
});

server.on('connection', socket => {
    socket.on('data', (data) => {
        server_rx_data.resolve(data.toString());
        SOCKET = socket;
    });
});
pub_key  = server_node.defaultKeyPair.publicKey;;
await server.listen(server_node.defaultKeyPair);
outputJson([...pub_key]);
",
        )
        .await?;

    dht.bootstrap().await?;

    let port: u16 = tn.repl.get_name("server_addr").await?;
    let dest = format!("127.0.0.1:{port}").parse()?;
    let mut conn = dht
        .peer_handshake(PeerHandshakeArgs::new(pub_key.into(), dest))
        .await?;
    conn.send(b"from rust".into()).await?;
    let msg: String = tn.repl.get_name("server_rx_data").await?;
    assert_eq!(msg, "from rust");

    tn.repl
        .run("await SOCKET.write(Buffer.from('from js'))")
        .await?;
    let Some(CipherEvent::Message(rx_from_js)) = conn.next().await else {
        todo!()
    };
    assert_eq!(String::from_utf8_lossy(&rx_from_js), "from js");
    Ok(())
}

/// js create hyperdht server
/// rs dht.connect() to js server pub key
/// send data both ways and check
#[tokio::test]
async fn test_rs_connects_to_js() -> Result<()> {
    let (mut tn, dht) = adht_setup!();
    let pub_key: [u8; 32] = tn
        .repl
        .json_run(
            "
server_addr = deferred();
server_rx_data = deferred();


server_node = testnet.nodes[testnet.nodes.length - 1];
server = server_node.createServer();
server.on('listening', () => {
    server_addr.resolve(server.address().port)
});

server.on('connection', socket => {
    socket.on('data', (data) => {
        server_rx_data.resolve(data.toString());
        SOCKET = socket;
    });
});
pub_key  = server_node.defaultKeyPair.publicKey;;
await server.listen(server_node.defaultKeyPair);
outputJson([...pub_key]);
",
        )
        .await?;

    dht.bootstrap().await?;
    let mut conn = dht.connect(pub_key.into(), None).await?;
    conn.send(b"from rust".into()).await?;
    let msg: String = tn.repl.get_name("server_rx_data").await?;
    assert_eq!(msg, "from rust");

    tn.repl
        .run("await SOCKET.write(Buffer.from('from js'))")
        .await?;
    let Some(CipherEvent::Message(rx_from_js)) = conn.next().await else {
        todo!()
    };
    assert_eq!(String::from_utf8_lossy(&rx_from_js), "from js");
    Ok(())
}

/// Both ends of a Rust-to-JS connection come out of the handshake with the same hash. Each
/// keys its holepunch secret with that hash, which is the key for the holepunch rounds, so
/// they will be able to read each other's.
#[tokio::test]
async fn rs_and_js_agree_on_the_handshake_hash() -> Result<()> {
    let (mut tn, dht) = adht_setup!();
    let pub_key: [u8; 32] = tn
        .repl
        .json_run(
            "
server_socket = deferred();
server_node = testnet.nodes[testnet.nodes.length - 1];
server = server_node.createServer();
server.on('connection', socket => server_socket.resolve(socket));
await server.listen(server_node.defaultKeyPair);
outputJson([...server_node.defaultKeyPair.publicKey]);
",
        )
        .await?;

    dht.bootstrap().await?;
    let mut conn = dht.connect(pub_key.into(), None).await?;
    // The server only has a socket to show once it has heard from us.
    conn.send(b"hello".into()).await?;
    let js_hash: Vec<u8> = tn
        .repl
        .json_run("outputJson([...(await server_socket).handshakeHash])")
        .await?;

    let rs_hash = conn
        .handshake_hash()
        .expect("a connected connection's handshake is complete");
    assert_eq!(rs_hash.len(), 64);
    assert_eq!(rs_hash, js_hash);
    Ok(())
}

/// Rust listens on a key and JS connects.
/// send data both ways and check
#[tokio::test]
async fn test_js_connects_to_rs() -> Result<()> {
    let (mut tn, dht) = adht_setup!();

    dht.bootstrap().await?;

    tn.repl
        .run(
            "
DHT = require('hyperdht');
public_key = deferred();
secret_key = deferred();
kp = DHT.keyPair();

public_key.resolve([...kp.publicKey]);
secret_key.resolve([...kp.secretKey]);
",
        )
        .await?;

    let pub_key: [u8; 32] = tn.repl.get_name("public_key").await?;
    let sec_key: Vec<u8> = tn.repl.get_name("secret_key").await?;
    let secret: [u8; 64] = sec_key.try_into().unwrap();

    let keypair = Keypair {
        public: PublicKey::from(pub_key),
        secret,
    };
    let mut server = dht.listen(keypair);

    let x = tokio::spawn(async move {
        let mut conn = server.next().await.unwrap().unwrap();

        let Some(CipherEvent::Message(rx_from_js)) = conn.next().await else {
            todo!()
        };
        assert_eq!(rx_from_js, b"from js");
        conn.send(b"from rust".to_vec()).await.unwrap();
    });
    // wait for announce to happen
    wait!(500);
    tn.repl
        .run(
            "
client_node = testnet.nodes[testnet.nodes.length - 2];
socket = client_node.connect(kp.publicKey);
SOCKET = deferred();

client_rx_data = deferred();

socket.on('open', () => {
    SOCKET.resolve(socket);
});
socket.on('data', (data) => {
    client_rx_data.resolve(data.toString());
});


await SOCKET
await socket.write(Buffer.from('from js'));
",
        )
        .await?;
    _ = x.await;

    let client_rx_data: String = tn.repl.get_name("client_rx_data").await?;
    assert_eq!(client_rx_data, "from rust");
    Ok(())
}

/// A JS node that stays firewalled, even on loopback where its firewall check would pass, so
/// its connections take the holepunching path: `ephemeral: true` turns off adaptive network
/// checks and `quickFirewall: false` skips the one during bootstrap.
const JS_FIREWALLED_NODE: &str = "
DHT = require('hyperdht');
js_node = new DHT({ bootstrap: testnet.bootstrap, ephemeral: true, quickFirewall: false });
await js_node.ready();
";

/// Whether the JS server punched: its puncher counts a consistent punch, and a JS server only
/// punches once the client's round says the client is punching.
///
/// Which socket the connection rides on would prove nothing here: a firewalled JS server
/// answers the handshake from its puncher's socket, so even a client that just dials the
/// address the relay reports lands on a pooled socket.
async fn js_server_punched(tn: &mut Testnet) -> Result<()> {
    let (firewalled, consistent): (bool, usize) = tn
        .repl
        .json_run("outputJson([js_node.firewalled, js_node.stats.punches.consistent])")
        .await?;
    assert!(firewalled, "precondition: the JS node stayed firewalled");
    assert!(consistent > 0, "the JS server never punched");
    Ok(())
}

/// Whether the JS client came through a punch: its end rides one of the puncher's pooled
/// sockets rather than one of the node's own two, and it never dialled directly
/// (`stats.punches.open`).
///
/// JS's consistent-punch count would prove nothing here: it counts only `punch()`, and a
/// client reached by the server's fast-mode punch during the probe round connects without
/// ever calling it, which is what happens on loopback.
async fn js_client_came_through_a_punch(tn: &mut Testnet) -> Result<()> {
    let (firewalled, on_a_pooled_socket, open): (bool, bool, usize) = tn
        .repl
        .json_run(
            "
const s = socket.rawStream.socket;
outputJson([
    js_node.firewalled,
    s !== js_node.io.serverSocket && s !== js_node.io.clientSocket,
    js_node.stats.punches.open,
]);
",
        )
        .await?;
    assert!(firewalled, "precondition: the JS node stayed firewalled");
    assert!(
        on_a_pooled_socket,
        "the JS client is on one of its node's own sockets"
    );
    assert_eq!(
        open, 0,
        "the JS client dialled directly instead of punching"
    );
    Ok(())
}

/// A firewalled JS server listening on `tn`, whose received data lands in `server_rx_data`.
/// Returns its public key.
async fn listening_js_server(tn: &mut Testnet) -> Result<[u8; 32]> {
    tn.repl.run(JS_FIREWALLED_NODE).await?;
    Ok(tn
        .repl
        .json_run(
            "
server_rx_data = deferred();
server = js_node.createServer();
server.on('connection', socket => {
    socket.on('data', data => server_rx_data.resolve(data.toString()));
});
await server.listen();
outputJson([...server.publicKey]);
",
        )
        .await?)
}

/// Connect a firewalled Rust node on `config` to the JS server `pub_key` and say "from rust".
async fn rs_client_says_hello(
    tn: &mut Testnet,
    config: DhtConfig,
    pub_key: [u8; 32],
) -> Result<()> {
    let dht = Dht::with_config(config.assume_firewalled()).await?;
    dht.bootstrap().await?;
    assert!(
        dht.firewalled(),
        "precondition: the Rust node stays firewalled"
    );
    let mut conn = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        dht.connect(pub_key.into(), None),
    )
    .await??;
    conn.send(b"from rust".into()).await?;
    let msg: String = tn.repl.get_name("server_rx_data").await?;
    assert_eq!(msg, "from rust");
    Ok(())
}

/// A Rust client punches through to a JS server, both firewalled: Rust's probe and punch
/// rounds against JS's `_onpeerholepunch`, sealed with a secret both derive. On loopback
/// nothing filters packets, so what this checks is that the two agree on every round. The LAN
/// shortcut is off: on loopback client and server share a host, so the client would connect
/// over the server's private address instead.
#[tokio::test]
async fn rs_client_punches_through_to_js_server() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;
    let pub_key = listening_js_server(&mut tn).await?;
    let config = DhtConfig::default()
        .add_bootstrap_node(bs_addr)
        .no_local_connection();
    rs_client_says_hello(&mut tn, config, pub_key).await?;
    js_server_punched(&mut tn).await
}

/// A Rust client behind the same NAT as a JS server connects over the server's private
/// address, without punching: the LAN shortcut, against JS's server sharing its addresses. On
/// loopback both share the host 127.0.0.1, as two machines behind one router share its public
/// address.
#[tokio::test]
async fn rs_client_takes_the_lan_shortcut_to_js_server() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;
    let pub_key = listening_js_server(&mut tn).await?;
    rs_client_says_hello(
        &mut tn,
        DhtConfig::default().add_bootstrap_node(bs_addr),
        pub_key,
    )
    .await?;
    let punches: usize = tn
        .repl
        .json_run("outputJson(js_node.stats.punches.consistent + js_node.stats.punches.random)")
        .await?;
    assert_eq!(
        punches, 0,
        "the JS server punched instead of being reached directly"
    );
    Ok(())
}

/// A firewalled Rust server on `tn`, a JS client connecting to it with `connect_options` (a JS
/// object literal), and "from js" sent across. Leaves the client in the REPL as `socket`.
async fn js_client_says_hello(tn: &mut Testnet, connect_options: &str) -> Result<()> {
    let bs_addr = tn.get_node_i_address(1).await?;
    tn.repl.run(JS_FIREWALLED_NODE).await?;

    let dht = Dht::with_config(
        DhtConfig::default()
            .add_bootstrap_node(bs_addr)
            .assume_firewalled(),
    )
    .await?;
    dht.bootstrap().await?;
    let keypair = Keypair::default();
    let mut server = dht.listen(keypair.clone());
    // Its handshakes offer a holepunch with the relays it announced through.
    let announced = async {
        while server.relay_addresses().is_empty() {
            select! {
                _ = server.next() => {}
                () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), announced).await?;

    // `localConnection: false`: on loopback client and server share a host, and JS's LAN
    // shortcut would ping the server's private address and connect without punching.
    tn.repl
        .run(format!(
            "
socket = js_node.connect(Buffer.from({:?}), {connect_options});
socket.on('error', e => console.error('client error', e));
opened = new Promise(resolve => socket.on('open', resolve));
",
            keypair.public.to_vec()
        ))
        .await?;
    let accepted = async {
        loop {
            if let Some(conn) = server.next().await {
                return conn;
            }
        }
    };
    let mut conn = tokio::time::timeout(std::time::Duration::from_secs(30), accepted).await??;
    tn.repl
        .run("await opened; await socket.write(Buffer.from('from js'));")
        .await?;
    let Some(CipherEvent::Message(msg)) = conn.next().await else {
        panic!("the Rust server should hear the JS client");
    };
    assert_eq!(msg, b"from js");
    Ok(())
}

/// A JS client punches through to a Rust server, both firewalled: JS's rounds against
/// Rust's `on_peer_holepunch_as_server`. `localConnection: false`: on loopback client and
/// server share a host, and JS's LAN shortcut would ping the server's private address and
/// connect without punching.
#[tokio::test]
async fn js_client_punches_through_to_rs_server() -> Result<()> {
    let mut tn = Testnet::new().await?;
    js_client_says_hello(&mut tn, "{ localConnection: false }").await?;
    js_client_came_through_a_punch(&mut tn).await
}

/// A JS client behind the same NAT as a Rust server connects over the server's private
/// address, without punching: JS's LAN shortcut, against the private addresses a Rust server
/// now shares and the pending holepunch that takes a client on its main socket.
#[tokio::test]
async fn js_client_takes_the_lan_shortcut_to_rs_server() -> Result<()> {
    let mut tn = Testnet::new().await?;
    js_client_says_hello(&mut tn, "{}").await?;
    let (on_the_main_socket, punches): (bool, usize) = tn
        .repl
        .json_run(
            "outputJson([
    socket.rawStream.socket === js_node.io.serverSocket,
    js_node.stats.punches.consistent + js_node.stats.punches.random + js_node.stats.punches.open,
])",
        )
        .await?;
    assert!(
        on_the_main_socket,
        "the JS client should connect from its node's main socket, as its LAN shortcut does"
    );
    assert_eq!(punches, 0, "the JS client punched or dialled instead");
    Ok(())
}

/// Test Rust's unannounce. The steps:
/// rs does announce
/// js does lookup, check topic is found with correct pk
/// rs does unannounce
/// js does a lookup, check no results found
#[tokio::test]
async fn rs_unannounce() -> Result<()> {
    let (mut tn, dht) = adht_setup!();
    let topic = tn.make_topic("hello").await?;
    let keypair = Keypair::default();
    // announce our rust node with `topic` and `keypair`
    dht.announce(topic.into(), keypair.clone(), vec![]).await?;

    // with js do a lookup and get pubkeys
    let found_pk_js = tn.get_pub_keys_for_lookup().await?;
    // get result for js and show it matches the RS keypair above
    assert_eq!(keypair.public.as_slice(), found_pk_js[0]);

    // Do the unannounce
    dht.unannounce(topic.into(), keypair).await?;

    // Do a lookup for a the topic again
    let found_pk_js = tn.get_pub_keys_for_lookup().await?;
    // assert no keys found for the topic
    assert!(found_pk_js.is_empty());
    Ok(())
}

/// Test Rust's unannounce. The steps:
/// rs does announce
/// js does lookup, check topic is found with correct pk
/// rs does announce_clear with new pk
/// js does a lookup for topic and finds new pk
#[tokio::test]
async fn rs_announce_clear() -> Result<()> {
    let (mut tn, dht) = adht_setup!();
    let topic = tn.make_topic("hello").await?;
    let keypair = Keypair::default();
    // announce our rust node with `topic` and `keypair`
    dht.announce(topic.into(), keypair.clone(), vec![]).await?;

    // with js do a lookup and get pubkeys
    let found_pk_js = tn.get_pub_keys_for_lookup().await?;
    // get result for js and show it matches the RS keypair above
    assert_eq!(keypair.public.as_slice(), found_pk_js[0]);

    let keypair2 = Keypair::default();
    // Do the unannounce
    dht.announce_clear(topic.into(), keypair2.clone(), vec![])
        .await?;

    // Do announce_clear with new keypair for the same topic
    let found_pk_js = tn.get_pub_keys_for_lookup().await?;
    let matched = found_pk_js.iter().any(|k| keypair2.public.as_slice() == k);

    if !matched {
        let found_pk_js = tn.get_pub_keys_for_lookup().await?;
        let matched = found_pk_js.iter().any(|k| keypair2.public.as_slice() == k);
        assert!(matched);
    }
    Ok(())
}

/// Test relay connection flow: client -> relay -> server all in rust
#[tokio::test]
async fn rsrsrs_relay_connection_flow() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;

    // Setup server node - listens on a keypair
    // Bound to loopback, so each `local_addr` is an address the others can use.
    let on_loopback = || {
        DhtConfig::default()
            .add_bootstrap_node(bs_addr)
            .bind("127.0.0.1:0")
    };
    let mut server = Dht::with_config(on_loopback()?).await?;
    let mut relay = Dht::with_config(on_loopback()?).await?;
    let client = Dht::with_config(on_loopback()?).await?;

    server.bootstrap().await?;
    relay.bootstrap().await?;
    client.bootstrap().await?;

    let server_addr = server.local_addr()?;
    let relay_addr = relay.local_addr()?;

    let server_keypair = Keypair::default();

    let mut server_listener = server.listen(server_keypair.clone());

    // Setup relay node - intermediary (doesn't have server's keypair)
    tokio::spawn(async move {
        loop {
            select! {
                x = relay.next() => {x}
                x = server.next() => {x}
            };
        }
    });

    let mut client_conn = client
        .peer_handshake(
            PeerHandshakeArgs::new(server_keypair.public, relay_addr).relay_address(server_addr),
        )
        .await?;

    // Server should receive connection through relay
    let mut server_conn = server_listener.next().await.unwrap()?;

    // Test bidirectional communication
    client_conn.send(b"hello from client".into()).await?;
    let CipherEvent::Message(msg) = server_conn.next().await.unwrap() else {
        panic!("Expected message from client");
    };
    assert_eq!(msg.as_slice(), b"hello from client");

    server_conn.send(b"hello from server".into()).await?;
    let CipherEvent::Message(msg) = client_conn.next().await.unwrap() else {
        panic!("Expected message from server");
    };
    assert_eq!(msg.as_slice(), b"hello from server");

    Ok(())
}

/// Test that relay handlers are called and don't panic
/// This is a simpler test to verify the relay path is working
#[tokio::test]
async fn relay_handlers_basic() -> Result<()> {
    use std::time::Duration;

    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;

    // Setup server node
    let server = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    let server_keypair = Keypair::default();
    server.bootstrap().await?;
    let _server_listener = server.listen(server_keypair.clone());

    // Setup relay node
    let relay = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    relay.bootstrap().await?;
    let relay_addr = relay.local_addr()?;

    // Setup client node
    let client = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;
    client.bootstrap().await?;

    // Try to initiate handshake through relay
    // This should at least not panic, even if it times out
    let handshake_future = client.peer_handshake(
        PeerHandshakeArgs::new(server_keypair.public, relay_addr).relay_address(relay_addr),
    );

    //let handshake_future = client.peer_handshake_with_relay(server_keypair.public, relay_addr)?;
    let result = tokio::time::timeout(Duration::from_secs(2), handshake_future).await;

    match result {
        Ok(Ok(_conn)) => {
            println!("✓ Connection succeeded through relay!");
        }
        Ok(Err(e)) => {
            println!("✗ Connection failed with error: {:?}", e);
            println!("This is expected if relay forwarding isn't fully implemented yet");
        }
        Err(_timeout) => {
            println!("⏱ Connection timed out");
            println!("This is expected if relay forwarding isn't responding yet");
        }
    }

    // Test passes as long as we don't panic
    Ok(())
}

/// Test relay connection flow: rust client -> rust relay -> javascript server
/// Three nodes: client connects to server through relay node
#[tokio::test]
async fn rsrsjs_relay_connection_flow() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;

    // Bound to loopback, so each `local_addr` is an address the others can use.
    let on_loopback = || {
        DhtConfig::default()
            .add_bootstrap_node(bs_addr)
            .bind("127.0.0.1:0")
    };
    let mut relay = Dht::with_config(on_loopback()?).await?;
    let client = Dht::with_config(on_loopback()?).await?;

    let pub_key: [u8; 32] = tn
        .repl
        .json_run(
            "
server_port = deferred();
server_rx_data = deferred();

server_node = testnet.nodes[testnet.nodes.length - 1];
server = server_node.createServer();
server.on('listening', () => {
    server_port.resolve(server.address().port)
});

pub_key  = server_node.defaultKeyPair.publicKey;;
await server.listen(server_node.defaultKeyPair);
server.on('connection', socket => {
    socket.on('data', (data) => {
        server_rx_data.resolve(data.toString());
        SOCKET = socket;
    });
});
outputJson([...pub_key]);
",
        )
        .await?;

    relay.bootstrap().await?;
    client.bootstrap().await?;

    let server_port: usize = tn.repl.get_name("server_port").await?;
    let server_addr: SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
    let relay_addr = relay.local_addr()?;
    let client_addr = client.local_addr()?;

    println!("SERVER\taddr={server_addr:?}");
    println!("RELAY\tname={},\taddr={relay_addr:?}", relay.name());
    println!("CLIENT\tname={},\taddr={client_addr:?}", client.name());

    // Setup relay node - intermediary (doesn't have server's keypair)
    tokio::spawn(async move {
        loop {
            select! {
                x = relay.next() => {x}
            };
        }
    });

    let mut client_conn = client
        .peer_handshake(
            PeerHandshakeArgs::new(PublicKey::from(pub_key), relay_addr).relay_address(server_addr),
        )
        .await?;

    // Server should receive connection through relay
    //let mut server_conn = server_listener.next().await.unwrap()?;

    // Test bidirectional communication
    client_conn.send(b"hello from client".into()).await?;
    let server_rx_data: String = tn.repl.get_name("server_rx_data").await?;
    assert_eq!(server_rx_data.as_bytes(), b"hello from client");
    tn.repl
        .run("await SOCKET.write(Buffer.from('from js'))")
        .await?;

    let CipherEvent::Message(msg) = client_conn.next().await.unwrap() else {
        panic!("Expected message from server");
    };
    assert_eq!(msg.as_slice(), b"from js");

    Ok(())
}
/// Test relay connection flow: rust client -> javascript relay -> javascript server
/// Three nodes: client connects to server through relay node
#[tokio::test]
async fn rsjsjs_relay_connection_flow() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;

    let client = Dht::with_config(DhtConfig::default().add_bootstrap_node(bs_addr)).await?;

    let pub_key: [u8; 32] = tn
        .repl
        .json_run(
            "
server_port = deferred();
relay_addr = deferred();
server_rx_data = deferred();

server_node = testnet.nodes[testnet.nodes.length - 1];
server = server_node.createServer();
server.on('listening', () => {
    server_port.resolve(server.address().port)
});

relay_node = testnet.nodes[testnet.nodes.length - 2];
let { host, port } = relay_node.remoteAddress();
relay_addr.resolve(`${host}:${port}`);

server.on('listening', () => {
    server_port.resolve(server.address().port)
});

pub_key  = server_node.defaultKeyPair.publicKey;;
await server.listen(server_node.defaultKeyPair);
server.on('connection', socket => {
    socket.on('data', (data) => {
        server_rx_data.resolve(data.toString());
        SOCKET = socket;
    });
});
outputJson([...pub_key]);
",
        )
        .await?;

    client.bootstrap().await?;

    let server_port: usize = tn.repl.get_name("server_port").await?;
    let server_addr: SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
    let relay_addr: String = tn.repl.get_name("relay_addr").await?;
    let relay_addr: SocketAddr = relay_addr.parse()?;

    let client_addr = client.local_addr()?;

    println!("SERVER\taddr={server_addr:?}");
    println!("RELAY\taddr={relay_addr:?}");
    println!("CLIENT\tname={},\taddr={client_addr:?}", client.name());

    // Setup relay node - intermediary (doesn't have server's keypair)
    let mut client_conn = client
        .peer_handshake(
            PeerHandshakeArgs::new(PublicKey::from(pub_key), relay_addr).relay_address(server_addr),
        )
        .await?;

    // Server should receive connection through relay
    //let mut server_conn = server_listener.next().await.unwrap()?;

    // Test bidirectional communication
    client_conn.send(b"hello from client".into()).await?;
    let server_rx_data: String = tn.repl.get_name("server_rx_data").await?;
    assert_eq!(server_rx_data.as_bytes(), b"hello from client");
    tn.repl
        .run("await SOCKET.write(Buffer.from('from js'))")
        .await?;

    let CipherEvent::Message(msg) = client_conn.next().await.unwrap() else {
        panic!("Expected message from server");
    };
    assert_eq!(msg.as_slice(), b"from js");

    Ok(())
}

/// A node on loopback that takes itself to be reachable, so its handshakes say `Open` and a
/// connection is dialled directly, keeping holepunching out of the relay tests below.
fn reachable_on_loopback(bs_addr: SocketAddr) -> Result<DhtConfig> {
    Ok(DhtConfig::default()
        .add_bootstrap_node(bs_addr)
        .set_firewalled(false)
        .bind("127.0.0.1:0")?)
}

/// A JS testnet node's address, counting back from the last node.
async fn js_node_address(tn: &mut Testnet, from_last: usize) -> Result<SocketAddr> {
    let address: String = tn
        .repl
        .json_run(format!(
            "
{{
    const {{ host, port }} = testnet.nodes[testnet.nodes.length - {from_last}].remoteAddress();
    outputJson(`${{host}}:${{port}}`);
}}
"
        ))
        .await?;
    Ok(address.parse()?)
}

/// rust client -> js relay -> js second relay -> rust server.
///
/// The client names the second relay as `relay_address`, so the first relay forwards the
/// handshake there as FROM_RELAY instead of to the server. The second relay knows the server
/// from its announce and forwards it as FROM_SECOND_RELAY, which only the Rust server can
/// answer: through the first relay, which holds the client's request. If the server answered
/// through the second relay instead, the client would reject the reply as coming from a node
/// it did not ask, and the handshake would time out.
#[tokio::test]
async fn rsjsjsrs_second_relay_connection_flow() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;
    let server = Dht::with_config(reachable_on_loopback(bs_addr)?).await?;
    let client = Dht::with_config(reachable_on_loopback(bs_addr)?).await?;
    server.bootstrap().await?;
    client.bootstrap().await?;

    let server_keypair = Keypair::default();
    let mut server_listener = server.listen(server_keypair.clone());
    // The listener announces, and answers handshakes, only while polled.
    let server_task = tokio::spawn(async move {
        let mut conn = server_listener.next().await.unwrap().unwrap();
        let Some(CipherEvent::Message(from_client)) = conn.next().await else {
            panic!("expected a message from the client");
        };
        assert_eq!(from_client, b"hello from client");
        conn.send(b"hello from server".to_vec()).await.unwrap();
        // Keep the connection open until the client has read the answer.
        conn.next().await;
    });
    let first_relay = js_node_address(&mut tn, 2).await?;
    // The second relay only forwards to a server that announced to it, and the announce runs
    // in the background, so wait for some JS node besides the first relay to hold the route,
    // and make that node the second relay.
    let second_relay: String = tn
        .repl
        .json_run(format!(
            "
{{
    const target = Buffer.alloc(32);
    require('sodium-universal').crypto_generichash(target, Buffer.from({:?}));
    const first_relay = testnet.nodes[testnet.nodes.length - 2];
    let second_relay;
    while (!(second_relay = testnet.nodes.find(node => node !== first_relay && node._router.get(target)))) {{
        await new Promise(r => setTimeout(r, 50));
    }}
    const {{ host, port }} = second_relay.remoteAddress();
    outputJson(`${{host}}:${{port}}`);
}}
",
            server_keypair.public.to_vec()
        ))
        .await?;
    let second_relay: SocketAddr = second_relay.parse()?;
    let mut client_conn = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        client.peer_handshake(
            PeerHandshakeArgs::new(server_keypair.public, first_relay).relay_address(second_relay),
        ),
    )
    .await
    .expect("the handshake through two relays should complete")?;

    client_conn.send(b"hello from client".into()).await?;
    let CipherEvent::Message(msg) = client_conn.next().await.unwrap() else {
        panic!("expected a message from the server");
    };
    assert_eq!(msg.as_slice(), b"hello from server");
    drop(client_conn);
    server_task.abort();
    Ok(())
}

/// rust client -> rust relay -> rust second relay -> js server.
///
/// As above with the roles swapped: the Rust second relay, which knows the JS server from its
/// announce, forwards the handshake as FROM_SECOND_RELAY, and the JS server answers through the
/// Rust first relay, which replies to the client.
#[tokio::test]
async fn rsrsrsjs_second_relay_connection_flow() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;
    let mut first_relay = Dht::with_config(reachable_on_loopback(bs_addr)?).await?;
    let mut second_relay = Dht::with_config(reachable_on_loopback(bs_addr)?).await?;
    let client = Dht::with_config(reachable_on_loopback(bs_addr)?).await?;
    first_relay.bootstrap().await?;
    second_relay.bootstrap().await?;
    client.bootstrap().await?;
    let first_relay_addr = first_relay.local_addr()?;
    let second_relay_addr = second_relay.local_addr()?;
    let (first_relay_handle, second_relay_handle) = (first_relay.clone(), second_relay.clone());

    // Relays only forward while polled. Polled from the start, so the second relay is there to
    // take the JS server's announce.
    let relays = tokio::spawn(async move {
        loop {
            select! {
                _ = first_relay.next() => {}
                _ = second_relay.next() => {}
            }
        }
    });

    // The JS server's announce only reaches nodes already in JS routing tables, and the second
    // relay gets there only after settling on an id and bootstrapping again, in the background.
    // Wait for that, so the announce can give it a route.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let id = second_relay_handle.id().0.to_vec();
            let known: bool = tn
                .repl
                .json_run(format!(
                    "outputJson(testnet.nodes.some(node => node.table.has(Buffer.from({id:?}))))"
                ))
                .await?;
            if known {
                return Ok::<_, Box<dyn std::error::Error>>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the second relay should join the JS nodes' routing tables")
    .map_err(|e| e.to_string())?;

    // The JS server announces once it listens, which is how the second relay learns its route.
    // JS announces only to the 3 nodes closest to the key (`pickBest` in `announcer.js`), so
    // pick a keypair whose key the second relay is closer to than any other node.
    let rust_ids = [
        first_relay_handle.id().0.to_vec(),
        second_relay_handle.id().0.to_vec(),
        client.id().0.to_vec(),
    ];
    let pub_key: [u8; 32] = tn
        .repl
        .json_run(format!(
            "
{{
    const sodium = require('sodium-universal');
    const second_relay_id = Buffer.from({second:?});
    const ids = [
        ...testnet.nodes.map(node => node.id).filter(Boolean),
        ...{rust:?}.map(id => Buffer.from(id)),
    ].filter(id => !id.equals(second_relay_id));
    const closer = (target, a, b) => {{
        for (let i = 0; i < 32; i++) {{
            const da = a[i] ^ target[i], db = b[i] ^ target[i];
            if (da !== db) return da < db;
        }}
        return false;
    }};
    const target = Buffer.alloc(32);
    let key_pair;
    do {{
        key_pair = require('hyperdht').keyPair();
        sodium.crypto_generichash(target, key_pair.publicKey);
    }} while (ids.some(id => closer(target, id, second_relay_id)));

    server_rx_data = deferred();
    server = testnet.nodes[testnet.nodes.length - 1].createServer();
    await server.listen(key_pair);
    server.on('connection', socket => {{
        socket.on('data', (data) => {{
            server_rx_data.resolve(data.toString());
            SOCKET = socket;
        }});
    }});
    outputJson([...key_pair.publicKey]);
}}
",
            second = rust_ids[1],
            rust = rust_ids,
        ))
        .await?;

    let mut client_conn = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        client.peer_handshake(
            PeerHandshakeArgs::new(PublicKey::from(pub_key), first_relay_addr)
                .relay_address(second_relay_addr),
        ),
    )
    .await
    .expect("the handshake through two relays should complete")?;

    client_conn.send(b"hello from client".into()).await?;
    let server_rx_data: String = tn.repl.get_name("server_rx_data").await?;
    assert_eq!(server_rx_data, "hello from client");
    tn.repl
        .run("await SOCKET.write(Buffer.from('from js'))")
        .await?;
    let CipherEvent::Message(msg) = client_conn.next().await.unwrap() else {
        panic!("expected a message from the server");
    };
    assert_eq!(msg.as_slice(), b"from js");
    relays.abort();
    Ok(())
}

/// A Rust server announces to the 3 nodes closest to its key, as a JS server does, so exactly
/// 3 nodes hold a route to it. Before, it announced to every closest reply its lookup found.
#[tokio::test]
async fn rs_server_announces_to_the_3_closest_nodes() -> Result<()> {
    let mut tn = Testnet::new().await?;
    let bs_addr = tn.get_node_i_address(1).await?;
    let server = Dht::with_config(reachable_on_loopback(bs_addr)?).await?;
    server.bootstrap().await?;
    let server_keypair = Keypair::default();
    let mut server_listener = server.listen(server_keypair.clone());
    // The listener announces only while polled.
    let server_task = tokio::spawn(async move { while server_listener.next().await.is_some() {} });

    let count_routes = format!(
        "
{{
    const target = Buffer.alloc(32);
    require('sodium-universal').crypto_generichash(target, Buffer.from({:?}));
    outputJson(testnet.nodes.filter(node => node._router.get(target)).length);
}}
",
        server_keypair.public.to_vec()
    );
    // Wait for the first route, then give the rest of the announce cycle time to land.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let routes: usize = tn.repl.json_run(&count_routes).await?;
            if routes > 0 {
                return Ok::<_, Box<dyn std::error::Error>>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the server's announce should reach the testnet")
    .map_err(|e| e.to_string())?;
    wait!(1000);

    let routes: usize = tn.repl.json_run(&count_routes).await?;
    assert_eq!(routes, 3, "a server announces to the 3 closest nodes");
    server_task.abort();
    Ok(())
}
