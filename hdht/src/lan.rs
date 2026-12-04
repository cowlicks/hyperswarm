//! The LAN shortcut: two peers behind one NAT connect over their private addresses instead of
//! punching to their shared public one, which only works if the router hairpins.
//!
//! Port of JS hyperdht's. Each side sends its private addresses in its handshake payload
//! (`addresses4`, `connect.js` `connectThroughNode` and `server.js` `_addHandshake`). A client
//! whose handshake was relayed, and which sees the server at its own public host, pings the
//! server's private address on its own subnet and connects there (`connect.js` `holepunch()`).
//! The server needs nothing more: its pending holepunch already takes a client's first packet
//! on its main socket.
//!
//! JS's server also checks each of its interface addresses before sharing it, by sending itself a
//! packet on it (`validateLocalAddresses`, "semi terrible heuristic" in its own words). Not
//! ported: an address that does not work only costs the client a failed ping.

use std::net::{Ipv4Addr, SocketAddrV4};

/// This machine's addresses for a socket bound to `bound`: its own address if it is bound to
/// loopback, otherwise every non-loopback IPv4 interface's, all with the socket's port, or
/// loopback if there are none. JS's `localAddresses` (`holepuncher.js`).
pub(crate) fn local_addresses(bound: SocketAddrV4) -> Vec<SocketAddrV4> {
    let port = bound.port();
    if *bound.ip() == Ipv4Addr::LOCALHOST {
        return vec![bound];
    }
    let mut addresses: Vec<SocketAddrV4> = if_addrs::get_if_addrs()
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "could not list the network interfaces");
            Vec::new()
        })
        .into_iter()
        .filter(|interface| !interface.is_loopback())
        .filter_map(|interface| match interface.ip() {
            std::net::IpAddr::V4(ip) => Some(SocketAddrV4::new(ip, port)),
            std::net::IpAddr::V6(_) => None,
        })
        .collect();
    if addresses.is_empty() {
        addresses.push(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    }
    addresses
}

/// Whether `ip` is private: not reachable from the internet. The `bogon` package's `isPrivate`,
/// which JS uses here: RFC 1918, carrier-grade NAT, loopback and link-local.
pub(crate) fn is_private(ip: &Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
}

/// Of `remote_addresses`, the one sharing the most leading octets (up to three) with any of
/// `my_addresses`, if any shares at least the first. JS's `matchAddress` (`holepuncher.js`):
/// a remote address in one of our /24s wins at once, otherwise the first best match.
pub(crate) fn match_address(
    my_addresses: &[SocketAddrV4],
    remote_addresses: &[SocketAddrV4],
) -> Option<SocketAddrV4> {
    let mut best: Option<(usize, SocketAddrV4)> = None;
    for mine in my_addresses {
        for remote in remote_addresses {
            let shared = mine
                .ip()
                .octets()
                .iter()
                .zip(remote.ip().octets())
                .take(3)
                .take_while(|(a, b)| **a == *b)
                .count();
            if shared == 3 {
                return Some(*remote);
            }
            if shared > 0 && best.is_none_or(|(best_shared, _)| shared > best_shared) {
                best = Some((shared, *remote));
            }
        }
    }
    best.map(|(_, remote)| remote)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddrV4 {
        text.parse().unwrap()
    }

    #[test]
    fn private_addresses_are_bogons_private_ranges() {
        for private in [
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.10",
        ] {
            assert!(is_private(&private.parse().unwrap()), "{private}");
        }
        for public in [
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "70.19.81.231",
        ] {
            assert!(!is_private(&public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn the_remote_address_on_our_subnet_is_chosen() {
        let mine = [addr("192.168.122.238:1"), addr("10.0.0.5:1")];
        // JS's example: 192.168.0.23 shares two octets, 192.168.122.1 shares three.
        let remote = [addr("192.168.0.23:9"), addr("192.168.122.1:9")];
        assert_eq!(match_address(&mine, &remote), Some(addr("192.168.122.1:9")));
    }

    #[test]
    fn otherwise_the_longest_shared_prefix_wins() {
        let mine = [addr("192.168.1.2:1")];
        let remote = [addr("192.10.0.1:9"), addr("192.168.7.7:9")];
        assert_eq!(match_address(&mine, &remote), Some(addr("192.168.7.7:9")));
    }

    #[test]
    fn no_shared_first_octet_is_no_match() {
        let mine = [addr("192.168.1.2:1")];
        let remote = [addr("10.0.0.1:9")];
        assert_eq!(match_address(&mine, &remote), None);
        assert_eq!(match_address(&mine, &[]), None);
    }

    #[test]
    fn a_loopback_socket_offers_only_itself() {
        let bound = addr("127.0.0.1:4000");
        assert_eq!(local_addresses(bound), vec![bound]);
    }

    #[test]
    fn a_socket_on_every_interface_offers_each_with_its_port() {
        let addresses = local_addresses(addr("0.0.0.0:4000"));
        assert!(!addresses.is_empty());
        assert!(addresses.iter().all(|address| address.port() == 4000));
        assert!(
            addresses
                .iter()
                .all(|address| !address.ip().is_unspecified()),
            "{addresses:?}"
        );
    }
}
