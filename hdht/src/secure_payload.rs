//! Sealing the holepunch negotiation so that only the two peers can read it.
//!
//! A holepunch round travels through a relay inside [`crate::cenc::Holepunch::payload`]. What
//! the peers say in it, their NAT verdicts and the addresses to aim at, is a
//! [`HolepunchPayload`] sealed with a secret only they hold: one derived from the Noise
//! handshake that set up the connection. A relay can carry it but not read or alter it, and so
//! cannot talk a peer into punching at an address of the relay's choosing.
//!
//! Port of `js/hyperdht/lib/secure-payload.js`, and of the `holepunchSecret` derivation in
//! `lib/noise-wrap.js`.
// Nothing seals a payload until the puncher lands in slice E. `allow` rather than `expect`
// because the tests below use it under `--all-targets`, which a plain lib build does not.
#![allow(dead_code)]

use std::net::Ipv4Addr;

use compact_encoding::CompactEncoding;

use crate::{
    cenc::HolepunchPayload,
    crypto::{generic_hash_keyed, namespace},
};

const NONCE_LEN: usize = libsodium_sys::crypto_secretbox_NONCEBYTES as usize;
const MAC_LEN: usize = libsodium_sys::crypto_secretbox_MACBYTES as usize;

/// The key both peers derive from their finished Noise handshake: the handshake hash keys a
/// hash of the holepunch namespace. JS's `holepunchSecret` (`noise-wrap.js`, `final()`).
pub fn holepunch_secret(handshake_hash: &[u8]) -> [u8; 32] {
    generic_hash_keyed(&namespace::PEER_HOLEPUNCH, handshake_hash)
}

/// Seals and opens one connection's [`HolepunchPayload`]s, and makes its tokens.
pub struct SecurePayload {
    /// Shared with the peer: see [`holepunch_secret`].
    shared_secret: [u8; 32],
    /// Ours alone, so a token can only have come from us.
    local_secret: [u8; 32],
}

impl SecurePayload {
    pub fn new(holepunch_secret: [u8; 32]) -> Self {
        Self::with_local_secret(holepunch_secret, rand::random())
    }

    fn with_local_secret(holepunch_secret: [u8; 32], local_secret: [u8; 32]) -> Self {
        Self {
            shared_secret: holepunch_secret,
            local_secret,
        }
    }

    /// `payload` sealed under a fresh random nonce, as `[nonce:24][mac:16][ciphertext]`.
    pub fn encrypt(
        &self,
        payload: &HolepunchPayload,
    ) -> Result<Vec<u8>, compact_encoding::EncodingError> {
        self.encrypt_with_nonce(payload, rand::random())
    }

    fn encrypt_with_nonce(
        &self,
        payload: &HolepunchPayload,
        nonce: [u8; NONCE_LEN],
    ) -> Result<Vec<u8>, compact_encoding::EncodingError> {
        let plain = payload.to_encoded_bytes()?;
        let mut sealed = vec![0u8; NONCE_LEN + MAC_LEN + plain.len()];
        sealed[..NONCE_LEN].copy_from_slice(&nonce);
        #[expect(unsafe_code, reason = "needed to use libsodium bindings")]
        let failed = unsafe {
            libsodium_sys::crypto_secretbox_easy(
                sealed[NONCE_LEN..].as_mut_ptr(),
                plain.as_ptr(),
                plain.len() as u64,
                nonce.as_ptr(),
                self.shared_secret.as_ptr(),
            )
        };
        assert_eq!(
            failed, 0,
            "sealing only fails on a message too long for libsodium"
        );
        Ok(sealed)
    }

    /// The payload in `sealed`, or `None` if it is too short, was not sealed with our shared
    /// secret, was altered on the way, or does not decode. JS answers `null` for all of them,
    /// and the puncher treats them alike.
    pub fn decrypt(&self, sealed: &[u8]) -> Option<HolepunchPayload> {
        if sealed.len() <= NONCE_LEN + MAC_LEN {
            return None;
        }
        let (nonce, mac_and_ciphertext) = sealed.split_at(NONCE_LEN);
        let mut plain = vec![0u8; mac_and_ciphertext.len() - MAC_LEN];
        #[expect(unsafe_code, reason = "needed to use libsodium bindings")]
        let failed = unsafe {
            libsodium_sys::crypto_secretbox_open_easy(
                plain.as_mut_ptr(),
                mac_and_ciphertext.as_ptr(),
                mac_and_ciphertext.len() as u64,
                nonce.as_ptr(),
                self.shared_secret.as_ptr(),
            )
        };
        if failed != 0 {
            return None;
        }
        HolepunchPayload::decode(&plain)
            .ok()
            .map(|(payload, _rest)| payload)
    }

    /// A token for `host`, which we hand to the peer and it echoes back to prove it really
    /// heard from us at that host rather than being told about it. Only we can make one,
    /// since it is keyed with our local secret.
    ///
    /// JS hashes the host as text, `"192.168.1.2"`, so this does too.
    pub fn token(&self, host: Ipv4Addr) -> [u8; 32] {
        generic_hash_keyed(host.to_string().as_bytes(), &self.local_secret)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::cenc::{Firewall, HolepunchPayloadBuilder};

    // Expected values from `sodium-universal` and `compact-encoding` in `test_utils/js`: the
    // same calls `secure-payload.js` and `noise-wrap.js` make, with the inputs below.
    const JS_SECRET_FOR_HASH_0_TO_63: [u8; 32] = [
        90, 69, 166, 215, 254, 152, 52, 135, 185, 96, 44, 234, 30, 219, 89, 16, 254, 181, 204, 177,
        118, 213, 157, 36, 109, 97, 193, 228, 209, 144, 229, 170,
    ];
    const JS_TOKEN_FOR_192_168_1_2_UNDER_SEVENS: [u8; 32] = [
        14, 146, 28, 208, 225, 148, 183, 75, 200, 107, 141, 236, 128, 94, 131, 195, 168, 24, 113,
        202, 63, 112, 16, 137, 148, 191, 206, 47, 125, 70, 58, 78,
    ];
    /// [`payload`] sealed under [`JS_SECRET_FOR_HASH_0_TO_63`] with nonce `100..124`.
    const JS_SEALED: [u8; 51] = [
        100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117,
        118, 119, 120, 121, 122, 123, 118, 31, 188, 203, 66, 162, 52, 7, 79, 131, 19, 5, 209, 94,
        201, 83, 228, 88, 26, 31, 147, 243, 96, 172, 36, 226, 222,
    ];

    fn handshake_hash_0_to_63() -> Vec<u8> {
        (0..64).collect()
    }

    fn nonce_100_to_123() -> [u8; NONCE_LEN] {
        std::array::from_fn(|i| 100 + i as u8)
    }

    fn payload() -> HolepunchPayload {
        HolepunchPayloadBuilder::default()
            .firewall(Firewall::Consistent)
            .round(1)
            .punching(true)
            .addresses(Some(vec!["203.0.113.1:4000".parse().unwrap()]))
            .build()
            .unwrap()
    }

    fn sealer() -> SecurePayload {
        SecurePayload::with_local_secret(holepunch_secret(&handshake_hash_0_to_63()), [7; 32])
    }

    #[test]
    fn the_secret_matches_js() {
        assert_eq!(
            holepunch_secret(&handshake_hash_0_to_63()),
            JS_SECRET_FOR_HASH_0_TO_63
        );
    }

    #[test]
    fn a_token_matches_js() {
        assert_eq!(
            sealer().token("192.168.1.2".parse().unwrap()),
            JS_TOKEN_FOR_192_168_1_2_UNDER_SEVENS
        );
    }

    #[test]
    fn sealing_matches_js() -> Result<(), compact_encoding::EncodingError> {
        assert_eq!(
            sealer().encrypt_with_nonce(&payload(), nonce_100_to_123())?,
            JS_SEALED
        );
        Ok(())
    }

    #[test]
    fn a_payload_sealed_by_js_opens() {
        assert_eq!(sealer().decrypt(&JS_SEALED), Some(payload()));
    }

    #[test]
    fn a_payload_survives_a_round_trip_under_a_random_nonce()
    -> Result<(), compact_encoding::EncodingError> {
        let sealer = sealer();
        let first = sealer.encrypt(&payload())?;
        let second = sealer.encrypt(&payload())?;
        assert_ne!(
            first[..NONCE_LEN],
            second[..NONCE_LEN],
            "each seal gets its own nonce"
        );
        assert_eq!(sealer.decrypt(&first), Some(payload()));
        Ok(())
    }

    #[test]
    fn what_cannot_be_opened_is_none() {
        let sealer = sealer();
        let mut altered = JS_SEALED;
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(sealer.decrypt(&altered), None, "altered on the way");

        let other_connection =
            SecurePayload::with_local_secret(holepunch_secret(&[9; 64]), [7; 32]);
        assert_eq!(
            other_connection.decrypt(&JS_SEALED),
            None,
            "another connection's secret"
        );

        assert_eq!(
            sealer.decrypt(&JS_SEALED[..NONCE_LEN + MAC_LEN]),
            None,
            "nothing sealed"
        );
        assert_eq!(sealer.decrypt(&[]), None, "empty");
    }

    #[test]
    fn tokens_differ_by_host_and_by_peer() {
        let host: Ipv4Addr = "192.168.1.2".parse().unwrap();
        let sealer = sealer();
        assert_ne!(
            sealer.token(host),
            sealer.token("192.168.1.3".parse().unwrap())
        );
        let other_peer = SecurePayload::new(holepunch_secret(&handshake_hash_0_to_63()));
        assert_ne!(
            sealer.token(host),
            other_peer.token(host),
            "keyed with each peer's own secret"
        );
    }
}
