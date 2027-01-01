//! secp256k1 keys and ECDSA signatures over `keccak256(message)`, as used by Ethereum
//! wallets. Backed by `k256`.
//!
//! Every key and signature has exactly one accepted encoding: public keys are stored
//! SEC1-compressed (33 bytes), and signatures must be low-S (EIP-2), so a valid signature
//! cannot be turned into a second valid one by negating `s`.
//!
//! **Recovery** ([`EthereumPublicKey::recover_from_prehash`]) gives the key that signed a
//! 32-byte hash, from the signature and the parity of the nonce point's `y` (Ethereum
//! transactions are authenticated this way). It runs k256 0.14's code, with the same low-S rule
//! as verification. What it costs in gas is the caller's business: the primitive charges
//! nothing. The `ecrecover` precompile stays revm's own (k256 0.13): Ethereum semantics accept
//! any `s` there (D13).

use std::str::FromStr;

use alloy_primitives::keccak256;
use borsh::{BorshDeserialize, BorshSerialize};
use k256::ecdsa::VerifyingKey;
use k256::ecdsa::signature::hazmat::PrehashVerifier;
use schemars::JsonSchema;
use selendra_interface::common::HexString;
use selendra_interface::crypto::{CredentialId, SigVerificationError};

use crate::EthereumAddress;

/// Length of a compressed SEC1 secp256k1 public key.
pub const PUBLIC_KEY_LENGTH: usize = 33;
/// Length of an ECDSA signature (`r || s`).
pub const SIGNATURE_LENGTH: usize = 64;

/// A secp256k1 public key, stored in compressed SEC1 form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EthereumPublicKey {
    // Always the compressed encoding of a valid, non-identity point.
    bytes: [u8; PUBLIC_KEY_LENGTH],
}

impl EthereumPublicKey {
    /// Parses a SEC1 public key (33-byte compressed or 65-byte uncompressed) and
    /// normalizes it to the compressed form.
    ///
    /// Only the standard tags are accepted: `0x02`/`0x03` (33 bytes) and `0x04` (65 bytes).
    /// `k256` also accepts SEC1 "compact" (`0x05`) and "hybrid" (`0x06`/`0x07`) points, which
    /// would give the same key additional encodings; those are rejected.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, k256::elliptic_curve::Error> {
        match (bytes.len(), bytes.first()) {
            (33, Some(0x02 | 0x03)) | (65, Some(0x04)) => {}
            _ => return Err(k256::elliptic_curve::Error),
        }
        Ok(Self::from(&k256::PublicKey::from_sec1_bytes(bytes)?))
    }

    /// Returns the compressed SEC1 bytes.
    pub fn bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.bytes
    }

    /// Recovers the key that signed `prehash` (the 32-byte hash that was signed, e.g. an
    /// Ethereum transaction's signing hash) with `signature`, where `y_odd` is the parity of
    /// the `y` coordinate of the signature's nonce point (an Ethereum `y_parity`, or `v - 27`).
    ///
    /// The signature is low-S by construction ([`EthereumSignature`]), as Ethereum requires of
    /// transaction signatures since Homestead. The "x-reduced" recovery ids are never used:
    /// Ethereum has none.
    ///
    /// # Errors
    /// No point recovers (`r` is not the `x` of a curve point), or the recovered point is the
    /// identity.
    pub fn recover_from_prehash(
        prehash: &[u8; 32],
        signature: &EthereumSignature,
        y_odd: bool,
    ) -> Result<Self, SigVerificationError> {
        let to_err = |e: k256::ecdsa::Error| SigVerificationError {
            error: e.to_string(),
        };
        let sig = k256::ecdsa::Signature::from_slice(&signature.0).map_err(to_err)?;
        let id = k256::ecdsa::RecoveryId::new(y_odd, false);
        let key = VerifyingKey::recover_from_prehash(prehash, &sig, id).map_err(to_err)?;
        Ok(Self::from(&k256::PublicKey::from(&key)))
    }

    fn verifying_key(&self) -> VerifyingKey {
        // The bytes were produced from a valid point, so this cannot fail.
        VerifyingKey::from_sec1_bytes(&self.bytes).expect("stored key is a valid point")
    }

    /// The Ethereum address of this key: the last 20 bytes of `keccak256` of the
    /// uncompressed point (without the `0x04` tag). A decompression and a keccak256 of 64
    /// bytes: every derivation of the address (the key's [`credential_id`] and its `Vm`
    /// account included) runs this, and with the `test-counters` feature it is counted
    /// (`crypto::count_ethereum_address_derivations`).
    ///
    /// [`credential_id`]: selendra_interface::crypto::PublicKey::credential_id
    pub fn ethereum_address(&self) -> EthereumAddress {
        #[cfg(feature = "test-counters")]
        ETHEREUM_ADDRESS_DERIVATIONS.with(|count| count.set(count.get() + 1));
        let uncompressed = self.verifying_key().to_sec1_point(false);
        let hash = keccak256(&uncompressed.as_bytes()[1..]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash[12..]);
        EthereumAddress::new(addr)
    }
}

#[cfg(feature = "test-counters")]
std::thread_local! {
    /// How many Ethereum addresses this thread derived ([`EthereumPublicKey::ethereum_address`]).
    static ETHEREUM_ADDRESS_DERIVATIONS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// How many Ethereum addresses `f` derives from secp256k1 keys (on this thread, through
/// [`EthereumPublicKey::ethereum_address`], which every derivation runs), and its result.
///
/// Test instrumentation (the `test-counters` feature, never in a node or guest build): the
/// crates that price the derivation test how often they do it.
#[cfg(feature = "test-counters")]
pub fn count_ethereum_address_derivations<T>(f: impl FnOnce() -> T) -> (u64, T) {
    let before = ETHEREUM_ADDRESS_DERIVATIONS.with(core::cell::Cell::get);
    let result = f();
    let after = ETHEREUM_ADDRESS_DERIVATIONS.with(core::cell::Cell::get);
    (after.wrapping_sub(before), result)
}

impl From<&k256::PublicKey> for EthereumPublicKey {
    fn from(key: &k256::PublicKey) -> Self {
        let mut bytes = [0u8; PUBLIC_KEY_LENGTH];
        bytes.copy_from_slice(VerifyingKey::from(key).to_sec1_point(true).as_bytes());
        Self { bytes }
    }
}

impl core::fmt::Debug for EthereumPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EthereumPublicKey({})", HexString(self.bytes))
    }
}

impl TryFrom<&[u8]> for EthereumPublicKey {
    type Error = anyhow::Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Self::from_sec1_bytes(value).map_err(|e| anyhow::anyhow!("Invalid public key: {e}"))
    }
}

impl TryFrom<Vec<u8>> for EthereumPublicKey {
    type Error = anyhow::Error;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_from(value.as_slice())
    }
}

impl AsRef<[u8]> for EthereumPublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl selendra_interface::crypto::PublicKey for EthereumPublicKey {
    /// The credential of a secp256k1 key is its Ethereum address, left-padded to 32 bytes.
    fn credential_id(&self) -> CredentialId {
        self.ethereum_address().as_credential_id()
    }
}

/// Borsh: exactly the 33 compressed bytes; anything else is rejected.
impl BorshSerialize for EthereumPublicKey {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(&self.bytes)
    }
}

impl BorshDeserialize for EthereumPublicKey {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut bytes = [0u8; PUBLIC_KEY_LENGTH];
        reader.read_exact(&mut bytes)?;
        let key = Self::from_sec1_bytes(&bytes).map_err(std::io::Error::other)?;
        // Only the compressed form is canonical. Checked, not assumed: the fuzzer found that
        // k256 accepts other 33-byte encodings (compact `0x05`) of the same key.
        if key.bytes != bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "non-canonical secp256k1 public key encoding",
            ));
        }
        Ok(key)
    }
}

/// JSON: `0x`-prefixed lowercase hex of the compressed key. Binary serde: a length-prefixed
/// byte sequence. Borsh: the 33 raw bytes.
impl serde::Serialize for EthereumPublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&HexString(self.bytes), serializer)
    }
}

impl<'de> serde::Deserialize<'de> for EthereumPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let HexString(bytes) =
            <HexString<[u8; PUBLIC_KEY_LENGTH]> as serde::Deserialize>::deserialize(deserializer)?;
        Self::from_sec1_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for EthereumPublicKey {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EthereumPublicKey".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        HexString::<[u8; PUBLIC_KEY_LENGTH]>::json_schema(generator)
    }
}

impl FromStr for EthereumPublicKey {
    type Err = anyhow::Error;

    /// Accepts `0x`-prefixed lowercase hex of a compressed or uncompressed SEC1 key; an
    /// uncompressed key is normalized to its compressed form.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let HexString(bytes) = HexString::<Vec<u8>>::from_str(s)?;
        Self::try_from(bytes.as_slice())
    }
}

/// An ECDSA secp256k1 signature (`r || s`) over `keccak256(message)`.
///
/// Construction rejects malformed scalars and high-S signatures, so every value of this
/// type is the unique canonical form of its signature.
#[derive(Clone, Copy, PartialEq, Eq, Hash, BorshSerialize)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub struct EthereumSignature([u8; SIGNATURE_LENGTH]);

impl EthereumSignature {
    /// Validates and wraps raw signature bytes: `r` and `s` must be valid non-zero
    /// scalars and `s` must be in the lower half of the curve order (EIP-2).
    pub fn from_bytes(bytes: [u8; SIGNATURE_LENGTH]) -> anyhow::Result<Self> {
        let sig = k256::ecdsa::Signature::from_slice(&bytes)
            .map_err(|e| anyhow::anyhow!("Invalid signature: {e}"))?;
        if sig.normalize_s() != sig {
            anyhow::bail!("Invalid signature: high-S (EIP-2)");
        }
        Ok(Self(bytes))
    }

    /// Returns the raw signature bytes.
    pub const fn to_bytes(&self) -> [u8; SIGNATURE_LENGTH] {
        self.0
    }
}

impl core::fmt::Debug for EthereumSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EthereumSignature({})", HexString(self.0))
    }
}

impl BorshDeserialize for EthereumSignature {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut bytes = [0u8; SIGNATURE_LENGTH];
        reader.read_exact(&mut bytes)?;
        Self::from_bytes(bytes).map_err(std::io::Error::other)
    }
}

impl TryFrom<&[u8]> for EthereumSignature {
    type Error = anyhow::Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes: [u8; SIGNATURE_LENGTH] = value
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid signature size: {}", value.len()))?;
        Self::from_bytes(bytes)
    }
}

impl TryFrom<Vec<u8>> for EthereumSignature {
    type Error = anyhow::Error;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Self::try_from(value.as_slice())
    }
}

impl AsRef<[u8]> for EthereumSignature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl selendra_interface::crypto::Signature for EthereumSignature {
    type PublicKey = EthereumPublicKey;

    fn verify(&self, pub_key: &Self::PublicKey, msg: &[u8]) -> Result<(), SigVerificationError> {
        let to_err = |e: k256::ecdsa::Error| SigVerificationError {
            error: e.to_string(),
        };
        // Bytes were validated at construction; parsing again only rebuilds the scalars.
        let sig = k256::ecdsa::Signature::from_slice(&self.0).map_err(to_err)?;
        pub_key
            .verifying_key()
            .verify_prehash(keccak256(msg).as_slice(), &sig)
            .map_err(to_err)
    }
}

/// JSON: `0x`-prefixed lowercase hex. Binary serde: a length-prefixed byte sequence.
/// Borsh: the 64 raw bytes.
impl serde::Serialize for EthereumSignature {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&HexString(self.0), serializer)
    }
}

impl<'de> serde::Deserialize<'de> for EthereumSignature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let HexString(bytes) =
            <HexString<[u8; SIGNATURE_LENGTH]> as serde::Deserialize>::deserialize(deserializer)?;
        Self::from_bytes(bytes).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for EthereumSignature {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EthereumSignature".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        HexString::<[u8; SIGNATURE_LENGTH]>::json_schema(generator)
    }
}

impl FromStr for EthereumSignature {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let HexString(bytes) = HexString::<[u8; SIGNATURE_LENGTH]>::from_str(s)?;
        Self::from_bytes(bytes)
    }
}

#[cfg(feature = "native")]
pub use private_key::EthereumPrivateKey;

#[cfg(feature = "native")]
mod private_key {
    use alloy_primitives::keccak256;
    use k256::ecdsa::SigningKey;
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    use k256::elliptic_curve::Generate;
    use selendra_interface::common::HexString;

    use super::{EthereumPublicKey, EthereumSignature};

    /// A secp256k1 private key. Only available with the `native` feature.
    ///
    /// JSON: `0x`-prefixed hex of the 32-byte secret. `Debug` never prints the secret.
    #[derive(Clone)]
    pub struct EthereumPrivateKey {
        key: SigningKey,
        // Derived from `key`; kept only because `PrivateKey` requires `AsRef<[u8]>`.
        bytes: [u8; 32],
    }

    impl EthereumPrivateKey {
        /// Creates a private key from its 32 secret bytes (must be a valid non-zero scalar).
        pub fn from_bytes(bytes: [u8; 32]) -> anyhow::Result<Self> {
            let key = SigningKey::from_bytes(&bytes.into())
                .map_err(|e| anyhow::anyhow!("Invalid private key: {e}"))?;
            Ok(Self { key, bytes })
        }

        /// Returns the secret as `0x` + lowercase hex: the same string as its JSON form.
        pub fn as_hex(&self) -> String {
            HexString(self.bytes).to_string()
        }

        /// Signs the 32-byte `prehash` (a hash the caller computed, such as an EIP-712 digest),
        /// returning the signature (RFC 6979 deterministic nonce, low-S) and the parity of the
        /// `y` coordinate of its nonce point: `v` is 27 plus it, and
        /// [`EthereumPublicKey::recover_from_prehash`] takes it.
        ///
        /// # Errors
        /// None in practice (k256 produces valid low-S signatures).
        pub fn sign_prehash_recoverable(
            &self,
            prehash: &[u8; 32],
        ) -> anyhow::Result<(EthereumSignature, bool)> {
            let (signature, recovery_id) = self.key.sign_prehash_recoverable(prehash);
            Ok((
                EthereumSignature::from_bytes(signature.to_bytes().into())?,
                recovery_id.is_y_odd(),
            ))
        }
    }

    impl core::fmt::Debug for EthereumPrivateKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("EthereumPrivateKey")
                .field(
                    "public_key",
                    &selendra_interface::crypto::PrivateKey::pub_key(self),
                )
                .field("private_key", &"***REDACTED***")
                .finish()
        }
    }

    impl AsRef<[u8]> for EthereumPrivateKey {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    impl TryFrom<Vec<u8>> for EthereumPrivateKey {
        type Error = anyhow::Error;

        fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
            let bytes: [u8; 32] = value
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("Invalid private key size: {}", value.len()))?;
            Self::from_bytes(bytes)
        }
    }

    impl serde::Serialize for EthereumPrivateKey {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serde::Serialize::serialize(&HexString(self.bytes), serializer)
        }
    }

    impl<'de> serde::Deserialize<'de> for EthereumPrivateKey {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let HexString(bytes) =
                <HexString<[u8; 32]> as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_bytes(bytes).map_err(serde::de::Error::custom)
        }
    }

    impl selendra_interface::crypto::PrivateKey for EthereumPrivateKey {
        type PublicKey = EthereumPublicKey;
        type Signature = EthereumSignature;

        fn generate() -> Self {
            let key = SigningKey::generate();
            let bytes = key.to_bytes().into();
            Self { key, bytes }
        }

        fn pub_key(&self) -> Self::PublicKey {
            EthereumPublicKey::from(&k256::PublicKey::from(self.key.verifying_key()))
        }

        fn sign(&self, msg: &[u8]) -> Self::Signature {
            // RFC 6979 deterministic nonce; k256 always returns low-S signatures.
            let sig: k256::ecdsa::Signature = self
                .key
                .sign_prehash(keccak256(msg).as_slice())
                .expect("a 32-byte prehash is always signable");
            EthereumSignature::from_bytes(sig.to_bytes().into())
                .expect("k256 produces valid low-S signatures")
        }
    }
}

selendra_interface::impl_consensus_type!(EthereumPublicKey, EthereumSignature);

/// The borsh encoding is the 33 compressed bytes.
#[cfg(feature = "borsh-schema")]
impl borsh::BorshSchema for EthereumPublicKey {
    fn declaration() -> borsh::schema::Declaration {
        "EthereumPublicKey".into()
    }

    fn add_definitions_recursively(
        definitions: &mut std::collections::BTreeMap<
            borsh::schema::Declaration,
            borsh::schema::Definition,
        >,
    ) {
        <[u8; PUBLIC_KEY_LENGTH]>::add_definitions_recursively(definitions);
        borsh::schema::add_definition(
            Self::declaration(),
            borsh::schema::Definition::Struct {
                fields: borsh::schema::Fields::UnnamedFields(vec![
                    <[u8; PUBLIC_KEY_LENGTH]>::declaration(),
                ]),
            },
            definitions,
        );
    }
}

#[cfg(test)]
mod tests {
    use selendra_interface::crypto::{PrivateKey, PublicKey, Signature};

    use super::*;

    /// secp256k1 group order n, big-endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    /// `n - s` as big-endian bytes.
    fn negate_s(s: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut d = N[i] as i16 - s[i] as i16 - borrow;
            borrow = (d < 0) as i16;
            if d < 0 {
                d += 256;
            }
            out[i] = d as u8;
        }
        out
    }

    fn key(byte_hex: &str) -> EthereumPrivateKey {
        let b: [u8; 32] = hex::decode(byte_hex).unwrap().try_into().unwrap();
        EthereumPrivateKey::from_bytes(b).unwrap()
    }

    /// Well-known Ethereum vectors (private key -> address).
    #[test]
    fn ethereum_address_vectors() {
        let one = key("0000000000000000000000000000000000000000000000000000000000000001");
        assert_eq!(
            one.pub_key().ethereum_address().to_string(),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
        let web3 = key("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
        assert_eq!(
            web3.pub_key().ethereum_address().to_string(),
            "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"
        );
        assert_eq!(
            one.pub_key().credential_id(),
            one.pub_key().ethereum_address().as_credential_id()
        );
    }

    /// Every derivation of a key's Ethereum address is counted: the address itself, the key's
    /// credential id and its `Vm` account each derive it once.
    #[test]
    fn ethereum_address_derivations_are_counted() {
        let key = key("0000000000000000000000000000000000000000000000000000000000000001").pub_key();
        let (count, address) = count_ethereum_address_derivations(|| key.ethereum_address());
        assert_eq!(count, 1);
        let (count, id) = count_ethereum_address_derivations(|| key.credential_id());
        assert_eq!((count, id), (1, address.as_credential_id()));
        let (count, account) =
            count_ethereum_address_derivations(|| crate::MultiAddressEvm::from(&key));
        assert_eq!((count, account), (1, crate::MultiAddressEvm::Vm(address)));
        let (count, ()) = count_ethereum_address_derivations(|| {
            let _ = (key.credential_id(), key.ethereum_address());
        });
        assert_eq!(count, 2);
        let (count, ()) = count_ethereum_address_derivations(|| ());
        assert_eq!(count, 0);
    }

    #[test]
    fn sign_and_verify() {
        let sk = EthereumPrivateKey::generate();
        let pk = sk.pub_key();
        let sig = sk.sign(b"selendra");

        sig.verify(&pk, b"selendra").unwrap();
        assert!(sig.verify(&pk, b"other").is_err());
        assert!(
            sig.verify(&EthereumPrivateKey::generate().pub_key(), b"selendra")
                .is_err()
        );
    }

    /// The recoverable signing path recovers the signer, and its parity is the one recovery
    /// needs (the other parity gives another key).
    #[test]
    fn sign_prehash_recoverable_recovers_the_signer() {
        let key = key("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
        let prehash = [0x5a; 32];
        let (signature, y_odd) = key.sign_prehash_recoverable(&prehash).unwrap();
        assert_eq!(
            EthereumPublicKey::recover_from_prehash(&prehash, &signature, y_odd).unwrap(),
            key.pub_key()
        );
        assert_ne!(
            EthereumPublicKey::recover_from_prehash(&prehash, &signature, !y_odd).ok(),
            Some(key.pub_key())
        );
    }

    #[test]
    fn rejects_high_s() {
        let sk = EthereumPrivateKey::generate();
        let sig = sk.sign(b"msg").to_bytes();

        let mut high = sig;
        high[32..].copy_from_slice(&negate_s(&sig[32..]));

        // The flipped signature is mathematically valid ECDSA for the same message...
        let raw = k256::ecdsa::Signature::from_slice(&high).unwrap();
        assert_ne!(raw.normalize_s(), raw, "flipped s must be high");
        // k256 verification already rejects it. We additionally reject at decode time,
        // so a high-S signature can never be stored, and so a patched k256 (SP1) that
        // behaved differently could not change which signatures are valid.
        let vk = VerifyingKey::from_sec1_bytes(sk.pub_key().bytes()).unwrap();
        assert!(
            vk.verify_prehash(keccak256(b"msg").as_slice(), &raw)
                .is_err()
        );
        // ...but is not accepted by any of our entry points.
        assert!(EthereumSignature::from_bytes(high).is_err());
        assert!(EthereumSignature::try_from(high.as_slice()).is_err());
        assert!(borsh::from_slice::<EthereumSignature>(&high).is_err());
        assert!(
            serde_json::from_str::<EthereumSignature>(&format!("\"{}\"", HexString(high))).is_err()
        );
    }

    #[test]
    fn rejects_malformed_signatures() {
        // Start from a valid signature and break one scalar at a time, so each rejection comes
        // from that scalar's range check alone.
        let good: [u8; 64] = EthereumPrivateKey::generate()
            .sign(b"m")
            .as_ref()
            .try_into()
            .unwrap();
        assert!(EthereumSignature::from_bytes(good).is_ok());

        // The secp256k1 group order n.
        let n = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .unwrap();
        for bad_scalar in [[0u8; 32].as_slice(), &n, &[0xff; 32]] {
            let mut bad_r = good;
            bad_r[..32].copy_from_slice(bad_scalar);
            assert!(EthereumSignature::from_bytes(bad_r).is_err());

            let mut bad_s = good;
            bad_s[32..].copy_from_slice(bad_scalar);
            assert!(EthereumSignature::from_bytes(bad_s).is_err());
        }
    }

    #[test]
    fn public_key_is_normalized_to_compressed() {
        let sk = EthereumPrivateKey::generate();
        let pk = sk.pub_key();
        let uncompressed = VerifyingKey::from_sec1_bytes(pk.bytes())
            .unwrap()
            .to_sec1_point(false);

        let from_uncompressed = EthereumPublicKey::try_from(uncompressed.as_bytes()).unwrap();
        assert_eq!(from_uncompressed, pk);
        assert_eq!(from_uncompressed.as_ref(), pk.bytes());
        assert_eq!(borsh::to_vec(&from_uncompressed).unwrap(), pk.bytes());
        // Borsh only accepts the 33-byte compressed form.
        assert!(borsh::from_slice::<EthereumPublicKey>(uncompressed.as_bytes()).is_err());
        assert!(EthereumPublicKey::from_sec1_bytes(&[0; 33]).is_err());

        // Found by fuzzing: SEC1 "compact" (0x05 || x) is the same key under another tag.
        let mut compact = *pk.bytes();
        compact[0] = 0x05;
        assert!(EthereumPublicKey::from_sec1_bytes(&compact).is_err());
        assert!(borsh::from_slice::<EthereumPublicKey>(&compact).is_err());
        // Hybrid (0x06/0x07 || x || y) likewise.
        let mut hybrid = uncompressed.as_bytes().to_vec();
        for tag in [0x06, 0x07] {
            hybrid[0] = tag;
            assert!(EthereumPublicKey::from_sec1_bytes(&hybrid).is_err());
        }
    }

    #[test]
    fn encodings_roundtrip() {
        let sk = EthereumPrivateKey::generate();
        let pk = sk.pub_key();
        let sig = sk.sign(b"msg");

        assert_eq!(
            borsh::from_slice::<EthereumPublicKey>(&borsh::to_vec(&pk).unwrap()).unwrap(),
            pk
        );
        assert_eq!(borsh::to_vec(&sig).unwrap(), sig.as_ref());
        assert_eq!(
            borsh::from_slice::<EthereumSignature>(sig.as_ref()).unwrap(),
            sig
        );

        assert_eq!(sk.as_hex(), format!("0x{}", hex::encode(sk.as_ref())));
        assert_eq!(
            serde_json::to_string(&sk).unwrap(),
            format!("\"{}\"", sk.as_hex())
        );

        let json = serde_json::to_string(&(&pk, &sig, &sk)).unwrap();
        let (pk2, sig2, sk2): (EthereumPublicKey, EthereumSignature, EthereumPrivateKey) =
            serde_json::from_str(&json).unwrap();
        assert_eq!((pk2, sig2, sk2.as_hex()), (pk, sig, sk.as_hex()));

        let bin = postcard::to_allocvec(&(&pk, &sig, &sk)).unwrap();
        let (pk3, sig3, sk3): (EthereumPublicKey, EthereumSignature, EthereumPrivateKey) =
            postcard::from_bytes(&bin).unwrap();
        assert_eq!((pk3, sig3, sk3.as_hex()), (pk, sig, sk.as_hex()));

        assert_eq!(
            format!("0x{}", hex::encode(pk.bytes()))
                .parse::<EthereumPublicKey>()
                .unwrap(),
            pk
        );
        assert!(
            hex::encode(pk.bytes())
                .parse::<EthereumPublicKey>()
                .is_err()
        );
    }

    #[test]
    fn private_key_validation_and_redaction() {
        assert!(EthereumPrivateKey::from_bytes([0; 32]).is_err());
        assert!(EthereumPrivateKey::from_bytes(N).is_err());
        let sk = EthereumPrivateKey::generate();
        let debug = format!("{sk:?}");
        assert!(debug.contains("REDACTED") && !debug.contains(&hex::encode(sk.as_ref())));
    }

    /// The signing key and the signature of `prehash` with the parity of its nonce point.
    fn sign_recoverable(secret: [u8; 32], prehash: &[u8; 32]) -> (EthereumSignature, bool) {
        let signing = k256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap();
        let (sig, id) = signing.sign_prehash_recoverable(prehash);
        let sig = EthereumSignature::from_bytes(sig.to_bytes().into()).unwrap();
        (sig, id.is_y_odd())
    }

    #[test]
    fn recovery_of_key_one_is_the_generator() {
        let secret = {
            let mut s = [0u8; 32];
            s[31] = 1;
            s
        };
        let prehash = keccak256(b"recover me").0;
        let (sig, odd) = sign_recoverable(secret, &prehash);
        let recovered = EthereumPublicKey::recover_from_prehash(&prehash, &sig, odd).unwrap();
        // 02 79BE667E F9DCBBAC 55A06295 CE870B07 029BFCDB 2DCE28D9 59F2815B 16F81798
        assert_eq!(
            hex::encode(recovered.bytes()),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        assert_eq!(
            recovered.ethereum_address().to_string(),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
    }

    /// The signatures the native authenticator's vectors use (secp256k1 over `keccak256(msg)`)
    /// recover their keys, under one of the two parities.
    #[test]
    fn native_signatures_recover_their_keys() {
        for byte in [1u8, 2, 7] {
            let mut secret = [0u8; 32];
            secret[31] = byte;
            let sk = EthereumPrivateKey::from_bytes(secret).unwrap();
            let msg = b"selendra native vector";
            let sig = sk.sign(msg);
            let prehash = keccak256(msg).0;
            let recovered: Vec<_> = [false, true]
                .into_iter()
                .filter_map(|odd| EthereumPublicKey::recover_from_prehash(&prehash, &sig, odd).ok())
                .collect();
            assert!(recovered.contains(&sk.pub_key()), "key {byte}");
        }
    }

    /// The wrong parity recovers another key, or none, never the signer.
    #[test]
    fn wrong_parity_never_recovers_the_signer() {
        for byte in 1u8..=8 {
            let mut secret = [0u8; 32];
            secret[31] = byte;
            let prehash = keccak256([byte]).0;
            let (sig, odd) = sign_recoverable(secret, &prehash);
            let signer = EthereumPrivateKey::from_bytes(secret).unwrap().pub_key();
            assert_eq!(
                EthereumPublicKey::recover_from_prehash(&prehash, &sig, odd).unwrap(),
                signer
            );
            if let Ok(other) = EthereumPublicKey::recover_from_prehash(&prehash, &sig, !odd) {
                assert_ne!(other, signer);
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn sign_then_recover(secret in proptest::array::uniform32(0u8..), prehash in proptest::array::uniform32(0u8..)) {
            let Ok(sk) = EthereumPrivateKey::from_bytes(secret) else { return Ok(()); };
            let (sig, odd) = sign_recoverable(secret, &prehash);
            let recovered = EthereumPublicKey::recover_from_prehash(&prehash, &sig, odd).unwrap();
            proptest::prop_assert_eq!(recovered, sk.pub_key());
        }
    }

    /// `from_bytes` is the RLP authenticator's gate: high-S, zero or out-of-range `r` and `s`
    /// never reach recovery.
    #[test]
    fn signature_gate_for_recovery() {
        let (good, _) = sign_recoverable(
            {
                let mut s = [0u8; 32];
                s[31] = 1;
                s
            },
            &[9; 32],
        );
        let good = good.to_bytes();
        let mut high = good;
        high[32..].copy_from_slice(&negate_s(&good[32..]));
        assert!(EthereumSignature::from_bytes(high).is_err());
        let mut zero_r = good;
        zero_r[..32].fill(0);
        assert!(EthereumSignature::from_bytes(zero_r).is_err());
        let mut zero_s = good;
        zero_s[32..].fill(0);
        assert!(EthereumSignature::from_bytes(zero_s).is_err());
        let mut big_r = good;
        big_r[..32].copy_from_slice(&N);
        assert!(EthereumSignature::from_bytes(big_r).is_err());
    }
}
