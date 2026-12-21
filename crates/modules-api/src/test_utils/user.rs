//! [`TestUser`]: a key that signs native transactions, and the account it owns.

use selendra_interface::crypto::PrivateKey;
use selendra_interface::stf::FullyBakedTx;
use selendra_primitives::crypto::EvmCryptoSpec;

use crate::authenticator::{
    AuthenticatorInput, Eip712Signature, Eip712Transaction, EncodeTransactionError, eip712_digest,
};
use crate::transaction::{
    RuntimeCommitment, SchemaHash, Transaction, TransactionCallable, TransactionError,
    TxCryptoSpec, UniquenessData, UnsignedTransaction,
};
use crate::{AccountAddress, Credential, Spec, TxDetails};

/// A user of a test: a private key of the scheme `C` (ed25519 or secp256k1), the credential and
/// the account it owns, and its transactions, signed and wrapped in their envelope. Node only
/// (`native`: private keys).
///
/// Its address is the one the authenticator gives its transactions
/// ([`AccountAddress::default_for`] of its credential): an EVM key's is its `0x…` account
/// (`Vm`), never a `sel1…` one (upstream's test users took `credential_id.into()`; P5-08).
#[derive(Debug, Clone)]
pub struct TestUser<C: TxCryptoSpec> {
    private_key: C::PrivateKey,
}

impl<C: TxCryptoSpec> TestUser<C> {
    /// The user of `private_key`.
    pub const fn new(private_key: C::PrivateKey) -> Self {
        Self { private_key }
    }

    /// The private key.
    pub const fn private_key(&self) -> &C::PrivateKey {
        &self.private_key
    }

    /// The public key.
    pub fn pub_key(&self) -> C::PublicKey {
        self.private_key.pub_key()
    }

    /// The credential its transactions are authenticated with.
    pub fn credential(&self) -> Credential {
        C::credential(&self.pub_key())
    }

    /// The account it owns on a spec `S`, the sender of its transactions when they have no
    /// address override.
    pub fn address<S: Spec>(&self) -> S::Address {
        S::Address::default_for(&self.credential())
    }

    /// `unsigned` signed by the user (a V0 transaction) on `chain_id`, for the runtime version
    /// it names with `schema_hash`.
    ///
    /// # Errors
    /// The payload does not encode.
    pub fn sign<R: TransactionCallable, S: Spec>(
        &self,
        unsigned: UnsignedTransaction<R, S>,
        chain_id: u64,
        schema_hash: &SchemaHash,
    ) -> Result<Transaction<R, S, C>, TransactionError> {
        unsigned.sign::<C>(&self.private_key, chain_id, schema_hash)
    }

    /// `tx` in its envelope (the tag of its scheme), as the authenticator receives it.
    ///
    /// # Errors
    /// The transaction is too large for an envelope.
    pub fn bake<R: TransactionCallable, S: Spec>(
        tx: &Transaction<R, S, C>,
    ) -> Result<FullyBakedTx, EncodeTransactionError> {
        Ok(AuthenticatorInput::from_transaction(tx)?.to_fully_baked_tx())
    }
}

impl TestUser<EvmCryptoSpec> {
    /// The signature `eth_signTypedData_v4` returns for `digest`: the key's deterministic
    /// (RFC 6979) low-S signature, `r ‖ s ‖ v` with `v` 27 or 28.
    ///
    /// # Errors
    /// The signing failed (it does not, for a valid key).
    pub fn sign_eip712_digest(&self, digest: &[u8; 32]) -> anyhow::Result<Eip712Signature> {
        let (signature, y_odd) = self.private_key.sign_prehash_recoverable(digest)?;
        let mut bytes = [0u8; 65];
        let (rs, v) = bytes.split_at_mut(64);
        rs.copy_from_slice(&signature.to_bytes());
        v.copy_from_slice(&[if y_odd { 28 } else { 27 }]);
        Ok(Eip712Signature::new(bytes))
    }

    /// An EIP-712 transaction of `call`, `uniqueness` and `details`, signed by the user on
    /// `chain_id`, for the runtime version `details` names with `schema_hash`.
    ///
    /// # Errors
    /// The call does not encode, or the signing failed.
    pub fn sign_eip712<R: TransactionCallable, S: Spec>(
        &self,
        call: R::Call,
        uniqueness: UniquenessData,
        details: TxDetails<S>,
        chain_id: u64,
        schema_hash: &SchemaHash,
    ) -> anyhow::Result<Eip712Transaction<R, S>> {
        let commitment = RuntimeCommitment::new(chain_id, details.runtime_version, schema_hash);
        let call_bytes = borsh::to_vec(&call)?;
        let digest = eip712_digest(&call_bytes, &uniqueness, &details, chain_id, &commitment);
        Ok(Eip712Transaction {
            signature: self.sign_eip712_digest(&digest)?,
            runtime_call: call,
            uniqueness,
            details,
        })
    }

    /// `tx` in its envelope (tag `2`), as the authenticator receives it.
    ///
    /// # Errors
    /// The transaction is too large for an envelope.
    pub fn bake_eip712<R: TransactionCallable, S: Spec>(
        tx: &Eip712Transaction<R, S>,
    ) -> Result<FullyBakedTx, EncodeTransactionError> {
        Ok(tx.to_envelope()?.to_fully_baked_tx())
    }
}
