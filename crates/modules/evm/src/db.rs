//! [`EvmDb`]: revm's view of Selendra's state during one transaction.
//!
//! Adapted from upstream `sov-evm`'s `db/mod.rs` (what it returned, not how): SEL balances are
//! the bank's (D5), EOAs have no record and their nonce is the transaction's uniqueness nonce
//! (D4), code is stored by hash, and a missing piece of state is an error, not an empty value.
//! Everything is read through the accessor the caller gives, which for an `Execute` call is the
//! uncharged one (priced by EVM gas, D1-B).

use std::collections::BTreeMap;
use std::fmt::Display;

use revm::database_interface::{DBErrorMarker, Database};
use revm::primitives::{Address, B256, U256};
use revm::state::{AccountInfo, Bytecode};
use selendra_bank::{GAS_TOKEN_ID, TokenHolder};
use selendra_modules_api::{AccountAddress, Amount, ChainInfo, Spec, TokenId};
use selendra_primitives::EthereumAddress;
use selendra_state::{StateReader, User};

use crate::precompiles::BankReader;
use crate::{Evm, EvmHash, KECCAK_EMPTY, Word};

/// Why revm could not read the state.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EvmDbError {
    /// A state access failed (out of gas, a poisoned phase, corrupt bytes).
    #[error("state access failed: {message}")]
    State {
        /// The access error.
        message: String,
    },
    /// An account's code hash has no code stored: corrupt state (upstream returned empty code).
    #[error("no code stored for hash {hash}: the state is corrupt")]
    CodeMissing {
        /// The code hash.
        hash: EvmHash,
    },
}

impl EvmDbError {
    fn state(error: impl Display) -> Self {
        Self::State {
            message: error.to_string(),
        }
    }
}

impl DBErrorMarker for EvmDbError {}

/// revm's `Database` over the EVM module's state and the bank, for one transaction.
///
/// It remembers **every balance it returned** (zero for an account that does not exist), which
/// the commit compares with the balances the transaction ended with.
pub(crate) struct EvmDb<'a, S: Spec, C: ChainInfo<S>, A> {
    evm: &'a Evm<S, C>,
    state: &'a mut A,
    caller: Address,
    caller_nonce: u64,
    loaded: BTreeMap<Address, U256>,
}

impl<'a, S: Spec, C: ChainInfo<S>, A: StateReader<User>> EvmDb<'a, S, C, A> {
    /// A database over `evm` and `state` for a transaction from `caller`, whose nonce (for revm)
    /// is `caller_nonce`.
    pub(crate) fn new(
        evm: &'a Evm<S, C>,
        state: &'a mut A,
        caller: Address,
        caller_nonce: u64,
    ) -> Self {
        Self {
            evm,
            state,
            caller,
            caller_nonce,
            loaded: BTreeMap::new(),
        }
    }

    /// The balances returned so far, by address.
    pub(crate) fn take_loaded(&mut self) -> BTreeMap<Address, U256> {
        std::mem::take(&mut self.loaded)
    }
}

impl<S: Spec, C: ChainInfo<S>, A: StateReader<User>> Database for EvmDb<'_, S, C, A> {
    type Error = EvmDbError;

    /// The account at `address`, or `None` if it does not exist: it has no record, no SEL and is
    /// not the caller (Ethereum's non-existent account; upstream always returned `Some`).
    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        let ethereum = EthereumAddress::from(address);
        let holder = TokenHolder::User(S::Address::from_ethereum_address(ethereum));
        let balance = self
            .evm
            .bank
            .balance_of(holder, &GAS_TOKEN_ID, &mut *self.state)
            .map_err(EvmDbError::state)?;
        let record = self
            .evm
            .accounts
            .get(&ethereum, &mut *self.state)
            .map_err(EvmDbError::state)?;
        let is_caller = address == self.caller;
        let balance = U256::from(balance.get());
        self.loaded.insert(address, balance);
        if record.is_none() && balance.is_zero() && !is_caller {
            return Ok(None);
        }
        // The caller's nonce is the transaction's (D4), even if it has a record (a contract
        // reached through an address override): the record's nonce is the contract's own.
        let nonce = if is_caller {
            self.caller_nonce
        } else {
            record.map_or(0, |record| record.nonce)
        };
        let code_hash = record.map_or(KECCAK_EMPTY, |record| record.code_hash);
        Ok(Some(
            AccountInfo::default()
                .with_balance(balance)
                .with_nonce(nonce)
                .with_code_hash(B256::from(code_hash)),
        ))
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        let hash = EvmHash::from(code_hash);
        if hash == KECCAK_EMPTY {
            return Ok(Bytecode::default());
        }
        let code = self
            .evm
            .code
            .get(&hash, &mut *self.state)
            .map_err(EvmDbError::state)?;
        code.map(|code| code.to_revm())
            .ok_or(EvmDbError::CodeMissing { hash })
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        let key = crate::StorageKey::new(EthereumAddress::from(address), Word::from(index));
        let value = self
            .evm
            .storage
            .get(&key, &mut *self.state)
            .map_err(EvmDbError::state)?;
        Ok(value.map_or(U256::ZERO, Into::into))
    }

    /// The hash of block `number`, or zero if none is kept (Ethereum's value for an unknown
    /// block; revm only asks for the 256 blocks before the current one).
    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        let hash = self
            .evm
            .block_hashes
            .get(&number, &mut *self.state)
            .map_err(EvmDbError::state)?;
        Ok(hash.map_or(B256::ZERO, B256::from))
    }
}

impl<S: Spec, C: ChainInfo<S>, A: StateReader<User>> BankReader for EvmDb<'_, S, C, A> {
    /// The bank's balance of `account` in `token`, through the transaction's accessor (the
    /// uncharged one for an `Execute` or an `Rlp` call): one read, zero if there is none. It does
    /// not touch `loaded`: only SEL balances move in the journal (D5), and the precompile refuses
    /// SEL.
    fn token_balance(&mut self, account: Address, token: &TokenId) -> Result<Amount, Self::Error> {
        let holder = TokenHolder::User(S::Address::from_ethereum_address(EthereumAddress::from(
            account,
        )));
        self.evm
            .bank
            .balance_of(holder, token, &mut *self.state)
            .map_err(EvmDbError::state)
    }
}
