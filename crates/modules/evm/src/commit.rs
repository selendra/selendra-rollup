//! Committing a transaction's effects: the balance changes through the bank, then the contracts'
//! records, code and storage.
//!
//! Adapted from upstream `sov-evm`'s `db/commit.rs`. Differences: every revm map is sorted
//! before it is iterated (D13: upstream committed in random order); balances go to the bank as
//! one checked set of changes (D5); an externally owned account never gets a record (D4);
//! self-destructed accounts, which EIP-6780 limits to accounts created in the same transaction,
//! are written nowhere and end with a zero balance (what they held, value received after the
//! self-destruct included, is burned); the caller's record never gets a nonce change; every
//! code is written once; and everything that can fail is checked before the first write.

use std::collections::{BTreeMap, BTreeSet};

use revm::primitives::{Address, U256};
use revm::state::Account;
use selendra_bank::{BalanceChange, BalanceDelta, GAS_TOKEN_ID, TokenHolder};
use selendra_modules_api::{AccountAddress, Amount, ChainInfo, Spec, StateAccessor};
use selendra_primitives::EthereumAddress;

use crate::{Code, Evm, EvmAccount, EvmError, EvmHash, KECCAK_EMPTY, StorageKey, Word};

/// What the transaction wrote for one account, worked out before anything is written.
pub(crate) struct AccountWrite {
    address: EthereumAddress,
    /// The record to write, if it changes.
    record: Option<EvmAccount>,
    /// Code to store under its hash (it is not stored yet).
    pub(crate) code: Option<(EvmHash, Code)>,
    /// Slots whose value changed, by slot: `None` deletes the entry.
    storage: Vec<(Word, Option<Word>)>,
}

impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
    /// Applies the effects of `accounts` (the final state of a transaction, **sorted by
    /// address**) given the balances the database had returned (`loaded`). `caller` is the
    /// transaction's sender: its nonce is the uniqueness module's (D4), so its record, if it has
    /// one, is never given revm's nonce bump.
    ///
    /// Everything that can fail is checked before the first write; the writes are the balance
    /// changes (one `apply_balance_changes`, which checks again before it writes), then, in
    /// address order, each touched account's record, code and storage.
    ///
    /// # Errors
    /// [`EvmError::Inconsistent`] (a changed account with no loaded balance),
    /// [`EvmError::BalanceTooLarge`], [`EvmError::InvalidCode`], [`EvmError::Bank`] and a failed
    /// state access.
    pub(crate) fn commit_effects(
        &mut self,
        caller: Address,
        accounts: &[(Address, Account)],
        loaded: &BTreeMap<Address, U256>,
        state: &mut impl StateAccessor,
    ) -> Result<(), EvmError> {
        let mut changes = Vec::new();
        let mut writes = Vec::new();
        let mut planned_code = BTreeSet::new();
        for (address, account) in accounts {
            if !account.is_touched() {
                continue;
            }
            let ethereum = EthereumAddress::from(*address);
            if let Some(delta) = balance_delta(address, account, loaded)? {
                changes.push(BalanceChange {
                    holder: TokenHolder::User(S::Address::from_ethereum_address(ethereum)),
                    delta,
                });
            }
            // EIP-6780: only an account created in this transaction self-destructs, and it was
            // never written: write nothing for it.
            if account.is_selfdestructed() {
                continue;
            }
            writes.push(self.plan_account(
                ethereum,
                account,
                *address == caller,
                &mut planned_code,
                state,
            )?);
        }

        self.bank
            .apply_balance_changes(&GAS_TOKEN_ID, &changes, state)
            .map_err(|error| EvmError::Bank {
                message: error.to_string(),
            })?;
        for write in writes {
            if let Some(record) = write.record {
                self.accounts
                    .set(&write.address, &record, state)
                    .map_err(EvmError::state)?;
            }
            if let Some((hash, code)) = write.code {
                self.code
                    .set(&hash, &code, state)
                    .map_err(EvmError::state)?;
            }
            for (slot, value) in write.storage {
                let key = StorageKey::new(write.address, slot);
                match value {
                    Some(value) => self.storage.set(&key, &value, state),
                    None => self.storage.delete(&key, state),
                }
                .map_err(EvmError::state)?;
            }
        }
        Ok(())
    }

    /// What to write for `account` (touched, not self-destructed): the record of a created
    /// contract or an existing contract whose nonce changed (never of an externally owned
    /// account: its nonce is the uniqueness module's, D4), the code of a created contract, and
    /// the storage slots that changed, by slot. `is_caller` accounts never get a nonce change;
    /// `planned_code` holds the hashes of the code already queued by this transaction's other
    /// accounts, so that equal code is written once.
    pub(crate) fn plan_account(
        &self,
        address: EthereumAddress,
        account: &Account,
        is_caller: bool,
        planned_code: &mut BTreeSet<EvmHash>,
        state: &mut impl StateAccessor,
    ) -> Result<AccountWrite, EvmError> {
        let mut write = AccountWrite {
            address,
            record: None,
            code: None,
            storage: Vec::new(),
        };
        if account.is_created() {
            let bytes = account
                .info
                .code
                .as_ref()
                .map(|code| code.original_byte_slice())
                .unwrap_or_default();
            let code_hash = if bytes.is_empty() {
                // A constructor that returned nothing: a record, no code.
                KECCAK_EMPTY
            } else {
                let code = Code::new(bytes.to_vec()).map_err(|_| EvmError::InvalidCode)?;
                let hash = code.code_hash();
                let stored = self
                    .code
                    .get(&hash, state)
                    .map_err(EvmError::state)?
                    .is_some();
                if !stored && planned_code.insert(hash) {
                    write.code = Some((hash, code));
                }
                hash
            };
            write.record = Some(EvmAccount {
                nonce: account.info.nonce,
                code_hash,
            });
        } else if let Some(record) = self
            .accounts
            .get(&address, state)
            .map_err(EvmError::state)?
        {
            // An existing contract whose nonce changed (it created a contract). Not the
            // caller's: revm bumped its nonce for the transaction, whose nonce is not stored.
            if !is_caller && record.nonce != account.info.nonce {
                write.record = Some(EvmAccount {
                    nonce: account.info.nonce,
                    code_hash: record.code_hash,
                });
            }
        }

        // revm's storage map iterates in random order: collect, then sort by slot.
        let mut slots: Vec<(U256, U256)> = account
            .changed_storage_slots()
            .map(|(slot, value)| (*slot, value.present_value()))
            .collect();
        slots.sort_by_key(|(slot, _)| *slot);
        write.storage = slots
            .into_iter()
            .map(|(slot, value)| {
                let value = (!value.is_zero()).then(|| Word::from(value));
                (Word::from(slot), value)
            })
            .collect();
        Ok(write)
    }
}

/// How `account`'s balance changed: its final balance less the balance the database returned
/// for it. `None` if it did not change.
///
/// A self-destructed account ends with a zero balance whatever revm's says: EIP-6780 deletes it
/// (Prague: the balance is burned), and revm 43 does not zero a balance received after the
/// `SELFDESTRUCT` (`transfer_loaded` ignores the flag).
fn balance_delta(
    address: &Address,
    account: &Account,
    loaded: &BTreeMap<Address, U256>,
) -> Result<Option<BalanceDelta>, EvmError> {
    let before = loaded.get(address).ok_or_else(|| EvmError::Inconsistent {
        reason: format!("the balance of {address} was never read"),
    })?;
    let before = u128::try_from(*before).map_err(|_| EvmError::BalanceTooLarge)?;
    let after = if account.is_selfdestructed() {
        0
    } else {
        u128::try_from(account.info.balance).map_err(|_| EvmError::BalanceTooLarge)?
    };
    let amount = |difference: u128| (difference != 0).then(|| Amount::new(difference));
    Ok(
        match (after.checked_sub(before), before.checked_sub(after)) {
            (Some(up), _) => amount(up).map(BalanceDelta::Credit),
            (None, Some(down)) => amount(down).map(BalanceDelta::Debit),
            (None, None) => None,
        },
    )
}
