//! [`CallMessage`]: the accounts module's calls, and what they do.

use borsh::{BorshDeserialize, BorshSerialize};
use selendra_interface::crypto::CredentialId;
use selendra_modules_api::{
    AccountAddress, ConsensusType, Context, Credential, EventEmitter, Spec, StateReader, TxState,
};
use selendra_state::User;
use serde::{Deserialize, Serialize};

use crate::{AccountOwnerKey, Accounts, AccountsError, Event};

/// The accounts module's calls. Tags are explicit and in upstream's order (pinned by a
/// known-answer test): `0` `InsertCredentialId`, `1` `AddCredentialToAddress`, `2`
/// `RemoveCredentialFromAddress`, `3` `RotateCredentialOnAddress`. Upstream's tag `4`
/// (`CreateSyntheticAddress`) is not ported: a later port takes it.
///
/// Every call first checks that `enable_custom_account_mappings` is set to `true`, then its own
/// conditions, then writes: a call that fails writes nothing. The sender is the address the
/// transaction runs as ([`Context::sender`]); a call changes the credentials of that address
/// only.
///
/// "May act as" (`known authorized`) means the pair's entry is `true`, or the pair has no entry
/// and is the caller's own canonical pair: the default address of the credential that signed,
/// with that credential's id. No other pair is known without an entry: a call never derives an
/// address from a credential id.
///
/// **Gas.** Deriving the caller's canonical pair happens only when the pair being checked has
/// no entry (calls `0`, `1` and `3`: the new credential's check), and for a secp256k1 caller it
/// costs `pubkey_decode.secp256k1` on top of the state access, charged before the derivation. A
/// call with an entry for the pair, an ed25519 or a multisig caller, or a removal (call `2`)
/// pays nothing extra. Out of gas fails the call.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    ConsensusType,
)]
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "S: Spec")
)]
#[serde(bound = "", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(bound = "S: Spec", rename = "AccountsCallMessage")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
#[cfg_attr(feature = "borsh-schema", derive(borsh::BorshSchema))]
pub enum CallMessage<S: Spec> {
    /// Lets `credential_id` act as the sender. Fails ([`AccountsError::AlreadyAuthorized`]) if it
    /// may already.
    InsertCredentialId(
        /// The credential to authorize.
        CredentialId,
    ) = 0,
    /// Lets `credential_id` act as `address`, which must be the sender
    /// ([`AccountsError::NotOwner`]). Fails if it may already.
    AddCredentialToAddress {
        /// The address whose credentials grow: the sender.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        address: <S as Spec>::Address,
        /// The credential to authorize.
        credential_id: CredentialId,
    } = 1,
    /// Revokes `credential_id` from `address`, which must be the sender. Fails
    /// ([`AccountsError::AlreadyRevoked`]) if it was revoked already. A pair with no entry is
    /// revoked too (an explicit `false` is written): an owner can revoke its original key while
    /// signing with another credential, as a multisig rotation does.
    ///
    /// There is no orphan guard: revoking the last credential succeeds and leaves the address
    /// unusable (upstream's behaviour).
    RemoveCredentialFromAddress {
        /// The address whose credentials shrink: the sender.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        address: <S as Spec>::Address,
        /// The credential to revoke.
        credential_id: CredentialId,
    } = 2,
    /// Revokes `old_credential_id` and authorizes `new_credential_id` on `address`, which must
    /// be the sender, in one call (and one event). Fails if the two are the same
    /// ([`AccountsError::SameCredential`]), if the old one was revoked already, or if the new
    /// one may act already; then nothing changes.
    RotateCredentialOnAddress {
        /// The address whose credentials change: the sender.
        #[cfg_attr(
            feature = "borsh-schema",
            borsh(schema(params = "S => <S as Spec>::Address"))
        )]
        address: <S as Spec>::Address,
        /// The credential to revoke.
        old_credential_id: CredentialId,
        /// The credential to authorize.
        new_credential_id: CredentialId,
    } = 3,
}

impl<S: Spec> Accounts<S> {
    pub(crate) fn insert_credential_id(
        &mut self,
        credential_id: CredentialId,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), AccountsError> {
        self.ensure_enabled(state)?;
        let address = *context.sender();
        self.ensure_not_known_authorized(
            &address,
            &credential_id,
            context.sender_credential(),
            state,
        )?;
        self.write_entry(&address, &credential_id, true, state)?;
        self.emit_event(
            state,
            Event::CredentialAdded {
                address,
                credential_id,
            },
        )
        .map_err(AccountsError::state)
    }

    pub(crate) fn add_credential_to_address(
        &mut self,
        address: S::Address,
        credential_id: CredentialId,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), AccountsError> {
        self.ensure_enabled(state)?;
        ensure_owner(&address, context)?;
        self.ensure_not_known_authorized(
            &address,
            &credential_id,
            context.sender_credential(),
            state,
        )?;
        self.write_entry(&address, &credential_id, true, state)?;
        self.emit_event(
            state,
            Event::CredentialAdded {
                address,
                credential_id,
            },
        )
        .map_err(AccountsError::state)
    }

    pub(crate) fn remove_credential_from_address(
        &mut self,
        address: S::Address,
        credential_id: CredentialId,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), AccountsError> {
        self.ensure_enabled(state)?;
        ensure_owner(&address, context)?;
        self.ensure_not_revoked(&address, &credential_id, state)?;
        // An explicit `false`, not a deleted entry: the default path stays closed.
        self.write_entry(&address, &credential_id, false, state)?;
        self.emit_event(
            state,
            Event::CredentialRemoved {
                address,
                credential_id,
            },
        )
        .map_err(AccountsError::state)
    }

    pub(crate) fn rotate_credential_on_address(
        &mut self,
        address: S::Address,
        old_credential_id: CredentialId,
        new_credential_id: CredentialId,
        context: &Context<S>,
        state: &mut impl TxState<S>,
    ) -> Result<(), AccountsError> {
        self.ensure_enabled(state)?;
        ensure_owner(&address, context)?;
        if old_credential_id == new_credential_id {
            return Err(AccountsError::SameCredential {
                credential_id: old_credential_id.to_string(),
            });
        }
        self.ensure_not_revoked(&address, &old_credential_id, state)?;
        self.ensure_not_known_authorized(
            &address,
            &new_credential_id,
            context.sender_credential(),
            state,
        )?;
        // Both checks passed: the two writes and the event follow, and the call fails only if
        // a state access does (which reverts them all).
        self.write_entry(&address, &old_credential_id, false, state)?;
        self.write_entry(&address, &new_credential_id, true, state)?;
        self.emit_event(
            state,
            Event::CredentialRotated {
                address,
                old_credential_id,
                new_credential_id,
            },
        )
        .map_err(AccountsError::state)
    }

    /// The flag check every call starts with.
    fn ensure_enabled(&self, state: &mut impl StateReader<User>) -> Result<(), AccountsError> {
        if self.mappings_enabled(state)? {
            Ok(())
        } else {
            Err(AccountsError::CustomMappingsDisabled)
        }
    }

    /// Whether `credential_id` may act as `address` for the lifecycle calls: its entry is
    /// `true`, or it has none and the pair is the caller's own canonical pair (the default
    /// address of `caller`'s credential and its id, derived once, and charged for first: see
    /// [`charge_canonical_derivation`]).
    fn is_known_authorized(
        &self,
        address: &S::Address,
        credential_id: &CredentialId,
        caller: &Credential,
        state: &mut impl TxState<S>,
    ) -> Result<bool, AccountsError> {
        match self.entry(address, credential_id, state)? {
            Some(authorized) => Ok(authorized),
            None => {
                charge_canonical_derivation::<S>(caller, state)?;
                let (own_address, own_id) = S::Address::default_and_credential_id(caller);
                Ok(*address == own_address && *credential_id == own_id)
            }
        }
    }

    fn ensure_not_known_authorized(
        &self,
        address: &S::Address,
        credential_id: &CredentialId,
        caller: &Credential,
        state: &mut impl TxState<S>,
    ) -> Result<(), AccountsError> {
        if self.is_known_authorized(address, credential_id, caller, state)? {
            return Err(AccountsError::already_authorized(address, credential_id));
        }
        Ok(())
    }

    /// Whether the pair has an explicit `false` entry.
    fn ensure_not_revoked(
        &self,
        address: &S::Address,
        credential_id: &CredentialId,
        state: &mut impl StateReader<User>,
    ) -> Result<(), AccountsError> {
        if self.entry(address, credential_id, state)? == Some(false) {
            return Err(AccountsError::already_revoked(address, credential_id));
        }
        Ok(())
    }

    /// The only writer of `account_owners` besides genesis.
    pub(crate) fn write_entry(
        &mut self,
        address: &S::Address,
        credential_id: &CredentialId,
        authorized: bool,
        state: &mut impl TxState<S>,
    ) -> Result<(), AccountsError> {
        self.account_owners
            .set(
                &AccountOwnerKey::new(*address, *credential_id),
                &authorized,
                state,
            )
            .map_err(AccountsError::state)
    }
}

/// Charges the work of deriving the caller's own canonical pair, before it runs: for a
/// secp256k1 caller `pubkey_decode.secp256k1` (a point decompression and a keccak256 of 64
/// bytes, which that cost is documented to cover); for ed25519 and multisig nothing (the id and
/// the default address are byte copies). `Credential` is `#[non_exhaustive]`: a kind added later
/// falls into the wildcard arm and is free until its arm says otherwise, so the arm must be
/// revisited with the kind.
///
/// # Errors
/// Out of gas: the call fails and writes nothing.
// The ed25519 and multisig arms are kept apart from the wildcard on purpose: they are decisions,
// the wildcard is only what the `#[non_exhaustive]` enum requires.
#[allow(clippy::match_same_arms)]
fn charge_canonical_derivation<S: Spec>(
    caller: &Credential,
    state: &mut impl TxState<S>,
) -> Result<(), AccountsError> {
    match caller {
        Credential::Secp256k1(_) => state
            .charge_gas(S::GAS_SCHEDULE.pubkey_decode.secp256k1)
            .map_err(AccountsError::state),
        Credential::Ed25519(_) | Credential::Multisig(_) => Ok(()),
        _ => Ok(()),
    }
}

/// The sender must be `address`.
fn ensure_owner<S: Spec>(address: &S::Address, context: &Context<S>) -> Result<(), AccountsError> {
    if context.sender() != address {
        return Err(AccountsError::not_owner(context.sender(), address));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use selendra_modules_api::test_utils::{
        CallResult, DISTINCT_GAS_SCHEDULE, DistinctCostSpec, TestRunner, TestSpec, context_with,
    };
    use selendra_modules_api::{
        DispatchCall, ErrorDetail, GasArray, GasMeter, Genesis, Hooks, MessageCodec, WorkingSet,
    };
    use selendra_state::metered::{PhaseOutcome, RevertReason};

    use super::*;
    use crate::{AccountEntry, AccountsConfig};

    type S = TestSpec;

    #[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
    struct Rt<S: Spec> {
        accounts: Accounts<S>,
    }

    fn call(
        runner: &mut TestRunner<S, Rt<S>>,
        sender: <S as Spec>::Address,
        message: CallMessage<S>,
    ) -> CallResult<S> {
        let context = context_with(
            sender,
            Credential::Multisig(CredentialId::from_bytes([7; 32])),
            sender,
        );
        runner.call_module::<Accounts<S>>(message, &context)
    }

    #[derive(Clone, Default, DispatchCall, MessageCodec, Genesis, Hooks)]
    struct DistinctRt<S: Spec> {
        accounts: Accounts<S>,
    }

    /// The gas the canonical-pair charge takes, per credential kind, on a spec whose costs are
    /// all distinct: exactly `pubkey_decode.secp256k1` for a secp256k1 credential (not
    /// `ed25519`'s), nothing for ed25519 and multisig. Fails if the charge is removed or reads
    /// another cost.
    #[test]
    fn canonical_derivation_charge_by_credential_kind() {
        type D = DistinctCostSpec;
        let config = DistinctRtGenesisConfig {
            accounts: AccountsConfig {
                accounts: vec![],
                enable_custom_account_mappings: true,
            },
        };
        let mut runner =
            TestRunner::<D, DistinctRt<D>>::new(DistinctRt::default(), &config).unwrap();
        let secp: selendra_primitives::crypto::EthereumPublicKey =
            "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .parse()
                .unwrap();
        let ed: selendra_primitives::crypto::Ed25519PublicKey =
            "0x8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
                .parse()
                .unwrap();
        let cases = [
            (
                Credential::Secp256k1(secp),
                DISTINCT_GAS_SCHEDULE.pubkey_decode.secp256k1,
            ),
            (Credential::Ed25519(ed), <D as Spec>::Gas::ZEROED),
            (
                Credential::Multisig(CredentialId::from_bytes([9; 32])),
                <D as Spec>::Gas::ZEROED,
            ),
        ];
        for (credential, expected) in cases {
            let used = runner.query(|_, state| {
                let before = state.remaining_gas();
                charge_canonical_derivation::<D>(&credential, state).unwrap();
                let after = state.remaining_gas();
                before.checked_sub(after).unwrap()
            });
            assert_eq!(used, expected, "{credential:?}");
        }
        assert_ne!(
            DISTINCT_GAS_SCHEDULE.pubkey_decode.secp256k1,
            DISTINCT_GAS_SCHEDULE.pubkey_decode.ed25519
        );
    }

    /// A missing flag is an error and not a panic (P6-08: upstream `expect`ed it): with the flag
    /// deleted, every call reverts with `MappingsFlagUnset` and writes nothing, and the flag's
    /// reader says so; admission does not read the flag.
    #[test]
    fn missing_flag_is_an_error() {
        let sender = selendra_modules_api::test_utils::standard_address::<S>(1);
        let id = CredentialId::from_bytes([3; 32]);
        let config = RtGenesisConfig {
            accounts: AccountsConfig {
                accounts: vec![AccountEntry {
                    address: sender,
                    credential_id: id,
                }],
                enable_custom_account_mappings: true,
            },
        };
        let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
        runner
            .transact(|rt, state| {
                rt.accounts
                    .enable_custom_account_mappings
                    .delete(state)
                    .map_err(AccountsError::state)
            })
            .unwrap();
        assert_eq!(
            runner.query(|rt, state| rt.accounts.mappings_enabled(state)),
            Err(AccountsError::MappingsFlagUnset)
        );
        let other = CredentialId::from_bytes([4; 32]);
        for message in [
            CallMessage::InsertCredentialId(other),
            CallMessage::AddCredentialToAddress {
                address: sender,
                credential_id: other,
            },
            CallMessage::RemoveCredentialFromAddress {
                address: sender,
                credential_id: id,
            },
            CallMessage::RotateCredentialOnAddress {
                address: sender,
                old_credential_id: id,
                new_credential_id: other,
            },
        ] {
            let result = call(&mut runner, sender, message);
            let PhaseOutcome::Reverted(RevertReason::Module(error)) = &result.outcome else {
                panic!("{:?}", result.outcome)
            };
            assert_eq!(
                error.error_detail().unwrap(),
                AccountsError::MappingsFlagUnset.error_detail().unwrap()
            );
        }
        let entries = runner.query(|rt, state| {
            (
                rt.accounts.entry(&sender, &id, state),
                rt.accounts.entry(&sender, &other, state),
            )
        });
        assert_eq!(entries, (Ok(Some(true)), Ok(None)));
    }

    /// Review finding (check-before-write ordering): runs each call directly on the working set
    /// of `TestRunner::query`, where a failed call's writes would still be visible (the runner
    /// reverts them only afterwards), and reads `account_owners` in that same working set after
    /// every `Err`: nothing may have changed. Covers each call's last failing check (rotate's
    /// new-credential check and `SameCredential`, `AlreadyRevoked`, `AlreadyAuthorized`) and the
    /// disabled flag. Fails if a call writes before its last check (e.g. rotate's `old = false`
    /// above the new-credential check). The integration tests (`tests/calls.rs`) only see the
    /// outcome after the revert.
    #[test]
    fn failed_calls_write_nothing_before_failing() {
        let sender = selendra_modules_api::test_utils::standard_address::<S>(1);
        let id = |byte: u8| CredentialId::from_bytes([byte; 32]);
        let (live, other_live, revoked, fresh) = (id(10), id(11), id(13), id(12));
        let config = RtGenesisConfig {
            accounts: AccountsConfig {
                accounts: vec![
                    AccountEntry {
                        address: sender,
                        credential_id: live,
                    },
                    AccountEntry {
                        address: sender,
                        credential_id: other_live,
                    },
                ],
                enable_custom_account_mappings: true,
            },
        };
        let mut runner = TestRunner::<S, Rt<S>>::new(Rt::default(), &config).unwrap();
        runner
            .transact(|rt, state| rt.accounts.write_entry(&sender, &revoked, false, state))
            .unwrap();
        let context = context_with(
            sender,
            Credential::Multisig(CredentialId::from_bytes([7; 32])),
            sender,
        );
        let ids = [live, other_live, revoked, fresh];
        let snapshot = |rt: &Accounts<S>, state: &mut WorkingSet<S>| {
            ids.map(|id| rt.entry(&sender, &id, state).unwrap())
        };
        let expected = [Some(true), Some(true), Some(false), None];

        let already_authorized = |id: &CredentialId| AccountsError::already_authorized(&sender, id);
        let already_revoked = |id: &CredentialId| AccountsError::already_revoked(&sender, id);
        runner.query(|rt, state| {
            let accounts = &mut rt.accounts;
            assert_eq!(snapshot(accounts, state), expected);

            // Rotate: the new credential may act already (its last check), with the old one
            // still `Some(true)` in this very working set.
            let result =
                accounts.rotate_credential_on_address(sender, live, other_live, &context, state);
            assert_eq!(result, Err(already_authorized(&other_live)));
            assert_eq!(snapshot(accounts, state), expected);
            // Rotate: the same credential twice.
            let result = accounts.rotate_credential_on_address(sender, live, live, &context, state);
            assert_eq!(
                result,
                Err(AccountsError::SameCredential {
                    credential_id: live.to_string()
                })
            );
            assert_eq!(snapshot(accounts, state), expected);
            // Rotate: the old one was revoked.
            let result =
                accounts.rotate_credential_on_address(sender, revoked, fresh, &context, state);
            assert_eq!(result, Err(already_revoked(&revoked)));
            assert_eq!(snapshot(accounts, state), expected);
            // Remove: already revoked.
            let result = accounts.remove_credential_from_address(sender, revoked, &context, state);
            assert_eq!(result, Err(already_revoked(&revoked)));
            assert_eq!(snapshot(accounts, state), expected);
            // Insert and add: already authorized.
            let result = accounts.insert_credential_id(live, &context, state);
            assert_eq!(result, Err(already_authorized(&live)));
            assert_eq!(snapshot(accounts, state), expected);
            let result = accounts.add_credential_to_address(sender, live, &context, state);
            assert_eq!(result, Err(already_authorized(&live)));
            assert_eq!(snapshot(accounts, state), expected);
        });

        // Every call with the flag off.
        runner
            .transact(|rt, state| {
                rt.accounts
                    .enable_custom_account_mappings
                    .set(&false, state)
                    .map_err(AccountsError::state)
            })
            .unwrap();
        runner.query(|rt, state| {
            let accounts = &mut rt.accounts;
            let disabled = Err(AccountsError::CustomMappingsDisabled);
            assert_eq!(
                accounts.insert_credential_id(fresh, &context, state),
                disabled
            );
            assert_eq!(snapshot(accounts, state), expected);
            assert_eq!(
                accounts.add_credential_to_address(sender, fresh, &context, state),
                disabled
            );
            assert_eq!(snapshot(accounts, state), expected);
            assert_eq!(
                accounts.remove_credential_from_address(sender, live, &context, state),
                disabled
            );
            assert_eq!(snapshot(accounts, state), expected);
            assert_eq!(
                accounts.rotate_credential_on_address(sender, live, fresh, &context, state),
                disabled
            );
            assert_eq!(snapshot(accounts, state), expected);
        });
    }
}
