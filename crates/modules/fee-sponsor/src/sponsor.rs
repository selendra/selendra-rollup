//! What the gas enforcer calls: [`FeeSponsor::reserve`] before a sponsored transaction, and
//! [`FeeSponsor::refund`] after it.

use selendra_bank::{Coins, GAS_TOKEN_ID, TokenHolder};
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{
    Amount, CallTarget, Gas, GasArray, Spec, SponsorshipId, StateAccessor, TxDetails,
};

use crate::{FeeSponsor, FeeSponsorError, PayeeRule, Sponsorship, SponsorshipAccountKey, Usage};

/// A sponsored transaction, as the enforcer presents it to [`FeeSponsor::reserve`].
#[derive(Debug)]
pub struct SponsoredTx<'a, S: Spec> {
    /// The sponsorship the transaction names (`details.fee_sponsorship`).
    pub sponsorship: SponsorshipId,
    /// The resolved sender (`context.sender()`, an address override included).
    pub sender: &'a S::Address,
    /// What the transaction calls.
    pub target: CallTarget,
    /// The transaction's fee and gas details.
    pub details: &'a TxDetails<S>,
    /// The gas price the transaction is reserved at.
    pub gas_price: &'a <S::Gas as Gas>::Price,
    /// The current rollup height.
    pub height: RollupHeight,
}

/// Whether a period that started at `period_start` and lasts `period_heights` is over at
/// `height`: `height >= period_start + period_heights`. A sum that overflows is not over.
fn period_over(period_start: RollupHeight, period_heights: u64, height: RollupHeight) -> bool {
    period_start
        .checked_add(period_heights)
        .is_some_and(|end| height >= end)
}

impl<S: Spec> FeeSponsor<S> {
    /// Reserves the fees of a sponsored transaction. Called by the fee enforcer only: no
    /// transaction reaches it. It takes `details.max_fee` from the
    /// sponsorship's budget, counts it in the account's usage, and moves the tokens from the
    /// module's account to the bank's (`reserve_from`, to be released by `settle`).
    ///
    /// Checks, in order, before any write:
    /// 1. the sponsorship exists, is not closed, not paused (`paused`) and `height <
    ///    expires_at` (`expired`);
    /// 2. `details.fee_token` is the sponsorship's token (`token_mismatch`; `None` is SEL);
    /// 3. the policy, each inclusive: `max_fee` (`max_fee_above_policy`), the tip
    ///    (`tip_above_cap`), the gas price per dimension (`gas_price_above_policy`), and the gas
    ///    limit (`gas_limit_required` when the transaction declares none,
    ///    `gas_limit_above_policy`);
    /// 4. the target is listed (`target_not_allowed`), then, for `Listed` payees, the sender
    ///    (`not_a_payee`), each one a read by key;
    /// 5. the account limits, if set: a period that is over (`height >= period_start +
    ///    period_heights`) starts again at `height`; then `txs + 1 <= max_txs`
    ///    (`tx_limit_reached`) and `fees + max_fee <= max_fee` of the limits
    ///    (`account_fee_limit_reached`);
    /// 6. `budget >= max_fee` (`budget_exhausted`).
    ///
    /// A refused reservation changes nothing, and a refused transaction counts nowhere. No
    /// event is emitted.
    ///
    /// # Errors
    /// One of the above, a bank error, or a failed state access.
    pub fn reserve(
        &mut self,
        tx: &SponsoredTx<'_, S>,
        state: &mut impl StateAccessor,
    ) -> Result<(), FeeSponsorError> {
        let id = tx.sponsorship;
        let max_fee = tx.details.max_fee;
        let sponsorship = self
            .sponsorship(&id, state)?
            .ok_or(FeeSponsorError::UnknownSponsorship { sponsorship_id: id })?;
        if sponsorship.closed {
            return Err(FeeSponsorError::Closed { sponsorship_id: id });
        }
        if sponsorship.paused {
            return Err(FeeSponsorError::Paused { sponsorship_id: id });
        }
        if let Some(expires_at) = sponsorship.terms.expires_at
            && tx.height >= expires_at
        {
            return Err(FeeSponsorError::Expired {
                sponsorship_id: id,
                expires_at,
                height: tx.height,
            });
        }
        if tx.details.fee_token != sponsorship.token {
            return Err(FeeSponsorError::TokenMismatch {
                expected: sponsorship.token,
                actual: tx.details.fee_token,
            });
        }
        Self::check_policy(&sponsorship, tx)?;
        if !self.is_target(&id, tx.target, state)? {
            return Err(FeeSponsorError::TargetNotAllowed);
        }
        if sponsorship.terms.payees == PayeeRule::Listed && !self.is_payee(&id, tx.sender, state)? {
            return Err(FeeSponsorError::NotAPayee {
                account: tx.sender.to_string(),
            });
        }
        let usage = match sponsorship.terms.account_limits {
            Some(limits) => {
                let current = self.usage(&id, tx.sender, state)?.filter(|usage| {
                    !period_over(usage.period_start, limits.period_heights, tx.height)
                });
                let (period_start, txs, fees) = current
                    .map_or((tx.height, 0, Amount::ZERO), |usage| {
                        (usage.period_start, usage.txs, usage.fees)
                    });
                let txs = txs
                    .checked_add(1)
                    .filter(|txs| *txs <= limits.max_txs)
                    .ok_or(FeeSponsorError::TxLimitReached {
                        max_txs: limits.max_txs,
                    })?;
                let fees = fees
                    .checked_add(max_fee)
                    .filter(|fees| *fees <= limits.max_fee)
                    .ok_or(FeeSponsorError::AccountFeeLimitReached {
                        limit: limits.max_fee,
                    })?;
                Some(Usage {
                    period_start,
                    txs,
                    fees,
                })
            }
            None => None,
        };
        let budget = self
            .budget(&id, state)?
            .ok_or(FeeSponsorError::BudgetMissing { sponsorship_id: id })?;
        let new_budget = budget
            .checked_sub(max_fee)
            .ok_or(FeeSponsorError::BudgetExhausted { budget, max_fee })?;

        // The tokens first: the bank checks before it writes, so a failure leaves nothing.
        let account = self.account();
        self.bank
            .reserve_from(
                account,
                Coins {
                    amount: max_fee,
                    token_id: sponsorship.token.unwrap_or(GAS_TOKEN_ID),
                },
                state,
            )
            .map_err(FeeSponsorError::from_bank)?;
        self.budgets
            .set(&id, &new_budget, state)
            .map_err(FeeSponsorError::state)?;
        if let Some(usage) = usage {
            self.usage
                .set(&SponsorshipAccountKey::new(id, *tx.sender), &usage, state)
                .map_err(FeeSponsorError::state)?;
        }
        Ok(())
    }

    /// The per-transaction policy, every check inclusive, in the order of the upstream's
    /// `PayeePolicy`: max fee, tip, gas price per dimension, gas limit.
    fn check_policy(
        sponsorship: &Sponsorship<S>,
        tx: &SponsoredTx<'_, S>,
    ) -> Result<(), FeeSponsorError> {
        let policy = &sponsorship.terms.policy;
        let details = tx.details;
        if details.max_fee > policy.max_fee {
            return Err(FeeSponsorError::MaxFeeAbovePolicy {
                max_fee: details.max_fee,
                limit: policy.max_fee,
            });
        }
        if details.max_priority_fee_bips.0 > policy.max_priority_fee_bips.0 {
            return Err(FeeSponsorError::TipAboveCap {
                max_priority_fee_bips: details.max_priority_fee_bips.0,
                cap: policy.max_priority_fee_bips.0,
            });
        }
        if let Some(max_gas_price) = policy.max_gas_price
            && !tx.gas_price.dim_is_less_or_eq(max_gas_price)
        {
            return Err(FeeSponsorError::GasPriceAbovePolicy);
        }
        if let Some(limit) = policy.gas_limit {
            let gas_limit = details.gas_limit.ok_or(FeeSponsorError::GasLimitRequired)?;
            if !gas_limit.dim_is_less_or_eq(limit) {
                return Err(FeeSponsorError::GasLimitAbovePolicy);
            }
        }
        Ok(())
    }

    /// Gives back what a sponsored transaction did not use. Called by the fee enforcer only: no
    /// transaction reaches it. It reads the state again: the
    /// transaction may itself have paused, changed or closed the sponsorship.
    ///
    /// - open: the tokens go from the bank's account to the module's (`release_to`) and the
    ///   budget grows by `refund`;
    /// - closed: the tokens go to the owner;
    /// - either way, if the account limits are set and `sender` has a usage entry, its `fees`
    ///   fall by `refund` (saturating: the terms may have changed); `txs` stays. With the limits
    ///   off, `reserve` counted nothing, so the entry is left alone.
    ///
    /// One case is not corrected: limits that the owner turned on by the sponsored transaction
    /// itself, between its reservation (which counted nothing) and this refund, which then lowers
    /// an entry the reservation did not raise.
    ///
    /// A zero refund succeeds. An unknown sponsorship is corrupt state (a reservation was made
    /// against it): [`FeeSponsorError::UnknownSponsorship`]. Every check comes before the first
    /// write; no event is emitted.
    ///
    /// # Errors
    /// An unknown sponsorship, a budget that would overflow, a bank error (the bank's account
    /// holds less than `refund`), or a failed state access.
    pub fn refund(
        &mut self,
        sponsorship: SponsorshipId,
        sender: &S::Address,
        refund: Amount,
        state: &mut impl StateAccessor,
    ) -> Result<(), FeeSponsorError> {
        let record =
            self.sponsorship(&sponsorship, state)?
                .ok_or(FeeSponsorError::UnknownSponsorship {
                    sponsorship_id: sponsorship,
                })?;
        let budget = if record.closed {
            None
        } else {
            let budget =
                self.budget(&sponsorship, state)?
                    .ok_or(FeeSponsorError::BudgetMissing {
                        sponsorship_id: sponsorship,
                    })?;
            Some(
                budget
                    .checked_add(refund)
                    .ok_or(FeeSponsorError::BudgetOverflow)?,
            )
        };
        let usage = match record.terms.account_limits {
            Some(_) => self.usage(&sponsorship, sender, state)?.map(|usage| Usage {
                fees: usage.fees.saturating_sub(refund),
                ..usage
            }),
            None => None,
        };
        let to = match budget {
            Some(_) => self.account(),
            None => TokenHolder::User(record.owner),
        };
        self.bank
            .release_to(
                to,
                Coins {
                    amount: refund,
                    token_id: record.token.unwrap_or(GAS_TOKEN_ID),
                },
                state,
            )
            .map_err(FeeSponsorError::from_bank)?;
        if let Some(budget) = budget {
            self.budgets
                .set(&sponsorship, &budget, state)
                .map_err(FeeSponsorError::state)?;
        }
        if let Some(usage) = usage {
            self.usage
                .set(
                    &SponsorshipAccountKey::new(sponsorship, *sender),
                    &usage,
                    state,
                )
                .map_err(FeeSponsorError::state)?;
        }
        Ok(())
    }
}
