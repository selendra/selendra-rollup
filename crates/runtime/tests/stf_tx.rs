//! Fees, sponsorships and EVM transactions of every envelope tag through the production
//! runtime's state transition function (Phase 8 S13). Every slot is replayed from its witness.

mod common;

use alloy_primitives::{Address, TxKind, keccak256};
use common::chain::*;
use common::slots::*;
use common::*;
use selendra_bank::{TokenConfig, TokenHolder, TokenName, TokenSymbol};
use selendra_capabilities::FeeEnforcerError;
use selendra_evm::{CallData, CallMessage as EvmCall, Word};
use selendra_fee_sponsor::{
    CallMessage as SponsorCall, FeeSponsor, FeeSponsorError, PayeeRule, Terms, TxPolicy,
    sponsorship_id,
};
use selendra_fee_tokens::FeeTokenGenesis;
use selendra_interface::common::SafeVec;
use selendra_interface::crypto::CredentialId;
use selendra_interface::stf::FullyBakedTx;
use selendra_modules_api::authenticator::{
    AuthenticatorInput, Eip712Signature, Eip712Transaction, eip712_digest,
};
use selendra_modules_api::transaction::{RuntimeCommitment, UniquenessData, UnsignedTransaction};
use selendra_modules_api::{
    Amount, CallTarget, EncodeCall, PriorityFeeBips, SponsorshipId, TokenId, TxDetails, TxEffect,
    TxProcessingError,
};
use selendra_price_oracle::{
    FeedConfig, FeedGenesis, FeedId, FeedSource, Price, PriceBand, PriceOracleError,
    SEL_USD_FEED_ID,
};
use selendra_primitives::EthereumAddress;
use selendra_primitives::crypto::{EthereumPublicKey, EthereumSignature, EvmCryptoSpec};
use selendra_runtime::SCHEMA_HASH;
use selendra_state::StateCheckpoint;

/// The payer of fees, the account paid for, the fee tokens' treasury and a sponsor.
const PAYER: u8 = 7;
const RECIPIENT: u8 = 8;
const TREASURY: u8 = 20;
const OWNER: u8 = 21;

/// The fee token: 18 decimals (its id's last byte).
fn tok() -> TokenId {
    let mut bytes = [5; 32];
    bytes[31] = 18;
    TokenId::new(bytes)
}

fn tok_feed() -> FeedId {
    FeedId::new([5; 32])
}

fn feed(feed_id: FeedId, price: u64, max_age_secs: u64) -> FeedGenesis<S> {
    FeedGenesis {
        feed_id,
        config: FeedConfig {
            source: FeedSource::Admin,
            band: PriceBand {
                min: 1,
                max: u64::MAX,
                expo: 0,
            },
            max_age_secs,
            max_conf_bps: 500,
            max_change_bps: 1000,
        },
        price: Some(Price {
            price,
            conf: 0,
            expo: 0,
        }),
    }
}

/// SEL at $2 and the fee token at $1 (so a SEL unit is two token units), both fresh for
/// `max_age_secs` from genesis.
fn fee_chain(max_age_secs: u64) -> Chain {
    let mut config = devnet();
    fund(&mut config);
    config
        .bank
        .gas_token_balances
        .push((user(OWNER).address(), Amount::new(ACCOUNT_FUNDS)));
    config.bank.tokens.push(TokenConfig {
        token_id: tok(),
        name: TokenName::try_from("Token").unwrap(),
        symbol: TokenSymbol::try_from("TKN").unwrap(),
        balances: vec![(user(PAYER).address(), Amount::new(100 * SEL))],
        admins: Vec::new(),
        supply_cap: None,
    });
    config.price_oracle.feeds = vec![
        feed(SEL_USD_FEED_ID, 2, max_age_secs),
        feed(tok_feed(), 1, max_age_secs),
    ];
    config.fee_tokens.tokens = vec![FeeTokenGenesis {
        token_id: tok(),
        feed_id: tok_feed(),
        fee_margin_bps: 0,
        enabled: true,
    }];
    config.fee_tokens.treasury = user(TREASURY).address();
    Chain::new(config)
}

fn token_balance(chain: &Chain, holder: Address_, token_id: TokenId) -> u128 {
    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    Rt::default()
        .bank
        .balance_of(TokenHolder::User(holder), &token_id, &mut checkpoint)
        .unwrap()
        .0
}

fn budget(chain: &Chain, id: SponsorshipId) -> u128 {
    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    Rt::default()
        .fee_sponsor
        .budget(&id, &mut checkpoint)
        .unwrap()
        .unwrap()
        .0
}

/// The slot's only transaction: its effect, and the base fee its gas cost.
fn only_tx(output: &Output) -> (TxEffect<S>, u128) {
    let [batch] = &output.batch_receipts[..] else {
        panic!("one batch: {:?}", output.batch_receipts);
    };
    let [tx] = &batch.tx_receipts[..] else {
        panic!("one transaction: {:?}", batch.tx_receipts);
    };
    let gas: [u64; 2] = match &tx.receipt {
        TxEffect::Successful(contents) => contents.gas_used.into(),
        TxEffect::Skipped(contents) => contents.gas_used.into(),
        TxEffect::Reverted(contents) => contents.gas_used.into(),
    };
    let price: [Amount; 2] = batch.inner.gas_price.into();
    let fee = u128::from(gas[0]) * price[0].0 + u128::from(gas[1]) * price[1].0;
    (tx.receipt.clone(), fee)
}

fn fee_details(fee_token: Option<TokenId>) -> TxDetails<S> {
    TxDetails {
        max_priority_fee_bips: PriorityFeeBips(100),
        max_fee: Amount::new(2 * SEL),
        fee_token,
        ..details()
    }
}

#[test]
fn a_fee_token_pays_the_treasury_and_the_sequencer() {
    let mut chain = fee_chain(100);
    let payer = user(PAYER).address();
    let sel_before = balance(&chain.storage, payer);
    let supply_before = supply(&chain.storage);
    let stake_before = sequencer_stake(&chain.storage);

    let call = transfer(user(RECIPIENT).address(), SEL);
    let tx = user(PAYER).tx_at(call, fee_details(Some(tok())), 0);
    let output = chain.next(vec![preferred_blob(1, 0, vec![tx])]);

    let (effect, base) = only_tx(&output);
    assert!(matches!(effect, TxEffect::Successful(_)), "{effect:?}");
    let tip = base / 100;
    assert!(tip > 0);
    // One SEL unit is two token units: all of the base share goes to the treasury, the tip to
    // the sequencer's rollup address (the team), and no SEL moves for the fee.
    assert_eq!(
        token_balance(&chain, payer, tok()),
        100 * SEL - 2 * (base + tip)
    );
    assert_eq!(
        token_balance(&chain, user(TREASURY).address(), tok()),
        2 * base
    );
    assert_eq!(token_balance(&chain, team(), tok()), 2 * tip);
    assert_eq!(balance(&chain.storage, payer), sel_before - SEL);
    // Only the sequencer's blob decoding charge is burned.
    assert_eq!(
        supply_before - supply(&chain.storage),
        stake_before - sequencer_stake(&chain.storage)
    );
    let rewards = &output.batch_receipts[0].inner.outcome.rewards;
    assert_eq!(rewards.accumulated_reward(), Amount::ZERO);
}

#[test]
fn a_stale_price_refuses_the_fee_token() {
    // Fresh at the first block (20 s after genesis), stale at the second (40 s).
    let mut chain = fee_chain(30);
    let payer = user(PAYER).address();
    let tx = |nonce| {
        let call = transfer(user(RECIPIENT).address(), SEL);
        user(PAYER).tx_at(call, fee_details(Some(tok())), nonce)
    };
    let output = chain.next(vec![preferred_blob(1, 0, vec![tx(0)])]);
    assert!(matches!(only_tx(&output).0, TxEffect::Successful(_)));
    let tokens = token_balance(&chain, payer, tok());
    let sel = balance(&chain.storage, payer);
    let stake_before = sequencer_stake(&chain.storage);

    let output = chain.next(vec![preferred_blob(2, 1, vec![tx(1)])]);
    let (effect, fee) = only_tx(&output);
    let TxEffect::Skipped(skipped) = effect else {
        panic!("{effect:?}");
    };
    let TxProcessingError::CannotReserveGas(reason) = &skipped.error else {
        panic!("{:?}", skipped.error);
    };
    let stale = PriceOracleError::Stale {
        updated_at: 1_700_000_000,
        max_age_secs: 30,
    };
    assert!(reason.contains(&stale.to_string()), "{reason}");
    assert_eq!(token_balance(&chain, payer, tok()), tokens);
    assert_eq!(balance(&chain.storage, payer), sel);
    // P8-105: the sequencer is penalized, and the nonce is not used.
    let rewards = &output.batch_receipts[0].inner.outcome.rewards;
    assert_eq!(rewards.accumulated_penalty(), Amount::new(fee));
    assert!(stake_before - sequencer_stake(&chain.storage) >= fee);
    assert_eq!(next_nonce(&chain, &user(PAYER).credential_id()), 1);
}

/// `OWNER` creates a SEL sponsorship of bank calls holding `deposit`, in slot 1.
fn sponsored_chain(deposit: u128) -> (Chain, SponsorshipId) {
    let mut chain = fee_chain(100);
    let create = SponsorCall::CreateSponsorship {
        token: None,
        terms: Terms {
            payees: PayeeRule::All,
            policy: TxPolicy {
                max_fee: Amount::new(5 * SEL),
                max_priority_fee_bips: PriorityFeeBips::ZERO,
                max_gas_price: None,
                gas_limit: None,
            },
            account_limits: None,
            expires_at: None,
        },
        targets: SafeVec::try_from(vec![CallTarget::Module(2)]).unwrap(),
        managers: SafeVec::new(),
        deposit: Amount::new(deposit),
    };
    let call = <Rt as EncodeCall<FeeSponsor<S>>>::to_decodable(create);
    let output = chain.next(vec![preferred_blob(1, 0, vec![user(OWNER).tx(call)])]);
    let (effect, _) = only_tx(&output);
    assert!(matches!(effect, TxEffect::Successful(_)), "{effect:?}");
    (chain, sponsorship_id::<S>(&user(OWNER).address(), 0))
}

/// A `PAYER` transaction of `call` that names the sponsorship, in slot 2.
fn sponsored(chain: &mut Chain, id: SponsorshipId, call: Call) -> Output {
    let details = TxDetails {
        fee_sponsorship: Some(id),
        ..details()
    };
    let tx = user(PAYER).tx_at(call, details, 0);
    chain.next(vec![preferred_blob(2, 1, vec![tx])])
}

#[test]
fn a_sponsor_pays_the_fee() {
    let (mut chain, id) = sponsored_chain(10 * SEL);
    let payer = user(PAYER).address();
    let sel = balance(&chain.storage, payer);
    let owner = balance(&chain.storage, user(OWNER).address());
    let supply_before = supply(&chain.storage);
    let stake_before = sequencer_stake(&chain.storage);

    let output = sponsored(&mut chain, id, transfer(user(RECIPIENT).address(), SEL));

    let (effect, fee) = only_tx(&output);
    assert!(matches!(effect, TxEffect::Successful(_)), "{effect:?}");
    // The payer pays only what the call moves.
    assert_eq!(balance(&chain.storage, payer), sel - SEL);
    assert_eq!(budget(&chain, id), 10 * SEL - fee);
    assert_eq!(balance(&chain.storage, user(OWNER).address()), owner);
    // 10% of the base fee is burned, with the decoding charge.
    assert_eq!(
        supply_before - supply(&chain.storage),
        fee / 10 + stake_before - sequencer_stake(&chain.storage)
    );
}

/// A sponsorship that does not cover the transaction: it is skipped, the sequencer is penalized,
/// and neither the payer nor the sponsorship pays. There is no fallback to the sender.
fn refused(deposit: u128, call: Call, error: FeeSponsorError) {
    let (mut chain, id) = sponsored_chain(deposit);
    let payer = user(PAYER).address();
    let sel = balance(&chain.storage, payer);
    let stake_before = sequencer_stake(&chain.storage);

    let output = sponsored(&mut chain, id, call);

    let (effect, fee) = only_tx(&output);
    let TxEffect::Skipped(skipped) = effect else {
        panic!("{effect:?}");
    };
    assert_eq!(
        skipped.error,
        TxProcessingError::CannotReserveGas(FeeEnforcerError::from(error).to_string())
    );
    assert_eq!(balance(&chain.storage, payer), sel);
    assert_eq!(budget(&chain, id), deposit);
    let rewards = &output.batch_receipts[0].inner.outcome.rewards;
    assert_eq!(rewards.accumulated_penalty(), Amount::new(fee));
    assert!(stake_before - sequencer_stake(&chain.storage) >= fee);
    // The nonce is not used.
    assert_eq!(next_nonce(&chain, &user(PAYER).credential_id()), 0);
}

#[test]
fn an_exhausted_sponsorship_refuses_the_transaction() {
    let call = transfer(user(RECIPIENT).address(), SEL);
    refused(
        1_000,
        call,
        FeeSponsorError::BudgetExhausted {
            budget: Amount::new(1_000),
            max_fee: details().max_fee,
        },
    );
}

#[test]
fn a_sponsorship_refuses_a_target_it_does_not_list() {
    let call = <Rt as EncodeCall<FeeSponsor<S>>>::to_decodable(SponsorCall::Pause {
        sponsorship_id: sponsorship_id::<S>(&user(OWNER).address(), 0),
    });
    refused(10 * SEL, call, FeeSponsorError::TargetNotAllowed);
}

/// The next nonce of `credential`.
fn next_nonce(chain: &Chain, credential: &CredentialId) -> u64 {
    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    Rt::default()
        .uniqueness
        .next_nonce(credential, &mut checkpoint)
        .unwrap()
}

fn eth_public_key() -> EthereumPublicKey {
    let point = eth_key().verifying_key().to_sec1_point(false);
    EthereumPublicKey::from_sec1_bytes(point.as_bytes()).unwrap()
}

/// `call` as a native transaction signed with secp256k1 (envelope tag `1`).
fn secp256k1_tx(call: Call, nonce: u64) -> FullyBakedTx {
    let unsigned =
        UnsignedTransaction::<Rt, S>::new(call, UniquenessData::Nonce(nonce), details(), None);
    let pub_key = eth_public_key();
    let bytes = unsigned
        .signing_bytes_v0::<EvmCryptoSpec>(&pub_key, CHAIN_ID, &SCHEMA_HASH)
        .unwrap();
    let (signature, _) = eth_key().sign_prehash_recoverable(&keccak256(bytes.as_bytes()).0);
    let signature = EthereumSignature::from_bytes(signature.to_bytes().into()).unwrap();
    let tx = unsigned.to_signed_tx::<EvmCryptoSpec>(pub_key, signature);
    AuthenticatorInput::from_transaction(&tx)
        .unwrap()
        .to_fully_baked_tx()
}

/// `call` as an EIP-712 transaction (envelope tag `2`).
fn eip712_tx(call: Call, nonce: u64) -> FullyBakedTx {
    let uniqueness = UniquenessData::Nonce(nonce);
    let details = details();
    let commitment = RuntimeCommitment::new(CHAIN_ID, details.runtime_version, &SCHEMA_HASH);
    let call_bytes = borsh::to_vec(&call).unwrap();
    let digest = eip712_digest(&call_bytes, &uniqueness, &details, CHAIN_ID, &commitment);
    let (signature, id) = eth_key().sign_prehash_recoverable(&digest);
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = 27 + u8::from(id.is_y_odd());
    let tx = Eip712Transaction::<Rt, S> {
        signature: Eip712Signature::new(bytes),
        runtime_call: call,
        uniqueness,
        details,
    };
    tx.to_envelope().unwrap().to_fully_baked_tx()
}

fn execute(to: Option<EthereumAddress>, data: Vec<u8>) -> Call {
    Call::from(EvmCall::Execute {
        to,
        value: Amount::ZERO,
        data: CallData::new(data).unwrap(),
        gas_limit: 200_000,
        access_list: SafeVec::new(),
    })
}

/// Runtime code storing the first word of the call data in slot 0.
const STORE: [u8; 7] = [0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x00];

/// Init code returning [`STORE`].
fn init_code() -> Vec<u8> {
    let mut code = vec![0x66];
    code.extend(STORE);
    code.extend([0x60, 0x00, 0x52, 0x60, 0x07, 0x60, 0x19, 0xf3]);
    code
}

fn word(value: u8) -> [u8; 32] {
    let mut word = [0; 32];
    word[31] = value;
    word
}

/// The EVM contract at `address`: whether it has code, and its slot 0.
fn contract(chain: &Chain, address: &EthereumAddress) -> (bool, Word) {
    let mut checkpoint = StateCheckpoint::new(chain.storage.clone());
    let evm = Rt::default().evm;
    let account = evm.account(address, &mut checkpoint).unwrap();
    let has_code = account
        .and_then(|account| evm.code(&account.code_hash, &mut checkpoint).unwrap())
        .is_some();
    let slot = evm
        .storage_at(address, &Word::ZERO, &mut checkpoint)
        .unwrap();
    (has_code, slot)
}

#[test]
fn every_envelope_tag_runs_and_the_evm_deploys_and_calls() {
    let mut config = devnet();
    config
        .bank
        .gas_token_balances
        .push((eth_sender(), Amount::new(100 * SEL)));
    let mut chain = Chain::new(config);
    let recipient = user(RECIPIENT).address();
    let eth_recipient = [0x22; 20];
    let eth_recipient_address: Address_ = format!("0x{}", "22".repeat(20)).parse().unwrap();
    let Address_::Vm(sender) = eth_sender() else {
        panic!("an Ethereum account");
    };
    let sender_bytes: [u8; 20] = sender.as_ref().try_into().unwrap();
    // The contract the sixth transaction (nonce 5) creates.
    let created = Address::from(sender_bytes).create(5);
    let created_address = EthereumAddress::new(created.0.0);

    let to = TxKind::Call(Address::from(eth_recipient));
    let txs = vec![
        secp256k1_tx(transfer(recipient, SEL), 0),
        eip712_tx(transfer(recipient, SEL), 1),
        eth_tx(EthType::Legacy, 2, to, SEL, Vec::new(), 21_000),
        eth_tx(EthType::Eip2930, 3, to, SEL, Vec::new(), 21_000),
        eth_tx(EthType::Eip1559, 4, to, SEL, Vec::new(), 21_000),
        secp256k1_tx(execute(None, init_code()), 5),
        secp256k1_tx(execute(Some(created_address), word(7).to_vec()), 6),
    ];
    let output = chain.next(vec![preferred_blob(1, 0, txs)]);
    let effects = effects(&output);
    assert_eq!(effects.len(), 7);
    assert!(
        effects
            .iter()
            .all(|effect| matches!(effect, TxEffect::Successful(_))),
        "{effects:?}"
    );
    assert_eq!(balance(&chain.storage, recipient), 2 * SEL);
    assert_eq!(balance(&chain.storage, eth_recipient_address), 3 * SEL);
    assert!(balance(&chain.storage, eth_sender()) < 95 * SEL);
    assert_eq!(next_nonce(&chain, &sender.as_credential_id()), 7);
    assert_eq!(
        contract(&chain, &created_address),
        (true, Word::from_be_bytes(word(7)))
    );

    // An RLP call writes the contract's storage in the next block.
    let call = eth_tx(
        EthType::Eip1559,
        7,
        TxKind::Call(created),
        0,
        word(9).to_vec(),
        100_000,
    );
    let output = chain.next(vec![preferred_blob(2, 1, vec![call])]);
    let (effect, _) = only_tx(&output);
    assert!(matches!(effect, TxEffect::Successful(_)), "{effect:?}");
    assert_eq!(
        contract(&chain, &created_address),
        (true, Word::from_be_bytes(word(9)))
    );
    assert_eq!(next_nonce(&chain, &sender.as_credential_id()), 8);
}
