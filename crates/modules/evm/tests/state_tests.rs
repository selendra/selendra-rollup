//! The Ethereum state tests (Phase 7 S10a): the Execution Spec Tests' (EEST) Prague cases through
//! Selendra's EVM configuration.
//!
//! # What it validates
//! Selendra's EVM semantics against Ethereum's reference: opcodes, gas, precompiles, the
//! handler's caller checks (EIP-3607, the value check), revm's validation under Selendra's
//! configuration (`executor::cfg`, the block and transaction environments, `SelendraHandler`,
//! `EvmPrecompiles`), and Selendra's RLP authenticator checks (decode, bounds, signer recovery,
//! the gas limit against the authentication's own gas), run on each case's `txbytes`.
//!
//! # What it does not
//! Selendra's state layout (`db.rs`), the commit to the bank and the EVM's items (`commit.rs`),
//! `execute.rs`'s gas limit and price computation, and the fee enforcer's arithmetic: the cases
//! run over revm's in-memory database. Those are covered by the S10b differential test and the
//! S4-S6 tests.
//!
//! # The fee layer (M6)
//! Selendra takes fees outside the EVM: the fee enforcer reserves `max_fee = gas_limit ×
//! max_fee_per_gas` from the sender before the EVM runs, and settles after, and the EVM handler
//! deducts, refunds and rewards nothing. So that the post-state is Ethereum's, the runner
//! emulates the layer around each run: the effective gas price (`None`: refused by the fee
//! layer), the reservation (a balance below it: refused by the fee layer), the run with the
//! reservation taken from the sender and `gas_price = effective`, then the sender gets back
//! `max_fee - gas_used × effective` and the coinbase gets `gas_used × (effective - base_fee)`
//! (Ethereum's beneficiary reward; Selendra pays the tip to the sequencer, D6). A refused run
//! restores the pre-state. For an EIP-1559 transaction whose `max_fee_per_gas` is above the
//! effective price the sender's balance during the run is lower than Ethereum's by `gas_limit ×
//! (max_fee_per_gas - effective)` (D6): a case that fails only for that reason is listed in
//! `state_tests/skip.txt`.
//!
//! # The buckets (M8)
//! Every case ends in exactly one:
//! - `PASS`: success was expected and the post-state (every account's balance, nonce, code and
//!   non-zero storage, no account missing or extra) and the logs hash match;
//! - `REFUSED(layer)`: an exception was expected and a Selendra layer refused the transaction:
//!   `rlp` (the authenticator's checks), `fee` (the fee layer above), `evm` (revm's validation).
//!   Which layer refuses is informative, not a failure; the summary counts each
//!   `expectException` per layer;
//! - `REFUSED_BY_DESIGN`: success was expected and the RLP authenticator refused for a recorded
//!   decision, detected by rule from the transaction itself: a gas limit above 2^24 (D12; 334
//!   cases), a legacy transaction without EIP-155 (S5; 42), call data or an access list above
//!   S5's bounds (`MAX_CALL_DATA_BYTES`, `MAX_ACCESS_LIST_ADDRESSES`, `MAX_ACCESS_LIST_KEYS`; 22,
//!   the access lists of `eip3860_initcode/test_gas_usage`). The rule applies only to a
//!   transaction the RLP layer actually refused: anything else the layer refuses is a `FAIL`.
//!   Counts against the 339 and 48 first measured on the raw fixtures: the 5 missing gas-limit
//!   cases are type 4 (4) and type 3 (1), skipped by rule first; the 6 missing legacy cases are
//!   not skipped by an earlier rule (no `0xef` or blob-gas case is among them) but expect an
//!   exception, so they count as `REFUSED(rlp)` (42 expecting success + 6 expecting an exception
//!   = 48);
//! - `SKIP`, by rule: transaction type 3 (blobs, D3) and 4 (EIP-7702, D3), a pre-state account
//!   holding an EIP-7702 delegation designator (D3: code of 23 bytes, `0xef0100` and an address;
//!   other code starting with `0xef` runs), `currentExcessBlobGas` other than zero
//!   (Selendra has no blobs), a value that does not fit Selendra's types; and by name, from
//!   `state_tests/skip.txt` (each entry with its reason; an entry whose cases now pass, or that
//!   matches no case, fails the run: the list cannot rot). An entry skips only the failure it
//!   expects: by default a post-state difference (`logs` and `outcome` can be named), so a listed
//!   case that fails another way is a `FAIL`, as is any file-level failure. An entry can also say
//!   the case must be refused by R3's `GasLimitBelowAuthenticationGas` (24 cases: Selendra's
//!   authentication gas is above an exact-intrinsic gas limit), listed by name so that a change
//!   to `authentication_gas` shows;
//! - `FAIL`: anything else, with its kind (post-state, logs, outcome, parse, file, panic). A
//!   failure is a bug of the runner or a divergence of Selendra: the run fails, whatever else it
//!   did. A panic in a case is a failure carrying the case's id.
//!
//! # Running
//! `make state-tests` (release; `make state-tests32` for the 32-bit run) fetches the fixtures
//! (`scripts/fetch-state-tests.sh`) and runs the ignored test below with `SELENDRA_STATE_TESTS`
//! set to the `state_tests` directory. With the variable unset or empty the ignored test fails.
//!
//! The run is pinned: the number of Prague cases and the whole bucket table must equal
//! `state_tests/expected.txt`, else the test fails and prints both tables. A change of the
//! fixtures or of Selendra's behaviour that moves a case must update that file deliberately.
//!
//! # The pin (M1)
//! EEST `v5.4.0`, `fixtures_stable.tar.gz`, SHA-256
//! `92cf1b47ad12fb27163261fc3c1cea5df72439cab507983d06b56c94f8741909`: the release revm's own CI
//! (tag `v120`) runs. Prague cases only (the `Prague` post entries); Osaka is out of S10a.
//!
//! The tests that are not ignored run the same machinery over a few hand-written fixtures, so
//! `make test` covers the runner's logic without the download.

#[path = "common/eth.rs"]
mod eth;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use alloy_primitives::{Address, B256, Bytes, Log, U256, hex, keccak256};
use selendra_evm::test_utils::{
    MemoryAccount, MemoryOutcome, MemoryTx, RlpRefusalKind, check_rlp_transaction, run_in_memory,
};
use selendra_evm::{
    CreationPolicy, EvmBlockEnv, EvmFork, EvmHash, MAX_EVM_TX_GAS, PrecompileSet,
    effective_gas_price,
};
use selendra_primitives::EthereumAddress;
use serde::Deserialize;

/// The skip list: `entry | reason` per line (`#` starts a comment).
const SKIP_LIST: &str = include_str!("state_tests/skip.txt");

/// The pinned run: the number of Prague cases and the bucket table EEST v5.4.0 gives.
const EXPECTED_TABLE: &str = include_str!("state_tests/expected.txt");

// -------------------------------------------------------------------------------------------
// The fixtures' JSON. Numbers and bytes are hex strings, parsed after (an unparsable value is a
// failing case, not a failed load).

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FxEnv {
    current_coinbase: String,
    current_gas_limit: String,
    current_number: String,
    current_timestamp: String,
    #[serde(default)]
    current_random: Option<String>,
    /// Required of a Prague case (absent from the fixtures of an older fork).
    #[serde(default)]
    current_base_fee: Option<String>,
    #[serde(default)]
    current_excess_blob_gas: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FxAccount {
    nonce: String,
    balance: String,
    code: String,
    storage: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FxAccessItem {
    address: String,
    storage_keys: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FxTx {
    nonce: String,
    gas_limit: Vec<String>,
    #[serde(default)]
    to: String,
    value: Vec<String>,
    data: Vec<String>,
    sender: String,
    #[serde(default)]
    gas_price: Option<String>,
    #[serde(default)]
    max_fee_per_gas: Option<String>,
    #[serde(default)]
    max_priority_fee_per_gas: Option<String>,
    #[serde(default)]
    access_lists: Option<Vec<Option<Vec<FxAccessItem>>>>,
}

#[derive(Debug, Deserialize)]
struct FxIndexes {
    data: u64,
    gas: u64,
    value: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FxPost {
    logs: String,
    txbytes: String,
    indexes: FxIndexes,
    state: BTreeMap<String, FxAccount>,
    #[serde(default)]
    expect_exception: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FxConfig {
    chainid: String,
}

#[derive(Debug, Deserialize)]
struct FxUnit {
    env: FxEnv,
    pre: BTreeMap<String, FxAccount>,
    transaction: FxTx,
    post: BTreeMap<String, Vec<FxPost>>,
    config: FxConfig,
}

// -------------------------------------------------------------------------------------------
// Parsing.

fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    // `hex::decode` refuses an odd number of digits; the fixtures' numbers are parsed by `number`.
    hex::decode(digits).map_err(|error| format!("bad hex {text:?}: {error}"))
}

fn number(text: &str) -> Result<U256, String> {
    if text == "0x" || text.is_empty() {
        return Ok(U256::ZERO);
    }
    U256::from_str(text).map_err(|error| format!("bad number {text:?}: {error}"))
}

fn address(text: &str) -> Result<Address, String> {
    Address::from_str(text).map_err(|error| format!("bad address {text:?}: {error}"))
}

fn small(text: &str, what: &str) -> Result<u64, String> {
    u64::try_from(number(text)?).map_err(|_| format!("{what} {text} does not fit a u64"))
}

fn account(fixture: &FxAccount) -> Result<MemoryAccount, String> {
    let mut storage = BTreeMap::new();
    for (key, value) in &fixture.storage {
        let value = number(value)?;
        if !value.is_zero() {
            storage.insert(number(key)?, value);
        }
    }
    Ok(MemoryAccount {
        balance: number(&fixture.balance)?,
        nonce: small(&fixture.nonce, "nonce")?,
        code: Bytes::from(hex_bytes(&fixture.code)?),
        storage,
    })
}

fn accounts(
    fixtures: &BTreeMap<String, FxAccount>,
) -> Result<BTreeMap<Address, MemoryAccount>, String> {
    fixtures
        .iter()
        .map(|(key, fixture)| Ok((address(key)?, account(fixture)?)))
        .collect()
}

/// `keccak256(rlp(logs))`: the fixtures' `logs`.
fn logs_hash(logs: &[Log]) -> B256 {
    let mut out = Vec::new();
    alloy_rlp::encode_list(logs, &mut out);
    keccak256(&out)
}

// -------------------------------------------------------------------------------------------
// The buckets.

/// The Selendra layer that refused a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Layer {
    Rlp,
    Fee,
    Evm,
}

impl Layer {
    fn name(self) -> &'static str {
        match self {
            Self::Rlp => "rlp",
            Self::Fee => "fee",
            Self::Evm => "evm",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Bucket {
    Pass,
    Refused {
        layer: Layer,
        exception: String,
    },
    ByDesign(&'static str),
    Skip(String),
    /// A valid transaction whose gas limit is below the authentication's own gas (R3's
    /// `GasLimitBelowAuthenticationGas`): a failure unless a skip entry expects exactly this.
    AuthenticationGas(String),
    Fail(Failure),
}

/// How a case fails: a skip entry skips a failure of the kind it expects, and no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailKind {
    /// The transaction ran as expected and the post-state differs (the default of a skip entry).
    State,
    /// The post-state matches and the logs hash differs.
    Logs,
    /// The outcome differs: ran against refused, or a Selendra layer refused a valid transaction.
    Outcome,
    /// A case's values do not parse, or the fixture and its `txbytes` disagree.
    Parse,
    /// A file does not parse or cannot be read: never skipped.
    File,
    /// The case panicked.
    Panic,
}

impl FailKind {
    fn name(self) -> &'static str {
        match self {
            Self::State => "post-state",
            Self::Logs => "logs",
            Self::Outcome => "outcome",
            Self::Parse => "parse",
            Self::File => "file",
            Self::Panic => "panic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Failure {
    kind: FailKind,
    message: String,
}

impl Failure {
    fn new(kind: FailKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// A value of a case that does not parse.
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::new(FailKind::Parse, message)
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self::new(FailKind::Parse, message)
    }
}

impl Bucket {
    /// The summary line this bucket is counted under.
    fn label(&self) -> String {
        match self {
            Self::Pass => "PASS".to_string(),
            Self::Refused { layer, .. } => format!("REFUSED({})", layer.name()),
            Self::ByDesign(reason) => format!("REFUSED_BY_DESIGN({reason})"),
            Self::Skip(reason) => format!("SKIP({reason})"),
            Self::Fail(_) | Self::AuthenticationGas(_) => "FAIL".to_string(),
        }
    }
}

const GAS_LIMIT_ABOVE_MAX: &str = "gas limit above 2^24 (D12)";
const S5_BOUNDS: &str = "call data or access list above S5's bounds";
const UNPROTECTED_LEGACY: &str = "legacy transaction without EIP-155 (S5)";

/// A transaction that is refused: the expected bucket if the fixture expects an exception, else a
/// failure (Selendra refused a valid transaction).
fn refused(post: &FxPost, layer: Layer, reason: &str) -> Bucket {
    match &post.expect_exception {
        Some(exception) => Bucket::Refused {
            layer,
            exception: exception.clone(),
        },
        None => Bucket::Fail(Failure::new(
            FailKind::Outcome,
            format!(
                "the {} layer refused a valid transaction: {reason}",
                layer.name()
            ),
        )),
    }
}

// -------------------------------------------------------------------------------------------
// One case.

/// The transaction the fixture says the case runs: the case's indexes into the parallel arrays.
fn check_fixture_agrees(
    unit: &FxUnit,
    post: &FxPost,
    facts: &selendra_evm::test_utils::RlpTxFacts,
) -> Result<(), String> {
    let tx = &unit.transaction;
    let pick = |list: &[String], index: u64, what: &str| -> Result<String, String> {
        usize::try_from(index)
            .ok()
            .and_then(|index| list.get(index))
            .cloned()
            .ok_or_else(|| format!("{what} index {index} is out of range"))
    };
    let mismatch = |what: &str, fixture: String, signed: String| -> Result<(), String> {
        if fixture == signed {
            Ok(())
        } else {
            Err(format!(
                "the fixture and its txbytes disagree on {what}: {fixture} against {signed}"
            ))
        }
    };
    mismatch(
        "the sender",
        address(&tx.sender)?.to_string(),
        facts.sender.to_string(),
    )?;
    mismatch(
        "the nonce",
        small(&tx.nonce, "nonce")?.to_string(),
        facts.nonce.to_string(),
    )?;
    let to = if tx.to.is_empty() {
        None
    } else {
        Some(address(&tx.to)?)
    };
    mismatch("the callee", format!("{to:?}"), format!("{:?}", facts.to))?;
    mismatch(
        "the value",
        number(&pick(&tx.value, post.indexes.value, "value")?)?.to_string(),
        facts.value.to_string(),
    )?;
    mismatch(
        "the data",
        hex::encode(hex_bytes(&pick(&tx.data, post.indexes.data, "data")?)?),
        hex::encode(&facts.data),
    )?;
    mismatch(
        "the gas limit",
        small(&pick(&tx.gas_limit, post.indexes.gas, "gas")?, "gas limit")?.to_string(),
        facts.gas_limit.to_string(),
    )?;
    let price = tx
        .max_fee_per_gas
        .as_ref()
        .or(tx.gas_price.as_ref())
        .ok_or("the fixture has no gas price")?;
    mismatch(
        "the max fee per gas",
        number(price)?.to_string(),
        facts.max_fee_per_gas.to_string(),
    )?;
    let priority = tx
        .max_priority_fee_per_gas
        .as_ref()
        .or(tx.max_fee_per_gas.as_ref())
        .or(tx.gas_price.as_ref())
        .ok_or("the fixture has no gas price")?;
    mismatch(
        "the max priority fee per gas",
        number(priority)?.to_string(),
        facts.max_priority_fee_per_gas.to_string(),
    )?;
    let listed: Vec<(Address, Vec<U256>)> = match &tx.access_lists {
        Some(lists) => {
            let index = usize::try_from(post.indexes.data)
                .map_err(|_| "the data index does not fit".to_string())?;
            match lists.get(index) {
                Some(Some(items)) => items
                    .iter()
                    .map(|item| {
                        Ok((
                            address(&item.address)?,
                            item.storage_keys
                                .iter()
                                .map(|key| number(key))
                                .collect::<Result<Vec<_>, String>>()?,
                        ))
                    })
                    .collect::<Result<_, String>>()?,
                _ => Vec::new(),
            }
        }
        None => Vec::new(),
    };
    let signed: Vec<(Address, Vec<U256>)> = facts
        .access_list
        .iter()
        .map(|item| {
            (
                Address::from(item.address),
                item.storage_keys
                    .iter()
                    .map(|key| <U256 as From<_>>::from(*key))
                    .collect(),
            )
        })
        .collect();
    mismatch(
        "the access list",
        format!("{listed:?}"),
        format!("{signed:?}"),
    )
}

/// The differences between two states, the first few accounts only.
fn state_differences(
    expected: &BTreeMap<Address, MemoryAccount>,
    actual: &BTreeMap<Address, MemoryAccount>,
) -> Vec<String> {
    const SHOWN: usize = 4;
    let mut out = Vec::new();
    let mut total = 0usize;
    let addresses: std::collections::BTreeSet<&Address> =
        expected.keys().chain(actual.keys()).collect();
    for address in addresses {
        let line = match (expected.get(address), actual.get(address)) {
            (Some(want), Some(got)) if want == got => continue,
            (Some(want), Some(got)) => {
                let mut parts = Vec::new();
                if want.balance != got.balance {
                    parts.push(format!(
                        "balance expected {} actual {}",
                        want.balance, got.balance
                    ));
                }
                if want.nonce != got.nonce {
                    parts.push(format!(
                        "nonce expected {} actual {}",
                        want.nonce, got.nonce
                    ));
                }
                if want.code != got.code {
                    parts.push(format!("code expected {} actual {}", want.code, got.code));
                }
                if want.storage != got.storage {
                    let keys: std::collections::BTreeSet<&U256> =
                        want.storage.keys().chain(got.storage.keys()).collect();
                    for key in keys {
                        if want.storage.get(key) != got.storage.get(key) {
                            parts.push(format!(
                                "storage[{key:#x}] expected {:?} actual {:?}",
                                want.storage.get(key),
                                got.storage.get(key)
                            ));
                            break;
                        }
                    }
                }
                format!("{address}: {}", parts.join(", "))
            }
            (Some(_), None) => format!("{address}: missing from the actual state"),
            (None, Some(_)) => format!("{address}: not in the expected state"),
            (None, None) => continue,
        };
        total = total.saturating_add(1);
        if out.len() < SHOWN {
            out.push(line);
        }
    }
    if total > out.len() {
        out.push(format!("... and {} more accounts", total - out.len()));
    }
    out
}

/// Runs one case; `Err` is a failure.
fn try_case(unit: &FxUnit, post: &FxPost) -> Result<Bucket, Failure> {
    let raw = hex_bytes(&post.txbytes)?;
    let env = &unit.env;
    // A Prague fixture carries both: a missing one is a broken fixture, not a zero.
    let base_fee_text = env
        .current_base_fee
        .as_deref()
        .ok_or("the fixture has no currentBaseFee")?;
    let random = env
        .current_random
        .as_deref()
        .ok_or("the fixture has no currentRandom")?;

    // Skips by rule.
    match raw.first() {
        Some(3) => return Ok(Bucket::Skip("transaction type 3: blobs (D3)".to_string())),
        Some(4) => {
            return Ok(Bucket::Skip(
                "transaction type 4: EIP-7702 (D3)".to_string(),
            ));
        }
        _ => {}
    }
    for fixture in unit.pre.values() {
        if is_delegation_designator(&hex_bytes(&fixture.code)?) {
            return Ok(Bucket::Skip(
                "a pre-state account holds an EIP-7702 delegation designator (D3)".to_string(),
            ));
        }
    }
    if let Some(blob_gas) = &env.current_excess_blob_gas
        && !number(blob_gas)?.is_zero()
    {
        return Ok(Bucket::Skip(
            "currentExcessBlobGas is not zero: no blobs".to_string(),
        ));
    }
    let Ok(base_fee) = u64::try_from(number(base_fee_text)?) else {
        return Ok(Bucket::Skip("base fee above u64".to_string()));
    };

    // The block, the chain and the pre-state.
    let chain_id = small(&unit.config.chainid, "chain ID")?;
    let block = EvmBlockEnv {
        number: small(&env.current_number, "number")?,
        timestamp: small(&env.current_timestamp, "timestamp")?,
        coinbase: EthereumAddress::from(address(&env.current_coinbase)?),
        base_fee,
        gas_limit: small(&env.current_gas_limit, "block gas limit")?,
        tx_gas_cap: MAX_EVM_TX_GAS,
        prevrandao: EvmHash::from_bytes(number(random)?.to_be_bytes::<32>()),
        fork: EvmFork::Prague,
        max_code_size: 24_576,
        creation_policy: CreationPolicy::Everyone,
        precompiles: PrecompileSet::EMPTY,
        parent_hash: EvmHash::from_bytes([0; 32]),
    };
    let coinbase = address(&env.current_coinbase)?;
    let mut state = accounts(&unit.pre)?;

    // M5: Selendra's RLP checks on the signed bytes; the transaction is theirs, not the JSON's.
    let facts = match check_rlp_transaction(&raw, chain_id) {
        Ok(facts) => facts,
        Err(refusal) => {
            return Ok(match (&post.expect_exception, refusal.kind) {
                (Some(exception), _) => Bucket::Refused {
                    layer: Layer::Rlp,
                    exception: exception.clone(),
                },
                (None, RlpRefusalKind::GasLimitAboveMax) => Bucket::ByDesign(GAS_LIMIT_ABOVE_MAX),
                (None, RlpRefusalKind::UnprotectedLegacy) => Bucket::ByDesign(UNPROTECTED_LEGACY),
                (None, RlpRefusalKind::BoundsExceeded) => Bucket::ByDesign(S5_BOUNDS),
                (None, RlpRefusalKind::BelowAuthenticationGas) => {
                    Bucket::AuthenticationGas(refusal.message)
                }
                (None, RlpRefusalKind::Other) => Bucket::Fail(Failure::new(
                    FailKind::Outcome,
                    format!(
                        "the rlp layer refused a valid transaction: {}",
                        refusal.message
                    ),
                )),
            });
        }
    };
    check_fixture_agrees(unit, post, &facts)?;

    // M6, steps 1 and 2: the effective price and the reservation.
    let Some(effective) = effective_gas_price(
        base_fee,
        facts.max_fee_per_gas,
        facts.max_priority_fee_per_gas,
    ) else {
        return Ok(refused(
            post,
            Layer::Fee,
            "max fee per gas below the base fee",
        ));
    };
    let reservation = U256::from(facts.max_fee);
    let balance = state
        .get(&facts.sender)
        .map_or(U256::ZERO, |account| account.balance);
    if balance < reservation {
        return Ok(refused(
            post,
            Layer::Fee,
            "the sender's balance is below the reservation",
        ));
    }
    if !reservation.is_zero() {
        // `balance >= reservation > 0`: the sender exists.
        if let Some(sender) = state.get_mut(&facts.sender) {
            sender.balance = balance - reservation;
        }
    }

    // M6, step 3: the run, at the effective price.
    let pre: Vec<(Address, MemoryAccount)> = state.into_iter().collect();
    let run = run_in_memory(
        &pre,
        &block,
        chain_id,
        &MemoryTx {
            caller: facts.sender,
            to: facts.to,
            value: facts.value,
            data: facts.data.clone(),
            nonce: facts.nonce,
            gas_limit: facts.gas_limit,
            gas_price: effective,
            access_list: facts.access_list.clone(),
        },
    );
    let (gas_used, logs) = match run.outcome {
        MemoryOutcome::Refused(reason) => return Ok(refused(post, Layer::Evm, &reason)),
        MemoryOutcome::Failed(reason) => {
            return Err(Failure::new(
                FailKind::Outcome,
                format!("revm failed while running: {reason}"),
            ));
        }
        MemoryOutcome::Ran {
            status,
            gas_used,
            logs,
            ..
        } => {
            if let Some(exception) = &post.expect_exception {
                return Err(Failure::new(
                    FailKind::Outcome,
                    format!(
                        "{exception} was expected, but the transaction ran ({status:?}, {gas_used} gas)"
                    ),
                ));
            }
            (gas_used, logs)
        }
    };

    // M6, step 4: the settlement. `gas_used <= gas_limit`, so `paid <= max_fee`.
    let mut actual: BTreeMap<Address, MemoryAccount> = run.post.into_iter().collect();
    let paid = u128::from(gas_used)
        .checked_mul(effective)
        .filter(|paid| *paid <= facts.max_fee)
        .ok_or_else(|| {
            Failure::new(
                FailKind::Outcome,
                format!("{gas_used} gas at {effective} costs more than the reservation"),
            )
        })?;
    let sender = actual.entry(facts.sender).or_default();
    sender.balance = sender
        .balance
        .checked_add(U256::from(facts.max_fee - paid))
        .ok_or("the sender's balance overflows")?;
    let reward = u128::from(gas_used)
        .checked_mul(effective - u128::from(base_fee))
        .ok_or("the coinbase's reward overflows")?;
    if reward > 0 {
        let beneficiary = actual.entry(coinbase).or_default();
        beneficiary.balance = beneficiary
            .balance
            .checked_add(U256::from(reward))
            .ok_or("the coinbase's balance overflows")?;
    }

    // The comparison.
    let expected = accounts(&post.state)?;
    let mut problems = state_differences(&expected, &actual);
    let want_logs =
        B256::from_str(&post.logs).map_err(|error| format!("bad logs hash: {error}"))?;
    let got_logs = logs_hash(&logs);
    let kind = if want_logs == got_logs {
        FailKind::State
    } else {
        problems.push(format!("logs hash expected {want_logs} actual {got_logs}"));
        FailKind::Logs
    };
    if problems.is_empty() {
        Ok(Bucket::Pass)
    } else {
        Err(Failure::new(kind, problems.join("; ")))
    }
}

/// An EIP-7702 delegation designator: `0xef0100` and a 20-byte address (23 bytes).
fn is_delegation_designator(code: &[u8]) -> bool {
    code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00])
}

fn run_case(unit: &FxUnit, post: &FxPost) -> Bucket {
    guarded(|| try_case(unit, post).unwrap_or_else(Bucket::Fail))
}

/// `case`'s bucket; a panic in it is a failure of the case (with the panic's message), so the
/// run reports which case it was.
fn guarded(case: impl FnOnce() -> Bucket) -> Bucket {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(case)).unwrap_or_else(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .map(|message| (*message).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "a panic with no message".to_string());
        Bucket::Fail(Failure::new(
            FailKind::Panic,
            format!("the case panicked: {message}"),
        ))
    })
}

// -------------------------------------------------------------------------------------------
// The skip list.

struct SkipEntry {
    /// A substring of the case id (`path::name#index`): a file name, a directory, a case.
    entry: String,
    /// What the listed case must still do.
    expect: Expect,
    reason: String,
}

/// The outcome a listed case must still have, or the entry is stale (or, for another kind of
/// failure, the case is a failure: the entry hides nothing else).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// It fails with this kind (`post-state` by default, `logs` or `outcome` when the entry says).
    Fail(FailKind),
    /// The RLP layer refuses it with `GasLimitBelowAuthenticationGas`.
    AuthenticationGas,
}

impl Expect {
    fn describe(self) -> String {
        match self {
            Self::Fail(kind) => format!("a {} failure", kind.name()),
            Self::AuthenticationGas => "R3's authentication-gas refusal".to_string(),
        }
    }
}

fn parse_skip_list(text: &str) -> Vec<SkipEntry> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let parts: Vec<&str> = line.split('|').map(str::trim).collect();
            let (entry, expect, reason) = match parts[..] {
                [entry, reason] | [entry, "post-state", reason] => {
                    (entry, Expect::Fail(FailKind::State), reason)
                }
                [entry, "logs", reason] => (entry, Expect::Fail(FailKind::Logs), reason),
                [entry, "outcome", reason] => (entry, Expect::Fail(FailKind::Outcome), reason),
                [entry, "rlp-authentication-gas", reason] => {
                    (entry, Expect::AuthenticationGas, reason)
                }
                _ => panic!("bad skip list line: {line}"),
            };
            SkipEntry {
                entry: entry.to_string(),
                expect,
                reason: reason.to_string(),
            }
        })
        .collect()
}

// -------------------------------------------------------------------------------------------
// The walk.

struct CaseReport {
    id: String,
    bucket: Bucket,
    /// The skip entry the case matched, if any.
    listed: Option<usize>,
}

#[derive(Default)]
struct FileReport {
    cases: Vec<CaseReport>,
    /// Post entries of another fork than Prague (ignored).
    other_forks: usize,
}

/// Every case of one file's text; `name` is the file's path relative to the fixtures directory.
fn run_text(name: &str, text: &str, skips: &[SkipEntry]) -> FileReport {
    let mut report = FileReport::default();
    let suite: BTreeMap<String, FxUnit> = match serde_json::from_str(text) {
        Ok(suite) => suite,
        Err(error) => {
            report.cases.push(CaseReport {
                id: name.to_string(),
                bucket: Bucket::Fail(Failure::new(
                    FailKind::File,
                    format!("the file does not parse: {error}"),
                )),
                listed: None,
            });
            return report;
        }
    };
    for (unit_name, unit) in &suite {
        for (fork, posts) in &unit.post {
            if fork != "Prague" {
                report.other_forks = report.other_forks.saturating_add(posts.len());
                continue;
            }
            for (index, post) in posts.iter().enumerate() {
                let id = format!("{name}::{unit_name}#{index}");
                let listed = skips.iter().position(|skip| id.contains(&skip.entry));
                let bucket = run_case(unit, post);
                report.cases.push(CaseReport { id, bucket, listed });
            }
        }
    }
    report
}

fn json_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    for path in entries {
        if path.is_dir() {
            json_files(&path, out)?;
        } else if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Runs the files in parallel; the reports come back in the files' (sorted) order.
fn run_files(root: &Path, files: &[PathBuf], skips: &[SkipEntry]) -> Vec<FileReport> {
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, FileReport)>> = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(files.len().max(1));
    std::thread::scope(|scope| {
        for number in 0..threads {
            let worker = || {
                let mut mine = Vec::new();
                loop {
                    let index = next.fetch_add(1, Ordering::SeqCst);
                    let Some(path) = files.get(index) else { break };
                    let name = path
                        .strip_prefix(root)
                        .unwrap_or(path)
                        .to_string_lossy()
                        .into_owned();
                    let report = match std::fs::read_to_string(path) {
                        Ok(text) => run_text(&name, &text, skips),
                        Err(error) => FileReport {
                            cases: vec![CaseReport {
                                id: name,
                                bucket: Bucket::Fail(Failure::new(
                                    FailKind::File,
                                    format!("the file cannot be read: {error}"),
                                )),
                                listed: None,
                            }],
                            other_forks: 0,
                        },
                    };
                    mine.push((index, report));
                }
                if let Ok(mut done) = done.lock() {
                    done.append(&mut mine);
                }
            };
            std::thread::Builder::new()
                .name(format!("state-tests-{number}"))
                .stack_size(16 * 1024 * 1024)
                .spawn_scoped(scope, worker)
                .expect("a thread spawns");
        }
    });
    let mut done = done
        .into_inner()
        .expect("no worker panicked holding the lock");
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, report)| report).collect()
}

// -------------------------------------------------------------------------------------------
// The summary.

struct Summary {
    total: usize,
    other_forks: usize,
    buckets: BTreeMap<String, usize>,
    /// `REFUSED` cases by layer and `expectException`.
    refusals: BTreeMap<(Layer, String), usize>,
    /// Per skip entry: the cases it matched.
    listed: Vec<usize>,
    /// Failures, in case order, with the stale skip entries.
    failures: Vec<String>,
}

fn summarize(files: &[FileReport], skips: &[SkipEntry]) -> Summary {
    let mut summary = Summary {
        total: 0,
        other_forks: 0,
        buckets: BTreeMap::new(),
        refusals: BTreeMap::new(),
        listed: vec![0; skips.len()],
        failures: Vec::new(),
    };
    for file in files {
        summary.other_forks += file.other_forks;
        for case in &file.cases {
            summary.total += 1;
            let bucket = match (case.listed, &case.bucket) {
                // A file-level failure is never skipped, whatever it matches.
                (_, Bucket::Fail(failure)) if failure.kind == FailKind::File => case.bucket.clone(),
                // A listed case must still do what its entry says: it is skipped for that. A
                // failure of another kind is a failure.
                (Some(entry), Bucket::Fail(failure)) => {
                    summary.listed[entry] += 1;
                    if skips[entry].expect == Expect::Fail(failure.kind) {
                        Bucket::Skip(format!("listed: {}", skips[entry].reason))
                    } else {
                        Bucket::Fail(Failure::new(
                            failure.kind,
                            format!(
                                "{:?} lists this case, expecting {}, but it fails with a \
                                 different kind ({}): {}",
                                skips[entry].entry,
                                skips[entry].expect.describe(),
                                failure.kind.name(),
                                failure.message
                            ),
                        ))
                    }
                }
                (Some(entry), Bucket::AuthenticationGas(_))
                    if skips[entry].expect == Expect::AuthenticationGas =>
                {
                    summary.listed[entry] += 1;
                    Bucket::Skip(format!("listed: {}", skips[entry].reason))
                }
                (Some(entry), other) => {
                    summary.listed[entry] += 1;
                    Bucket::Fail(Failure::new(
                        FailKind::Outcome,
                        format!(
                            "the skip list is stale: {:?} lists this case, which is now {}",
                            skips[entry].entry,
                            other.label()
                        ),
                    ))
                }
                (None, Bucket::AuthenticationGas(message)) => Bucket::Fail(Failure::new(
                    FailKind::Outcome,
                    format!("the rlp layer refused a valid transaction: {message}"),
                )),
                (None, other) => other.clone(),
            };
            if let Bucket::Refused { layer, exception } = &bucket {
                *summary
                    .refusals
                    .entry((*layer, exception.clone()))
                    .or_default() += 1;
            }
            *summary.buckets.entry(bucket.label()).or_default() += 1;
            if let Bucket::Fail(failure) = &bucket {
                summary.failures.push(format!(
                    "{} [{}]: {}",
                    case.id,
                    failure.kind.name(),
                    failure.message
                ));
            }
        }
    }
    for (skip, count) in skips.iter().zip(&summary.listed) {
        if *count == 0 {
            summary.failures.push(format!(
                "the skip list is stale: {:?} matches no case",
                skip.entry
            ));
        }
    }
    summary
}

/// The pinned table's text for `total` cases in `buckets`: `total | N`, then `count | bucket`.
fn render_table(total: usize, buckets: &BTreeMap<String, usize>) -> String {
    let mut out = format!("total | {total}\n");
    for (label, count) in buckets {
        out.push_str(&format!("{count} | {label}\n"));
    }
    out
}

/// Parses [`EXPECTED_TABLE`]'s format (`#` starts a comment) into the table it renders.
fn parse_table(text: &str) -> Result<String, String> {
    let mut total = None;
    let mut buckets = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (left, right) = line
            .split_once(" | ")
            .ok_or_else(|| format!("bad line in the expected table: {line}"))?;
        if left == "total" {
            total = Some(
                right
                    .parse::<usize>()
                    .map_err(|error| format!("bad total {right:?}: {error}"))?,
            );
        } else {
            let count = left
                .parse::<usize>()
                .map_err(|error| format!("bad count {left:?}: {error}"))?;
            buckets.insert(right.to_string(), count);
        }
    }
    let total = total.ok_or("the expected table has no total")?;
    Ok(render_table(total, &buckets))
}

/// Whether the run's total and bucket table are the pinned ones; the error shows both.
fn check_pinned(summary: &Summary, expected: &str) -> Result<(), String> {
    let actual = render_table(summary.total, &summary.buckets);
    let wanted = parse_table(expected)?;
    if actual == wanted {
        Ok(())
    } else {
        Err(format!(
            "the run is not the pinned one (tests/state_tests/expected.txt). A fixture or a \
             behaviour change must update that table deliberately.\nexpected:\n{wanted}\nactual:\n{actual}"
        ))
    }
}

fn print_summary(summary: &Summary, skips: &[SkipEntry]) {
    println!("state tests: {} Prague cases", summary.total);
    println!("not Prague, ignored: {} post entries", summary.other_forks);
    println!("buckets:");
    for (label, count) in &summary.buckets {
        println!("  {count:6}  {label}");
    }
    println!("refusals by layer and expectException:");
    for ((layer, exception), count) in &summary.refusals {
        println!("  {count:6}  {}  {exception}", layer.name());
    }
    println!("skip list ({} entries):", skips.len());
    for (skip, count) in skips.iter().zip(&summary.listed) {
        println!("  {count:6}  {}  | {}", skip.entry, skip.reason);
    }
}

// -------------------------------------------------------------------------------------------
// The tests.

/// The fixtures directory from `SELENDRA_STATE_TESTS`'s value: unset and empty (a failed fetch
/// script gives an empty one) are refused alike.
fn fixtures_dir(value: Option<String>) -> Result<PathBuf, String> {
    match value {
        Some(dir) if !dir.is_empty() => Ok(PathBuf::from(dir)),
        _ => Err(
            "SELENDRA_STATE_TESTS is not set: it is the `state_tests` directory of the EEST \
                  fixtures. Run `make state-tests`, which fetches them and runs this test"
                .to_string(),
        ),
    }
}

/// The Ethereum state tests (see the module documentation). Needs `SELENDRA_STATE_TESTS`.
#[test]
#[ignore = "needs the EEST fixtures: make state-tests"]
fn ethereum_state_tests() {
    let root = fixtures_dir(std::env::var("SELENDRA_STATE_TESTS").ok())
        .unwrap_or_else(|message| panic!("{message}"));
    let skips = parse_skip_list(SKIP_LIST);
    let mut files = Vec::new();
    json_files(&root, &mut files).unwrap_or_else(|error| panic!("cannot read {root:?}: {error}"));
    assert!(!files.is_empty(), "no fixture files under {root:?}");

    let started = Instant::now();
    let reports = run_files(&root, &files, &skips);
    let summary = summarize(&reports, &skips);
    println!("{} files in {:.1?}", files.len(), started.elapsed());
    print_summary(&summary, &skips);

    assert!(summary.total > 0, "no Prague case ran: the run is vacuous");
    for failure in summary.failures.iter().take(100) {
        println!("FAIL {failure}");
    }
    assert!(
        summary.failures.is_empty(),
        "{} failures (the first 100 are above)",
        summary.failures.len()
    );
    if let Err(message) = check_pinned(&summary, EXPECTED_TABLE) {
        panic!("{message}");
    }
}

/// The runner's own logic over hand-written fixtures: no download.
mod unit {
    use alloy_primitives::{Address, Bytes, U256, hex};
    use selendra_evm::test_utils::{RlpRefusalKind, check_rlp_transaction};
    use selendra_evm::{MAX_ACCESS_LIST_ADDRESSES, MAX_CALL_DATA_BYTES};

    use super::eth::{Kind, P, Signable, address_of, eip1559, legacy, secret};
    use super::{
        Bucket, CaseReport, EXPECTED_TABLE, FailKind, FileReport, Layer, check_pinned,
        fixtures_dir, guarded, parse_skip_list, parse_table, run_text, summarize,
    };

    /// `keccak256(rlp([]))`: the logs hash of a transaction that logs nothing.
    const NO_LOGS: &str = "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347";
    /// `PUSH1 1 PUSH1 0 SSTORE STOP`.
    const STORE_ONE: &str = "0x600160005500";
    const CONTRACT: &str = "0x00000000000000000000000000000000000c0de1";
    const COINBASE: &str = "0x00000000000000000000000000000000000c01b0";
    const BALANCE: u128 = 1_000_000_000_000_000_000;
    const BASE_FEE: u128 = 7;
    const PRICE: u128 = 10;
    const VALUE: u128 = 5;
    /// The gas of the call: 21,000 intrinsic, two `PUSH1` (3 each) and a cold `SSTORE` of a
    /// zero slot to non-zero (20,000 and 2,100 for the cold slot).
    const GAS_USED: u128 = 21_000 + 3 + 3 + 20_000 + 2_100;
    const INTRINSIC_GAS_TOO_LOW: &str = "TransactionException.INTRINSIC_GAS_TOO_LOW";

    /// The parameters of a protected legacy call of the contract with `value`.
    fn params(gas_limit: u64) -> P {
        let mut p = P::new(Kind::Legacy);
        p.gas_limit = gas_limit;
        p.price = PRICE;
        p.to = Some(hex::decode(CONTRACT).unwrap().try_into().unwrap());
        p.value = VALUE;
        p
    }

    fn hex_of(raw: Vec<u8>) -> String {
        format!("0x{}", hex::encode(raw))
    }

    /// The transaction the fixtures run: a protected legacy call of the contract.
    fn signed(gas_limit: u64) -> String {
        hex_of(
            legacy(&params(gas_limit), Some(1))
                .finish(Some(secret(1)), None)
                .raw,
        )
    }

    fn sender() -> Address {
        Address::from(address_of(secret(1)))
    }

    fn hexn(value: u128) -> String {
        format!("{value:#x}")
    }

    /// The prices the fixture's transaction carries.
    #[derive(Clone, Copy)]
    enum Fees {
        /// `gasPrice`.
        Price(u128),
        /// `maxFeePerGas` and `maxPriorityFeePerGas`.
        Dynamic { max: u128, priority: u128 },
    }

    /// One fixture of one unit and one Prague case: the defaults are the passing legacy call.
    struct Unit {
        raw: String,
        fees: Fees,
        gas_limit: u64,
        base_fee: u128,
        sender_balance: u128,
        sender_code: String,
        exception: Option<&'static str>,
        logs: &'static str,
        /// The sender's expected balance.
        post_sender: u128,
        /// The coinbase's expected balance.
        post_coinbase: u128,
    }

    impl Unit {
        fn call(gas_limit: u64) -> Self {
            Self {
                raw: signed(gas_limit),
                fees: Fees::Price(PRICE),
                gas_limit,
                base_fee: BASE_FEE,
                sender_balance: BALANCE,
                sender_code: "0x".to_string(),
                exception: None,
                logs: NO_LOGS,
                post_sender: BALANCE - VALUE - GAS_USED * PRICE,
                post_coinbase: GAS_USED * (PRICE - BASE_FEE),
            }
        }

        fn render(&self) -> String {
            let sender = sender();
            let exception = self
                .exception
                .map_or(String::new(), |e| format!(r#""expectException": "{e}","#));
            let fees = match self.fees {
                Fees::Price(price) => format!(r#""gasPrice": "{}","#, hexn(price)),
                Fees::Dynamic { max, priority } => format!(
                    r#""maxFeePerGas": "{}", "maxPriorityFeePerGas": "{}","#,
                    hexn(max),
                    hexn(priority)
                ),
            };
            format!(
                r#"{{"case": {{
  "env": {{
    "currentCoinbase": "{COINBASE}", "currentGasLimit": "0x07270e00", "currentNumber": "0x01",
    "currentTimestamp": "0x03e8", "currentRandom": "0x00", "currentDifficulty": "0x00",
    "currentBaseFee": "{}", "currentExcessBlobGas": "0x00"
  }},
  "pre": {{
    "{sender}": {{"nonce": "0x00", "balance": "{}", "code": "{}", "storage": {{}}}},
    "{CONTRACT}": {{"nonce": "0x01", "balance": "0x00", "code": "{STORE_ONE}", "storage": {{}}}}
  }},
  "transaction": {{
    "nonce": "0x00", {fees} "gasLimit": ["{}"], "to": "{CONTRACT}",
    "value": ["{}"], "data": ["0x"], "sender": "{sender}", "secretKey": "0x01"
  }},
  "post": {{"Prague": [{{
    {exception}
    "hash": "0x00", "logs": "{}", "txbytes": "{}",
    "indexes": {{"data": 0, "gas": 0, "value": 0}},
    "state": {{
      "{sender}": {{"nonce": "0x01", "balance": "{}", "code": "0x", "storage": {{}}}},
      "{CONTRACT}": {{"nonce": "0x01", "balance": "{}", "code": "{STORE_ONE}",
        "storage": {{"0x00": "0x01"}}}},
      "{COINBASE}": {{"nonce": "0x00", "balance": "{}", "code": "0x", "storage": {{}}}}
    }}
  }}]}},
  "config": {{"chainid": "0x01"}}
}}}}"#,
                hexn(self.base_fee),
                hexn(self.sender_balance),
                self.sender_code,
                hexn(u128::from(self.gas_limit)),
                hexn(VALUE),
                self.logs,
                self.raw,
                hexn(self.post_sender),
                hexn(VALUE),
                hexn(self.post_coinbase),
            )
        }
    }

    /// A fixture of the passing call at `gas_limit`. `post_sender` is the sender's expected
    /// balance, `exception` the expected exception.
    fn fixture(gas_limit: u64, post_sender: u128, exception: Option<&'static str>) -> String {
        Unit {
            exception,
            post_sender,
            ..Unit::call(gas_limit)
        }
        .render()
    }

    fn passing() -> String {
        Unit::call(100_000).render()
    }

    fn buckets(report: &FileReport) -> Vec<&Bucket> {
        report.cases.iter().map(|case| &case.bucket).collect()
    }

    /// The only bucket of a one-case report.
    fn only(text: &str) -> Bucket {
        let report = run_text("unit.json", text, &[]);
        let [bucket] = buckets(&report)[..] else {
            panic!("expected one case: {:?}", buckets(&report));
        };
        bucket.clone()
    }

    fn refused(layer: Layer, exception: &str) -> Bucket {
        Bucket::Refused {
            layer,
            exception: exception.to_string(),
        }
    }

    #[test]
    fn a_call_that_writes_storage_passes() {
        let sender_after = BALANCE - VALUE - GAS_USED * PRICE;
        let report = run_text("unit.json", &fixture(100_000, sender_after, None), &[]);
        assert_eq!(buckets(&report), [&Bucket::Pass]);
        assert_eq!(report.cases[0].id, "unit.json::case#0");
    }

    #[test]
    fn a_changed_balance_fails() {
        let sender_after = BALANCE - VALUE - GAS_USED * PRICE + 1;
        let report = run_text("unit.json", &fixture(100_000, sender_after, None), &[]);
        let [Bucket::Fail(failure)] = buckets(&report)[..] else {
            panic!("expected one failure: {:?}", buckets(&report));
        };
        assert_eq!(failure.kind, FailKind::State);
        assert!(
            failure.message.contains(&sender().to_string())
                && failure.message.contains("balance expected"),
            "{}",
            failure.message
        );
    }

    /// P7-79: the layer is asserted exactly. 20,999 gas is below a transfer's intrinsic gas, but
    /// above the authentication's: R3 passes it and revm's validation refuses it.
    #[test]
    fn an_intrinsic_gas_failure_is_refused_by_the_evm_layer() {
        assert_eq!(
            only(&fixture(20_999, BALANCE, Some(INTRINSIC_GAS_TOO_LOW))),
            refused(Layer::Evm, INTRINSIC_GAS_TOO_LOW)
        );
    }

    /// P7-79: a sender with code (EIP-3607) is refused by revm, not by R3.
    #[test]
    fn a_sender_with_code_is_refused_by_the_evm_layer() {
        let exception = "TransactionException.SENDER_NOT_EOA";
        let unit = Unit {
            sender_code: "0x00".to_string(),
            exception: Some(exception),
            ..Unit::call(100_000)
        };
        assert_eq!(only(&unit.render()), refused(Layer::Evm, exception));
    }

    /// P7-85: only a delegation designator (`0xef0100` and an address) is skipped; the lone byte
    /// `0xef` (`undefinedOpcodeFirstByte`) runs.
    #[test]
    fn only_a_delegation_designator_is_skipped() {
        let designator = Unit {
            sender_code: format!("0xef0100{}", "11".repeat(20)),
            ..Unit::call(100_000)
        };
        assert!(
            matches!(only(&designator.render()), Bucket::Skip(reason) if reason.contains("delegation")),
        );
        let exception = "TransactionException.SENDER_NOT_EOA";
        let lone = Unit {
            sender_code: "0xef".to_string(),
            exception: Some(exception),
            ..Unit::call(100_000)
        };
        assert_eq!(only(&lone.render()), refused(Layer::Evm, exception));
    }

    /// P7-79: R3's refusals with an expected exception are the `rlp` layer's.
    #[test]
    fn an_unprotected_legacy_transaction_with_an_exception_is_refused_by_the_rlp_layer() {
        let exception = "TransactionException.TYPE_NOT_SUPPORTED";
        let raw = hex_of(
            legacy(&params(100_000), None)
                .finish(Some(secret(1)), None)
                .raw,
        );
        let unit = Unit {
            raw,
            exception: Some(exception),
            ..Unit::call(100_000)
        };
        assert_eq!(only(&unit.render()), refused(Layer::Rlp, exception));
    }

    /// P7-79: a legacy transaction without EIP-155 that the fixture expects to succeed.
    #[test]
    fn an_unprotected_legacy_transaction_is_refused_by_design() {
        let unit = Unit {
            raw: hex_of(
                legacy(&params(100_000), None)
                    .finish(Some(secret(1)), None)
                    .raw,
            ),
            ..Unit::call(100_000)
        };
        assert_eq!(
            only(&unit.render()),
            Bucket::ByDesign(super::UNPROTECTED_LEGACY)
        );
    }

    /// P7-79: call data and an access list above S5's bounds that the fixture expects to succeed.
    #[test]
    fn s5_bounds_are_refused_by_design() {
        let mut data = params(100_000);
        data.data = vec![0; MAX_CALL_DATA_BYTES + 1];
        let mut list = params(100_000);
        list.kind = Kind::Eip1559;
        list.access = (0..=MAX_ACCESS_LIST_ADDRESSES)
            .map(|index| {
                let mut address = [0u8; 20];
                address[18..].copy_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
                (address, Vec::new())
            })
            .collect();
        for raw in [
            hex_of(legacy(&data, Some(1)).finish(Some(secret(1)), None).raw),
            hex_of(eip1559(&list, 1).finish(Some(secret(1)), None).raw),
        ] {
            let unit = Unit {
                raw,
                ..Unit::call(100_000)
            };
            assert_eq!(only(&unit.render()), Bucket::ByDesign(super::S5_BOUNDS));
        }
    }

    /// P7-79: a sender whose balance is below `gas_limit × max_fee_per_gas` is refused by the fee
    /// layer (and a valid transaction refused there is a failure).
    #[test]
    fn a_balance_below_the_reservation_is_refused_by_the_fee_layer() {
        let exception = "TransactionException.INSUFFICIENT_ACCOUNT_FUNDS";
        let mut p = params(100_000);
        // 100,000 gas at 10^14: 10^19, above the balance of 10^18.
        p.price = 100_000_000_000_000;
        let raw = hex_of(legacy(&p, Some(1)).finish(Some(secret(1)), None).raw);
        let unit = Unit {
            raw,
            fees: Fees::Price(p.price),
            exception: Some(exception),
            ..Unit::call(100_000)
        };
        assert_eq!(only(&unit.render()), refused(Layer::Fee, exception));
        let valid = Unit {
            exception: None,
            ..unit
        };
        assert!(matches!(only(&valid.render()), Bucket::Fail(failure)
                if failure.kind == FailKind::Outcome && failure.message.contains("fee layer")),);
    }

    /// P7-79: `max_fee_per_gas` below the base fee is refused by the fee layer.
    #[test]
    fn a_max_fee_below_the_base_fee_is_refused_by_the_fee_layer() {
        let exception = "TransactionException.INSUFFICIENT_MAX_FEE_PER_GAS";
        let mut p = params(100_000);
        p.price = BASE_FEE - 1;
        let raw = hex_of(legacy(&p, Some(1)).finish(Some(secret(1)), None).raw);
        let unit = Unit {
            raw,
            fees: Fees::Price(p.price),
            exception: Some(exception),
            ..Unit::call(100_000)
        };
        assert_eq!(only(&unit.render()), refused(Layer::Fee, exception));
    }

    /// P7-79: the settlement refunds an EIP-1559 transaction the difference between its
    /// reservation (`gas_limit × max_fee_per_gas`) and `gas_used × effective`, and pays the
    /// coinbase `gas_used × (effective - base_fee)`: the expected state is computed by hand.
    #[test]
    fn an_eip1559_transaction_is_refunded_down_to_the_effective_price() {
        const MAX_FEE: u128 = 100;
        const PRIORITY: u128 = 2;
        // `min(max_fee, base_fee + priority)`.
        const EFFECTIVE: u128 = BASE_FEE + PRIORITY;
        let mut p = params(100_000);
        p.kind = Kind::Eip1559;
        p.price = MAX_FEE;
        p.priority = PRIORITY;
        let raw = hex_of(eip1559(&p, 1).finish(Some(secret(1)), None).raw);
        let unit = Unit {
            raw,
            fees: Fees::Dynamic {
                max: MAX_FEE,
                priority: PRIORITY,
            },
            post_sender: BALANCE - VALUE - GAS_USED * EFFECTIVE,
            post_coinbase: GAS_USED * PRIORITY,
            ..Unit::call(100_000)
        };
        assert_eq!(only(&unit.render()), Bucket::Pass);
        // Not refunded at `max_fee_per_gas`: that state is a failure.
        let unrefunded = Unit {
            post_sender: BALANCE - VALUE - GAS_USED * MAX_FEE,
            ..unit
        };
        assert!(matches!(only(&unrefunded.render()), Bucket::Fail(_)));
    }

    #[test]
    fn a_gas_limit_above_the_cap_is_refused_by_design() {
        let report = run_text("unit.json", &fixture((1 << 24) + 1, BALANCE, None), &[]);
        assert_eq!(
            buckets(&report),
            [&Bucket::ByDesign(super::GAS_LIMIT_ABOVE_MAX)]
        );
    }

    #[test]
    fn an_expected_exception_that_does_not_happen_fails() {
        let report = run_text(
            "unit.json",
            &fixture(
                100_000,
                BALANCE - VALUE - GAS_USED * PRICE,
                Some(INTRINSIC_GAS_TOO_LOW),
            ),
            &[],
        );
        let [Bucket::Fail(failure)] = buckets(&report)[..] else {
            panic!("expected one failure: {:?}", buckets(&report));
        };
        assert_eq!(failure.kind, FailKind::Outcome);
        assert!(
            failure
                .message
                .contains("was expected, but the transaction ran"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn a_listed_case_must_still_fail() {
        let skips = parse_skip_list("# a comment\n\nunit.json::case | a known divergence\n");
        // It passes: the entry is stale.
        let reports = [run_text("unit.json", &passing(), &skips)];
        let summary = summarize(&reports, &skips);
        assert_eq!(summary.failures.len(), 1, "{:?}", summary.failures);
        assert!(
            summary.failures[0].contains("stale"),
            "{:?}",
            summary.failures
        );
        // It fails by a different post-state: it is skipped.
        let failing = fixture(100_000, BALANCE, None);
        let reports = [run_text("unit.json", &failing, &skips)];
        let summary = summarize(&reports, &skips);
        assert!(summary.failures.is_empty(), "{:?}", summary.failures);
        assert_eq!(summary.buckets.len(), 1);
        assert_eq!(summary.listed, [1]);
    }

    /// P7-77: an entry skips the kind of failure it expects and no other: a case listed for a
    /// post-state difference that fails by its outcome or its logs is a failure.
    #[test]
    fn a_listed_case_that_fails_another_way_is_a_failure() {
        // The transaction ran but an exception was expected: an outcome failure.
        let outcome = fixture(
            100_000,
            BALANCE - VALUE - GAS_USED * PRICE,
            Some(INTRINSIC_GAS_TOO_LOW),
        );
        // The state is right and the logs hash is wrong: a logs failure.
        let logs = Unit {
            logs: "0x0000000000000000000000000000000000000000000000000000000000000000",
            ..Unit::call(100_000)
        }
        .render();
        for (text, own, other) in [(&outcome, "outcome", "logs"), (&logs, "logs", "outcome")] {
            let default = parse_skip_list("unit.json::case | a known divergence\n");
            let summary = summarize(&[run_text("unit.json", text, &default)], &default);
            assert_eq!(summary.failures.len(), 1, "{:?}", summary.failures);
            assert!(
                summary.failures[0].contains("different kind") && summary.failures[0].contains(own),
                "{:?}",
                summary.failures
            );
            assert_eq!(summary.buckets.get("FAIL"), Some(&1));
            // Named by its own kind it is skipped; named by another it is still a failure.
            let named = parse_skip_list(&format!("unit.json::case | {own} | why\n"));
            let summary = summarize(&[run_text("unit.json", text, &named)], &named);
            assert!(summary.failures.is_empty(), "{:?}", summary.failures);
            let wrong = parse_skip_list(&format!("unit.json::case | {other} | why\n"));
            let summary = summarize(&[run_text("unit.json", text, &wrong)], &wrong);
            assert_eq!(summary.failures.len(), 1, "{:?}", summary.failures);
        }
    }

    /// P7-77: a file that does not parse (its id is the bare file name) is never skipped, even by
    /// an entry naming the file or one that matched the case.
    #[test]
    fn a_file_level_failure_is_never_skipped() {
        let skips = parse_skip_list("unit.json | a known divergence\n");
        let reports = [run_text("unit.json", "{", &skips)];
        assert_eq!(reports[0].cases[0].listed, None);
        let summary = summarize(&reports, &skips);
        assert_eq!(summary.buckets.get("FAIL"), Some(&1));
        assert!(
            summary
                .failures
                .iter()
                .any(|failure| failure.starts_with("unit.json [file]: the file does not parse")),
            "{:?}",
            summary.failures
        );
        // Even one that is marked as listed.
        let forced = [FileReport {
            cases: vec![CaseReport {
                id: "unit.json".to_string(),
                bucket: reports[0].cases[0].bucket.clone(),
                listed: Some(0),
            }],
            other_forks: 0,
        }];
        let summary = summarize(&forced, &skips);
        assert_eq!(summary.buckets.get("FAIL"), Some(&1));
        assert!(
            !summary
                .buckets
                .keys()
                .any(|label| label.starts_with("SKIP"))
        );
    }

    #[test]
    fn an_entry_that_matches_nothing_is_stale() {
        let skips = parse_skip_list("other.json | no such file\n");
        let reports = [run_text("unit.json", &passing(), &skips)];
        let summary = summarize(&reports, &skips);
        assert_eq!(summary.failures.len(), 1);
        assert!(summary.failures[0].contains("matches no case"));
    }

    #[test]
    fn a_file_that_does_not_parse_fails() {
        let report = run_text("broken.json", "{", &[]);
        assert!(
            matches!(buckets(&report)[..], [Bucket::Fail(failure)] if failure.kind == FailKind::File)
        );
    }

    #[test]
    fn a_skip_entry_can_expect_the_authentication_gas_refusal() {
        let skips = parse_skip_list(
            "a | why\nb | rlp-authentication-gas | why not\nc | logs | l\nd | outcome | o\n",
        );
        assert_eq!(skips.len(), 4);
        assert!(skips[0].expect == super::Expect::Fail(FailKind::State));
        assert!(skips[1].expect == super::Expect::AuthenticationGas);
        assert_eq!(skips[1].reason, "why not");
        assert!(skips[2].expect == super::Expect::Fail(FailKind::Logs));
        assert!(skips[3].expect == super::Expect::Fail(FailKind::Outcome));
    }

    /// A valid transaction whose gas limit (25,000: the exact intrinsic gas of 1,000 zero bytes of
    /// call data) is below the authentication's own gas.
    fn authentication_gas_case() -> String {
        let mut p = params(25_000);
        p.data = vec![0; 1000];
        let raw = legacy(&p, Some(1)).finish(Some(secret(1)), None).raw;
        let refusal = check_rlp_transaction(&raw, 1).unwrap_err();
        assert_eq!(refusal.kind, RlpRefusalKind::BelowAuthenticationGas);
        Unit {
            raw: hex_of(raw),
            ..Unit::call(25_000)
        }
        .render()
    }

    /// P7-79: the `rlp-authentication-gas` path end to end.
    #[test]
    fn the_authentication_gas_refusal_is_skipped_only_when_listed() {
        let skips = parse_skip_list("unit.json::case | rlp-authentication-gas | calibration\n");
        let case = authentication_gas_case();
        // Listed and refused by R3: a skip.
        let summary = summarize(&[run_text("unit.json", &case, &skips)], &skips);
        assert!(summary.failures.is_empty(), "{:?}", summary.failures);
        assert_eq!(
            summary.buckets.get("SKIP(listed: calibration)"),
            Some(&1),
            "{:?}",
            summary.buckets
        );
        // The same case unlisted: a failure.
        let summary = summarize(&[run_text("unit.json", &case, &[])], &[]);
        assert_eq!(summary.failures.len(), 1, "{:?}", summary.failures);
        assert!(
            summary.failures[0].contains("the rlp layer refused a valid transaction"),
            "{:?}",
            summary.failures
        );
        // Listed but not refused by R3: the entry is stale.
        let summary = summarize(&[run_text("unit.json", &passing(), &skips)], &skips);
        assert_eq!(summary.failures.len(), 1, "{:?}", summary.failures);
        assert!(
            summary.failures[0].contains("stale"),
            "{:?}",
            summary.failures
        );
    }

    /// P7-79: with an expected exception the same refusal is the `rlp` layer's.
    #[test]
    fn the_authentication_gas_refusal_with_an_exception_is_the_rlp_layers() {
        let exception = "TransactionException.INTRINSIC_GAS_TOO_LOW";
        let case = authentication_gas_case().replace(
            r#""hash": "0x00""#,
            &format!(r#""expectException": "{exception}", "hash": "0x00""#),
        );
        assert_eq!(only(&case), refused(Layer::Rlp, exception));
    }

    /// P7-80: a Prague case without `currentBaseFee` or `currentRandom` is a failure, not a zero.
    #[test]
    fn a_prague_case_must_carry_the_base_fee_and_the_random() {
        for key in ["currentBaseFee", "currentRandom"] {
            let mut json: serde_json::Value = serde_json::from_str(&passing()).unwrap();
            json["case"]["env"].as_object_mut().unwrap().remove(key);
            let Bucket::Fail(failure) = only(&json.to_string()) else {
                panic!("{key} missing must fail");
            };
            assert_eq!(failure.kind, FailKind::Parse);
            assert!(failure.message.contains(key), "{}", failure.message);
        }
    }

    /// P7-81: a transaction with a value above `u128` that also has call data above S5's bound is
    /// refused for the value (the first check), not labelled as the bound.
    #[test]
    fn a_refusal_is_classified_by_its_own_error() {
        let mut tx = legacy(&params(100_000), Some(1));
        tx.value = U256::MAX;
        tx.input = Bytes::from(vec![0; MAX_CALL_DATA_BYTES + 1]);
        let raw = tx.finish(Some(secret(1)), None).raw;
        let refusal = check_rlp_transaction(&raw, 1).unwrap_err();
        assert!(refusal.message.contains("value"), "{}", refusal.message);
        assert_eq!(refusal.kind, RlpRefusalKind::Other);
        // The bound alone is still the bound.
        let mut tx = legacy(&params(100_000), Some(1));
        tx.input = Bytes::from(vec![0; MAX_CALL_DATA_BYTES + 1]);
        let raw = tx.finish(Some(secret(1)), None).raw;
        let refusal = check_rlp_transaction(&raw, 1).unwrap_err();
        assert_eq!(refusal.kind, RlpRefusalKind::BoundsExceeded);
    }

    /// P7-82: a panic in a case is a failure of that case, with the panic's message.
    #[test]
    fn a_panic_in_a_case_is_a_failure() {
        let Bucket::Fail(failure) = guarded(|| panic!("boom {}", 7)) else {
            panic!("a panic must be a failure");
        };
        assert_eq!(failure.kind, FailKind::Panic);
        assert!(failure.message.contains("boom 7"), "{}", failure.message);
        let Bucket::Fail(failure) = guarded(|| panic!("static boom")) else {
            panic!("a panic must be a failure");
        };
        assert!(
            failure.message.contains("static boom"),
            "{}",
            failure.message
        );
        assert_eq!(guarded(|| Bucket::Pass), Bucket::Pass);
    }

    /// P7-78: the run's total and bucket table must be the pinned ones.
    #[test]
    fn the_pinned_table_is_compared_whole() {
        let reports = [run_text("unit.json", &passing(), &[])];
        let summary = summarize(&reports, &[]);
        assert_eq!(check_pinned(&summary, "# c\ntotal | 1\n1 | PASS\n"), Ok(()));
        for wrong in [
            "total | 2\n1 | PASS\n",
            "total | 1\n1 | PASS\n1 | FAIL\n",
            "total | 1\n0 | PASS\n",
            "total | 1\n",
        ] {
            let message = check_pinned(&summary, wrong).unwrap_err();
            assert!(
                message.contains("expected:") && message.contains("actual:"),
                "{message}"
            );
            assert!(message.contains("total | 1\n1 | PASS\n"), "{message}");
        }
        assert!(check_pinned(&summary, "1 | PASS\n").is_err());
        assert!(parse_table(EXPECTED_TABLE).is_ok());
    }

    /// P7-78: an empty `SELENDRA_STATE_TESTS` is refused as the unset one is.
    #[test]
    fn an_empty_fixtures_directory_is_refused() {
        let unset = fixtures_dir(None).unwrap_err();
        assert_eq!(fixtures_dir(Some(String::new())).unwrap_err(), unset);
        assert!(unset.contains("SELENDRA_STATE_TESTS is not set"));
        assert_eq!(
            fixtures_dir(Some("/x".to_string())).unwrap(),
            std::path::PathBuf::from("/x")
        );
    }
}
