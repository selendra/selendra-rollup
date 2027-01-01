//! The module's genesis: the chain ID, the fork, the settings, the creators list, the
//! predeployed contracts and block 0's header ([`EvmGenesisConfig`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use selendra_governance::Scheduled;
use selendra_interface::common::RollupHeight;
use selendra_modules_api::{ChainInfo, GenesisState, Spec};
use selendra_primitives::EthereumAddress;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hooks::{EVM_GAS_RATIO, evm_base_fee, evm_gas_limit};
use crate::{
    Code, CreationPolicy, EMPTY_TRIE_ROOT, Evm, EvmAccount, EvmConfig, EvmError, EvmFork, EvmHash,
    EvmHeader, LOGS_BLOOM_BYTES, MAX_CODE_SIZE_LIMIT, MIN_CODE_SIZE_LIMIT, PrecompileSet,
    StorageKey, Word,
};

/// The largest chain ID genesis accepts: 4,503,599,627,370,476 = ⌊(2^53 − 39) / 2⌋, the largest
/// chain ID MetaMask accepts. Inferred (the value is the brief's; it is not cited from MetaMask's
/// source): it keeps EIP-155's `v = 2 × chainId + 35 or 36` within a JavaScript safe integer.
pub const MAX_CHAIN_ID: u64 = 4_503_599_627_370_476;

/// The most creators genesis lists.
pub const MAX_GENESIS_CREATORS: usize = 1_024;

/// The most contracts genesis predeploys.
pub const MAX_GENESIS_ACCOUNTS: usize = 1_024;

/// The most storage slots genesis sets, over all predeployed contracts.
pub const MAX_GENESIS_STORAGE_SLOTS: usize = 65_536;

/// The storage of a predeployed contract: slot to value, as a JSON object (`{"0x…": "0x…"}`,
/// both 32-byte hex).
///
/// The JSON decoder refuses a duplicate key (serde's map types keep the last one silently).
/// Genesis refuses it too, for a value built in memory, and refuses a zero value (zero means
/// absent, and the EVM deletes slots it sets to zero, so state stays canonical).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GenesisStorage(pub Vec<(Word, Word)>);

impl Serialize for GenesisStorage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (slot, value) in &self.0 {
            map.serialize_entry(&slot.to_string(), value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for GenesisStorage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StorageVisitor;

        impl<'de> Visitor<'de> for StorageVisitor {
            type Value = GenesisStorage;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object from 32-byte hex slots to 32-byte hex values")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut seen = BTreeSet::new();
                let mut entries = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, Word>()? {
                    let slot: Word = key.parse().map_err(A::Error::custom)?;
                    if !seen.insert(slot) {
                        return Err(A::Error::custom(format!("duplicate storage slot {slot}")));
                    }
                    entries.push((slot, value));
                }
                Ok(GenesisStorage(entries))
            }
        }

        deserializer.deserialize_map(StorageVisitor)
    }
}

impl schemars::JsonSchema for GenesisStorage {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EvmGenesisStorage".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "description": "Storage slots: 32-byte hex slot to non-zero 32-byte hex value.",
            "patternProperties": { "^0x[a-f0-9]{64}$": generator.subschema_for::<Word>() },
            "additionalProperties": false,
        })
    }
}

/// A contract predeployed at genesis (`balance` is not here: SEL comes from the bank's genesis,
/// Phase 7, D5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "EvmGenesisAccount")]
pub struct GenesisAccount {
    /// The contract's address: not in the reserved range `0x…000000`-`0x…ffffff` (the first 17
    /// bytes zero: Ethereum's precompiles and Selendra's, present and future).
    pub address: EthereumAddress,
    /// The contract's nonce, below `u64::MAX` (EIP-2681).
    pub nonce: u64,
    /// The contract's code: not empty, not starting with `0xEF` (what [`Code`] enforces), and at
    /// most the genesis code size limit.
    pub code: Code,
    /// The contract's storage.
    pub storage: GenesisStorage,
}

/// The module's genesis configuration (strict JSON: unknown fields are rejected). Not a consensus
/// type: genesis writes the state it describes (like the price oracle's).
///
/// Networks: chain ID 1961 on every network, devnets included (the replay overlap with the old
/// Selendra mainnet is accepted, Phase 7 plan §8; it is still a genesis value, not a constant);
/// fork `prague`; policy `everyone` on a devnet and `allowlist` on the testnet until Phase 12
/// measures proving cost per EVM gas. Everything is validated before anything is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "EvmGenesisConfig")]
pub struct EvmGenesisConfig {
    /// The chain ID, `1..=`[`MAX_CHAIN_ID`], equal to the chain info's
    /// ([`EvmError::ChainIdMismatch`]; Phase 8, D9). Never changes afterwards (Phase 7, D14).
    pub chain_id: u64,
    /// The fork in effect from the first block (the networks use Prague, D3).
    pub fork: EvmFork,
    /// The beneficiary of blocks (`COINBASE`). Zero is a choice of the network: value sent to
    /// it is stuck (D13).
    pub coinbase: EthereumAddress,
    /// The code size limit in bytes, `24,576..=131,072` (EIP-170 up to `Code`'s cap). The init
    /// code limit is twice it (EIP-3860), derived.
    pub max_code_size: u32,
    /// Who may deploy contracts.
    pub creation_policy: CreationPolicy,
    /// The Selendra precompiles switched on from the first block: a JSON array of names in
    /// increasing tag order, required (`[]` for none). The devnet and the testnet enable
    /// `bank_balance` (`["bank_balance"]`); the governance admin can switch it off later
    /// (`SetPrecompile`), a kill switch.
    pub precompiles: PrecompileSet,
    /// The creators list, at most [`MAX_GENESIS_CREATORS`], no duplicates. Allowed with either
    /// policy (kept for a later switch to `allowlist`).
    pub creators: Vec<EthereumAddress>,
    /// The predeployed contracts, at most [`MAX_GENESIS_ACCOUNTS`] with at most
    /// [`MAX_GENESIS_STORAGE_SLOTS`] slots in all, no duplicate address.
    pub accounts: Vec<GenesisAccount>,
}

/// Whether `address` is in the reserved range: its first 17 bytes are zero (`0x…000000` to
/// `0x…ffffff`): Ethereum's precompiles (`0x0000`-`0xffff`, EIP-1352) and Selendra's
/// (`0x01_0000`-`0xff_ffff`), present and future (S8, M1).
fn is_reserved(address: &EthereumAddress) -> bool {
    address
        .as_ref()
        .get(..EthereumAddress::LENGTH.saturating_sub(3))
        .is_some_and(|prefix| prefix.iter().all(|byte| *byte == 0))
}

impl EvmGenesisConfig {
    /// Checks every rule, in memory.
    ///
    /// # Errors
    /// The first rule broken, naming the rule and the offending entry.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !(1..=MAX_CHAIN_ID).contains(&self.chain_id) {
            anyhow::bail!(
                "chain ID {} is outside the allowed range 1..={MAX_CHAIN_ID}",
                self.chain_id
            );
        }
        if !(MIN_CODE_SIZE_LIMIT..=MAX_CODE_SIZE_LIMIT).contains(&self.max_code_size) {
            anyhow::bail!(
                "code size limit {} is outside the allowed range \
                 {MIN_CODE_SIZE_LIMIT}..={MAX_CODE_SIZE_LIMIT}",
                self.max_code_size
            );
        }
        if self.creators.len() > MAX_GENESIS_CREATORS {
            anyhow::bail!(
                "{} creators is more than the maximum of {MAX_GENESIS_CREATORS}",
                self.creators.len()
            );
        }
        let mut creators = BTreeSet::new();
        for creator in &self.creators {
            if !creators.insert(*creator) {
                anyhow::bail!("duplicate creator {creator}");
            }
        }
        if self.accounts.len() > MAX_GENESIS_ACCOUNTS {
            anyhow::bail!(
                "{} predeployed accounts is more than the maximum of {MAX_GENESIS_ACCOUNTS}",
                self.accounts.len()
            );
        }
        let mut addresses = BTreeSet::new();
        let mut slots = 0usize;
        for account in &self.accounts {
            let address = account.address;
            if !addresses.insert(address) {
                anyhow::bail!("duplicate predeployed address {address}");
            }
            if is_reserved(&address) {
                anyhow::bail!(
                    "predeployed address {address} is in the reserved range 0x…000000 to \
                     0x…ffffff (first 17 bytes zero: Ethereum's and Selendra's precompiles)"
                );
            }
            if account.nonce == u64::MAX {
                anyhow::bail!("predeployed {address}: nonce u64::MAX is not allowed (EIP-2681)");
            }
            let len = account.code.as_bytes().len();
            if !u32::try_from(len).is_ok_and(|len| len <= self.max_code_size) {
                anyhow::bail!(
                    "predeployed {address}: code of {len} bytes is larger than the code size \
                     limit {}",
                    self.max_code_size
                );
            }
            slots = slots.saturating_add(account.storage.0.len());
            if slots > MAX_GENESIS_STORAGE_SLOTS {
                anyhow::bail!(
                    "more than the maximum of {MAX_GENESIS_STORAGE_SLOTS} storage slots in all \
                     (at predeployed {address})"
                );
            }
            let mut seen = BTreeSet::new();
            for (slot, value) in &account.storage.0 {
                if !seen.insert(*slot) {
                    anyhow::bail!("predeployed {address}: duplicate storage slot {slot}");
                }
                if *value == Word::ZERO {
                    anyhow::bail!(
                        "predeployed {address}: storage slot {slot} has the zero value (zero \
                         means absent)"
                    );
                }
            }
        }
        Ok(())
    }
}

impl<S: Spec, C: ChainInfo<S>> Evm<S, C> {
    pub(crate) fn init_module(
        &mut self,
        config: &EvmGenesisConfig,
        state: &mut impl GenesisState<S>,
    ) -> anyhow::Result<()> {
        // Every rule first, before any write (upstream wrote the admin before any check).
        config.validate()?;
        // Then what block 0's header needs: an unavailable value is a genesis error.
        let timestamp = self
            .chain_info
            .block_timestamp(state)
            .ok_or_else(|| anyhow::anyhow!("the chain info's block time is unavailable"))?;
        let price = self
            .chain_info
            .base_fee_per_gas(state)
            .ok_or_else(|| anyhow::anyhow!("the chain info's base fee is unavailable"))?;
        // One chain ID for the whole chain (D9): the chain info's genesis has already run.
        let chain_id = self
            .chain_info
            .chain_id(state)
            .ok_or_else(|| anyhow::anyhow!("the chain info's chain ID is unavailable"))?;
        if chain_id != config.chain_id {
            return Err(anyhow::Error::new(EvmError::ChainIdMismatch {
                evm: config.chain_id,
                chain: chain_id,
            }));
        }

        let params = self
            .fee_params
            .params_at(RollupHeight::new(0), state)
            .map_err(|error| anyhow::anyhow!("the block gas limit is unavailable: {error}"))?;
        let header = EvmHeader {
            parent_hash: EvmHash::default(),
            coinbase: config.coinbase,
            state_root: EvmHash::default(),
            transactions_root: EMPTY_TRIE_ROOT,
            receipts_root: EMPTY_TRIE_ROOT,
            logs_bloom: [0; LOGS_BLOOM_BYTES],
            number: 0,
            gas_limit: evm_gas_limit(params.block_gas_limit().into(), EVM_GAS_RATIO),
            gas_used: 0,
            timestamp,
            prevrandao: EvmHash::default(),
            base_fee: evm_base_fee(price.into(), EVM_GAS_RATIO).ok_or_else(|| {
                anyhow::anyhow!("the chain info's base fee does not fit the EVM's u64 base fee")
            })?,
        };

        // Then the writes, in a fixed order.
        self.chain_id.set(&config.chain_id, state)?;
        self.forks.set(&Scheduled::new(config.fork), state)?;
        self.config.set(
            &EvmConfig {
                coinbase: config.coinbase,
                max_code_size: config.max_code_size,
                creation_policy: config.creation_policy,
                precompiles: config.precompiles,
            },
            state,
        )?;
        let creators: BTreeSet<&EthereumAddress> = config.creators.iter().collect();
        for creator in creators {
            self.creators.set(creator, &(), state)?;
        }
        let accounts: BTreeMap<&EthereumAddress, &GenesisAccount> = config
            .accounts
            .iter()
            .map(|account| (&account.address, account))
            .collect();
        let mut stored_code = BTreeSet::new();
        for (address, account) in accounts {
            let code_hash = account.code.code_hash();
            self.accounts.set(
                address,
                &EvmAccount {
                    nonce: account.nonce,
                    code_hash,
                },
                state,
            )?;
            if stored_code.insert(code_hash) {
                self.code.set(&code_hash, &account.code, state)?;
            }
            let storage: BTreeMap<&Word, &Word> = account
                .storage
                .0
                .iter()
                .map(|(slot, value)| (slot, value))
                .collect();
            for (slot, value) in storage {
                self.storage
                    .set(&StorageKey::new(*address, *slot), value, state)?;
            }
        }
        // Block 0's record is not written here (S9, M12): a native-only write through the metered
        // genesis accessor would charge gas the guest does not. Block 1's begin hook records it
        // when it seals `head`.
        self.head.set(&header, state)?;
        Ok(())
    }
}
