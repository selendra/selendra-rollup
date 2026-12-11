//! `selendra-modules-api`'s types: decoders (borsh, JSON, `FromStr`; no panics, canonical, the
//! same value in every encoding), gas arithmetic (checked per dimension, like `u64`/`u128`
//! arithmetic) and the gas meters (a refused charge changes nothing; `remaining + used ==
//! initial`).
//!
//! Random text almost never carries a valid bech32m checksum or a complete `BlockGasInfo` or
//! `TxDetails` object, so ids and their JSON are also built from the fuzz bytes (`id_strings`,
//! `block_gas_info_json`, `tx_details_json`): well-formed but possibly non-canonical
//! candidates, each checked against an independent oracle.
#![no_main]

use std::io::Read;
use std::str::FromStr;

use libfuzzer_sys::fuzz_target;
use selendra_modules_api::test_utils::{DistinctCostSpec, MockAddress, TestSpec, TestStorage};
use selendra_modules_api::{
    Amount, BasicGasMeter, BlockGasInfo, CallTarget, Gas, GasArray, GasMeter, GasPrice, GasUnit,
    MeteredBorshDeserialize, MeteredBorshDeserializeError, MeteredHasher, MeteredReader, ModuleId,
    NotInstantiable, OperatingMode, Percent, PriorityFeeBips, SequencerType, SlotGasMeter,
    SponsorshipId, TokenId, TxDetails, WorkingSet,
};
use selendra_state::{StateCheckpoint, TxScratchpad};
use sha2::Digest;

fn borsh_canonical<T: borsh::BorshDeserialize + borsh::BorshSerialize>(data: &[u8]) -> Option<T> {
    let value = borsh::from_slice::<T>(data).ok()?;
    assert_eq!(
        borsh::to_vec(&value).unwrap(),
        data,
        "non-canonical borsh accepted"
    );
    Some(value)
}

/// String form: anything accepted must print back as exactly the input.
fn str_canonical<T: FromStr + std::fmt::Display>(s: &str) -> Option<T> {
    let value = T::from_str(s).ok()?;
    assert_eq!(value.to_string(), s, "non-canonical string accepted");
    Some(value)
}

/// JSON: anything accepted must serialize back to the same JSON value (whitespace aside).
fn json_canonical<T: serde::de::DeserializeOwned + serde::Serialize>(s: &str) -> Option<T> {
    let value = serde_json::from_str::<T>(s).ok()?;
    let input: serde_json::Value = serde_json::from_str(s).unwrap();
    assert_eq!(
        serde_json::to_value(&value).unwrap(),
        input,
        "non-canonical JSON accepted"
    );
    Some(value)
}

/// Every encoding of one value decodes to the same value.
fn round_trips<T>(value: &T)
where
    T: borsh::BorshSerialize
        + borsh::BorshDeserialize
        + serde::Serialize
        + serde::de::DeserializeOwned
        + PartialEq
        + std::fmt::Debug,
{
    let bytes = borsh::to_vec(value).unwrap();
    assert_eq!(&borsh::from_slice::<T>(&bytes).unwrap(), value);
    let json = serde_json::to_string(value).unwrap();
    assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), value);
    let binary = postcard::to_allocvec(value).unwrap();
    assert_eq!(&postcard::from_bytes::<T>(&binary).unwrap(), value);
}

fn u64_at(data: &[u8], i: usize) -> u64 {
    let mut bytes = [0u8; 8];
    for (j, b) in bytes.iter_mut().enumerate() {
        *b = data.get(i * 8 + j).copied().unwrap_or(0);
    }
    u64::from_le_bytes(bytes)
}

/// The fuzz bytes as each type's borsh encoding.
fn binary(data: &[u8]) {
    if let Some(amount) = borsh_canonical::<Amount>(data) {
        assert_eq!(data.len(), 16);
        round_trips(&amount);
        assert_eq!(Amount::from_str(&amount.to_string()).unwrap(), amount);
    }
    if let Some(percent) = borsh_canonical::<Percent>(data) {
        assert_eq!(data.len(), 1);
        assert!(percent.get() <= 100);
        round_trips(&percent);
    }
    let module = borsh_canonical::<ModuleId>(data);
    assert_eq!(module.is_some(), data.len() == 32);
    assert_eq!(ModuleId::try_from(data).ok(), module);
    if let Some(id) = module {
        round_trips(&id);
        assert_eq!(ModuleId::from_str(&id.to_string()).unwrap(), id);
        let token = TokenId::new(*id.as_bytes());
        assert_eq!(TokenId::from_str(&token.to_string()).unwrap(), token);
        assert!(ModuleId::from_str(&token.to_string()).is_err());
        let sponsorship = SponsorshipId::new(*id.as_bytes());
        assert_eq!(
            SponsorshipId::from_str(&sponsorship.to_string()).unwrap(),
            sponsorship
        );
        assert!(TokenId::from_str(&sponsorship.to_string()).is_err());
        assert!(ModuleId::from_str(&sponsorship.to_string()).is_err());
    }
    let token = borsh_canonical::<TokenId>(data);
    assert_eq!(token.is_some(), data.len() == 32);
    if let Some(id) = token {
        round_trips(&id);
    }
    let sponsorship = borsh_canonical::<SponsorshipId>(data);
    assert_eq!(sponsorship.is_some(), data.len() == 32);
    if let Some(id) = sponsorship {
        round_trips(&id);
    }
    if let Some(target) = borsh_canonical::<CallTarget>(data) {
        // The tag `0` and the module's discriminant.
        assert_eq!(data.len(), 2);
        assert_eq!(data[0], 0);
        round_trips(&target);
    }
    if let Some(gas) = borsh_canonical::<GasUnit<2>>(data) {
        round_trips(&gas);
    }
    if let Some(price) = borsh_canonical::<GasPrice<2>>(data) {
        round_trips(&price);
    }
    if let Some(info) = borsh_canonical::<BlockGasInfo<GasUnit<2>>>(data) {
        assert_eq!(data.len(), 64);
        round_trips(&info);
    }
    if let Some(mode) = borsh_canonical::<OperatingMode>(data) {
        assert!(data == [1] || data == [2]);
        round_trips(&mode);
    }
    if let Some(kind) = borsh_canonical::<SequencerType>(data) {
        assert!(data == [0] || data == [1]);
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(serde_json::from_str::<SequencerType>(&json).unwrap(), kind);
    }
    if let Some(fee) = borsh_canonical::<PriorityFeeBips>(data) {
        round_trips(&fee);
    }
    if let Some(details) = borsh_canonical::<TxDetails<TestSpec>>(data) {
        // 8 + 16 + the gas limit's option (1, or 1 + 16) + the fee token's and the sponsorship's
        // (1, or 1 + 32 each) + 4.
        let option = |present: bool, len: usize| if present { 1 + len } else { 1 };
        assert_eq!(
            data.len(),
            28 + option(details.gas_limit.is_some(), 16)
                + option(details.fee_token.is_some(), 32)
                + option(details.fee_sponsorship.is_some(), 32)
        );
        round_trips(&details);
    }
    assert!(borsh::from_slice::<NotInstantiable>(data).is_err());
    assert_eq!(borsh::from_slice::<TestSpec>(data).is_ok(), data.is_empty());
}

/// The fuzz bytes as text: `FromStr` and JSON.
fn text(s: &str) {
    if let Some(amount) = str_canonical::<Amount>(s) {
        assert_eq!(s.parse::<u128>().ok(), Some(amount.get()));
    }
    if let Some(id) = str_canonical::<ModuleId>(s) {
        assert!(s.starts_with("module_1"));
        assert_eq!(json_canonical::<ModuleId>(&format!("\"{s}\"")), Some(id));
    }
    let _ = str_canonical::<TokenId>(s);
    if let Some(id) = str_canonical::<SponsorshipId>(s) {
        assert!(s.starts_with("sponsor_1"));
        assert_eq!(
            json_canonical::<SponsorshipId>(&format!("\"{s}\"")),
            Some(id)
        );
    }
    let _ = json_canonical::<TokenId>(s);
    let _ = json_canonical::<SponsorshipId>(s);
    let _ = json_canonical::<CallTarget>(s);
    let _ = json_canonical::<Amount>(s);
    if let Some(percent) = json_canonical::<Percent>(s) {
        assert!(percent.get() <= 100);
    }
    let _ = json_canonical::<ModuleId>(s);
    let _ = json_canonical::<GasUnit<2>>(s);
    let _ = json_canonical::<GasPrice<2>>(s);
    let _ = json_canonical::<BlockGasInfo<GasUnit<2>>>(s);
    let _ = json_canonical::<OperatingMode>(s);
    let _ = json_canonical::<SequencerType>(s);
    let _ = json_canonical::<PriorityFeeBips>(s);
    let _ = json_canonical::<TxDetails<TestSpec>>(s);
    assert!(serde_json::from_str::<NotInstantiable>(s).is_err());
}

/// Gas arithmetic is per-dimension checked `u64` arithmetic; a price's is `u128`'s.
fn arithmetic(data: &[u8]) {
    let (a, b) = (
        [u64_at(data, 0), u64_at(data, 1)],
        [u64_at(data, 2), u64_at(data, 3)],
    );
    let (x, y) = (GasUnit::<2>::from(a), GasUnit::<2>::from(b));
    let per_dim = |op: fn(u64, u64) -> Option<u64>| -> Option<GasUnit<2>> {
        Some(GasUnit::from([op(a[0], b[0])?, op(a[1], b[1])?]))
    };
    assert_eq!(x.checked_combine(y), per_dim(u64::checked_add));
    assert_eq!(x.checked_sub(y), per_dim(u64::checked_sub));
    assert_eq!(
        x.checked_scalar_product(b[0]),
        a[0].checked_mul(b[0])
            .zip(a[1].checked_mul(b[0]))
            .map(|(p, q)| GasUnit::from([p, q]))
    );
    assert_eq!(
        x.checked_scalar_division(b[1]),
        a[0].checked_div(b[1])
            .zip(a[1].checked_div(b[1]))
            .map(|(p, q)| GasUnit::from([p, q]))
    );
    assert_eq!(x.dim_is_less_than(y), a[0] < b[0] && a[1] < b[1]);
    assert_eq!(x.dim_is_less_or_eq(y), a[0] <= b[0] && a[1] <= b[1]);
    assert_eq!(
        GasUnit::calculate_min(x, y),
        GasUnit::from([a[0].min(b[0]), a[1].min(b[1])])
    );

    let price = GasPrice::<2>::from([
        Amount::new(u128::from(u64_at(data, 2)) << (data.len() % 64)),
        Amount::new(u128::from(u64_at(data, 3))),
    ]);
    let expected = u128::from(a[0])
        .checked_mul(price.dimensions()[0].get())
        .zip(u128::from(a[1]).checked_mul(price.dimensions()[1].get()))
        .and_then(|(p, q)| p.checked_add(q))
        .map(Amount::new);
    assert_eq!(x.checked_value(price), expected);

    // `Percent`: from a `u8`, `apply` is exact when `a · p` fits and never exceeds `a`.
    let byte = data.first().copied().unwrap_or(0);
    match Percent::try_from(byte) {
        Ok(percent) => {
            assert!(byte <= 100 && percent.get() == byte && u8::from(percent) == byte);
            let amount = u128::from(u64_at(data, 6)) << (data.len() % 72);
            let applied = percent.apply(Amount::new(amount)).get();
            assert!(applied <= amount);
            if let Some(product) = amount.checked_mul(u128::from(byte)) {
                assert_eq!(applied, product / 100);
            }
            assert_eq!(percent.complement().get(), 100 - byte);
        }
        Err(error) => assert!(byte > 100 && error.0 == byte),
    }

    let bips = PriorityFeeBips(u64_at(data, 4));
    let quantity = u128::from(u64_at(data, 5)) << (data.len() % 72);
    let fee = bips.apply(Amount::new(quantity));
    if let Some(product) = quantity.checked_mul(u128::from(bips.0)) {
        assert_eq!(fee, Ok(Amount::new(product / 10_000)));
    }
}

/// A sequence of charges on a transaction meter and a slot meter.
fn meters(data: &[u8]) {
    let initial = GasUnit::<2>::from([u64_at(data, 0) >> 32, u64_at(data, 1) >> 32]);
    let price = GasPrice::<2>::from([
        Amount::new(u128::from(u64_at(data, 2) >> 40)),
        Amount::new(u128::from(u64_at(data, 3) >> 40)),
    ]);
    let funds = (data.first().copied().unwrap_or(0) % 2 == 0)
        .then(|| Amount::new(u128::from(u64_at(data, 4))));
    let mut meter = match funds {
        Some(funds) => BasicGasMeter::<TestSpec>::new_with_funds_and_gas(funds, initial, price),
        None => BasicGasMeter::<TestSpec>::new_with_gas(initial, price),
    };
    let preferred = MockAddress::new([1; 32]);
    let other = MockAddress::new([2; 32]);
    let mut slot = SlotGasMeter::<TestSpec>::new(initial, Some(preferred));

    for (i, chunk) in data.chunks(9).enumerate().skip(1) {
        let gas = GasUnit::<2>::from([
            u64::from(chunk.first().copied().unwrap_or(0))
                << (chunk.get(1).copied().unwrap_or(0) % 40),
            u64::from(chunk.get(2).copied().unwrap_or(0))
                << (chunk.get(3).copied().unwrap_or(0) % 40),
        ]);
        let before = (
            meter.remaining_gas(),
            meter.gas_used(),
            meter.remaining_funds(),
        );
        let result = if i % 2 == 0 {
            meter.charge_gas(gas)
        } else {
            meter.charge_linear_gas(gas, u32::from(chunk.get(4).copied().unwrap_or(0)))
        };
        if result.is_err() {
            assert_eq!(
                (
                    meter.remaining_gas(),
                    meter.gas_used(),
                    meter.remaining_funds()
                ),
                before
            );
        }
        assert_eq!(
            meter.remaining_gas().checked_combine(meter.gas_used()),
            Some(meter.initial_gas())
        );
        assert_eq!(
            meter.gas_used().checked_value(meter.gas_price()),
            Some(meter.gas_info().gas_value)
        );

        let sequencer = if chunk.get(5).copied().unwrap_or(0) % 2 == 0 {
            preferred
        } else {
            other
        };
        let before = (
            slot.remaining_preferred_slot_gas(),
            slot.remaining_slot_gas(&other),
            slot.total_gas_used(),
        );
        if slot.charge_gas(gas, &sequencer).is_err() {
            assert_eq!(
                (
                    slot.remaining_preferred_slot_gas(),
                    slot.remaining_slot_gas(&other),
                    slot.total_gas_used()
                ),
                before
            );
        }
        assert_eq!(
            slot.remaining_slot_gas(&other)
                .checked_combine(slot.total_gas_used()),
            Some(slot.initial_slot_gas())
        );
        assert!(
            slot.remaining_preferred_slot_gas()
                .dim_is_less_or_eq(slot.initial_slot_gas())
        );
    }
}

/// The bech32 charset, indexed by 5-bit symbol.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// BIP-350's checksum function, written out independently of the `bech32` crate.
fn polymod(values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &value in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (i, generator) in GENERATOR.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= generator;
            }
        }
    }
    chk
}

/// `hrp` + `1` + the data symbols + a correct bech32m checksum, whatever the symbols.
fn bech32m(hrp: &str, symbols: &[u8]) -> String {
    let mut values: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|b| b & 31));
    values.extend_from_slice(symbols);
    values.extend([0; 6]);
    let residue = polymod(&values) ^ 0x2bc8_30a3;
    let checksum = (0..6).map(|i| ((residue >> (5 * (5 - i))) & 31) as u8);
    let data: String = symbols
        .iter()
        .copied()
        .chain(checksum)
        .map(|v| char::from(CHARSET[usize::from(v)]))
        .collect();
    format!("{hrp}1{data}")
}

/// Ids built from the fuzz bytes: 50 to 54 data symbols (the last one's padding bits are
/// fuzz-chosen) with a correct checksum. Accepted iff there are exactly 52 symbols (32 bytes)
/// and the 4 padding bits of the last are zero (P5-22), as the bytes the symbols spell; the
/// uppercase form and the other prefix are always rejected.
fn id_strings(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let count = 50 + usize::from(first % 5);
    let symbols: Vec<u8> = (0..count)
        .map(|i| rest.get(i).copied().unwrap_or(0) & 31)
        .collect();
    let canonical = count == 52 && symbols[51] & 0b1111 == 0;
    let mut bytes = [0u8; 32];
    if canonical {
        let bits = symbols
            .iter()
            .flat_map(|s| (0..5).rev().map(move |i| (s >> i) & 1));
        for (i, bit) in bits.take(256).enumerate() {
            bytes[i / 8] |= bit << (7 - i % 8);
        }
    }

    let module = bech32m("module_", &symbols);
    let token = bech32m("token_", &symbols);
    let sponsorship = bech32m("sponsor_", &symbols);
    match ModuleId::from_str(&module) {
        Ok(id) => {
            assert!(canonical, "non-canonical id accepted: {module}");
            assert_eq!(id.as_bytes(), &bytes);
            assert_eq!(id.to_string(), module);
            assert_eq!(
                json_canonical::<ModuleId>(&format!("\"{module}\"")),
                Some(id)
            );
        }
        Err(_) => assert!(!canonical, "canonical id rejected: {module}"),
    }
    match TokenId::from_str(&token) {
        Ok(id) => {
            assert!(canonical, "non-canonical id accepted: {token}");
            assert_eq!(id.as_bytes(), &bytes);
            assert_eq!(id.to_string(), token);
        }
        Err(_) => assert!(!canonical, "canonical id rejected: {token}"),
    }
    match SponsorshipId::from_str(&sponsorship) {
        Ok(id) => {
            assert!(canonical, "non-canonical id accepted: {sponsorship}");
            assert_eq!(id.as_bytes(), &bytes);
            assert_eq!(id.to_string(), sponsorship);
        }
        Err(_) => assert!(!canonical, "canonical id rejected: {sponsorship}"),
    }
    assert!(ModuleId::from_str(&token).is_err());
    assert!(TokenId::from_str(&module).is_err());
    assert!(TokenId::from_str(&sponsorship).is_err());
    assert!(SponsorshipId::from_str(&token).is_err());
    assert!(ModuleId::from_str(&module.to_ascii_uppercase()).is_err());
    assert!(json_canonical::<ModuleId>(&format!("\"{}\"", module.to_ascii_uppercase())).is_none());
}

/// `BlockGasInfo` JSON objects built from the fuzz bytes, with fuzz-chosen flaws (a missing,
/// extra or duplicated field, a number where a string belongs or the other way round, a
/// leading zero on an amount). Accepted iff it has none, as the value written.
fn block_gas_info_json(data: &[u8]) {
    let flags = data.first().copied().unwrap_or(0);
    let flaw =
        |bit: u8| flags & (1 << bit) != 0 && data.get(1).copied().unwrap_or(0) & (1 << bit) != 0;
    let limit = [u64_at(data, 1), u64_at(data, 2)];
    let used = [u64_at(data, 3), u64_at(data, 4)];
    let fee = [
        u128::from(u64_at(data, 5)) << (u64_at(data, 6) % 65),
        u128::from(u64_at(data, 7)),
    ];
    let gas = |g: [u64; 2], quoted: bool| {
        if quoted {
            format!("[\"{}\",\"{}\"]", g[0], g[1])
        } else {
            format!("[{},{}]", g[0], g[1])
        }
    };
    let leading_zero = flaw(5) && fee[0] != 0;
    let fee_json = if flaw(4) {
        format!("[{},{}]", fee[0], fee[1])
    } else {
        let zero = if leading_zero { "0" } else { "" };
        format!("[\"{zero}{}\",\"{}\"]", fee[0], fee[1])
    };
    let mut fields = vec![
        ("gas_limit", gas(limit, flaw(3))),
        ("gas_used", gas(used, false)),
        ("base_fee_per_gas", fee_json),
    ];
    let missing = flaw(0);
    if missing {
        fields.remove(usize::from(flags >> 6) % 3);
    }
    let extra = flaw(1);
    if extra {
        fields.push(("gas_refunded", gas(used, false)));
    }
    let duplicate = flaw(2);
    if duplicate {
        fields.push(fields[0].clone());
    }
    let shift = usize::from(data.get(2).copied().unwrap_or(0)) % fields.len();
    fields.rotate_left(shift);
    let json = format!(
        "{{{}}}",
        fields
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect::<Vec<_>>()
            .join(",")
    );

    let valid = !(missing || extra || duplicate || flaw(3) || flaw(4) || leading_zero);
    match serde_json::from_str::<BlockGasInfo<GasUnit<2>>>(&json) {
        Ok(info) => {
            assert!(valid, "flawed BlockGasInfo accepted: {json}");
            let expected = BlockGasInfo::with_usage(
                GasUnit::from(limit),
                GasPrice::from(fee.map(Amount::new)),
                GasUnit::from(used),
            );
            assert_eq!(info, expected);
            assert_eq!(
                json_canonical::<BlockGasInfo<GasUnit<2>>>(&json),
                Some(expected)
            );
        }
        Err(e) => assert!(!valid, "valid BlockGasInfo rejected: {json}: {e}"),
    }
}

/// `DistinctCostSpec`'s `decode_per_byte`, `hash_update` and `hash_per_byte`. Every cost of its
/// schedule is distinct (and distinct per dimension), so a utility that charged another cost
/// would use another amount of gas.
const DECODE_PER_BYTE: [u64; 2] = [47, 53];
const HASH_UPDATE: [u64; 2] = [5, 7];
const HASH_PER_BYTE: [u64; 2] = [11, 13];

/// A working set over an empty test storage with `budget` gas.
fn working_set(budget: [u64; 2]) -> WorkingSet<DistinctCostSpec> {
    let scratchpad = TxScratchpad::new(StateCheckpoint::new(TestStorage::default()));
    let meter = BasicGasMeter::new_with_gas(GasUnit::from(budget), GasPrice::ZEROED);
    WorkingSet::new(scratchpad, meter)
}

fn gas_used(ws: &WorkingSet<DistinctCostSpec>) -> [u64; 2] {
    ws.gas_info().gas_used.dimensions()
}

/// `base + per_unit·n`, per dimension.
fn linear(base: [u64; 2], per_unit: [u64; 2], n: u64) -> [u64; 2] {
    [0, 1].map(|d| base[d] + per_unit[d] * n)
}

/// Whether `gas` fits in `budget` in every dimension.
fn fits(gas: [u64; 2], budget: [u64; 2]) -> bool {
    gas[0] <= budget[0] && gas[1] <= budget[1]
}

/// A metered decode of `data` as a `T` with `budget` gas: it costs `decode_per_byte·len`,
/// charged before decoding; the result is `borsh::from_slice`'s.
fn metered_decode<T>(data: &[u8], budget: [u64; 2])
where
    T: borsh::BorshDeserialize + PartialEq + std::fmt::Debug,
{
    let cost = linear([0; 2], DECODE_PER_BYTE, data.len() as u64);
    let mut ws = working_set(budget);
    match T::metered_from_slice(data, &mut ws) {
        Ok(value) => {
            assert!(fits(cost, budget));
            assert_eq!(borsh::from_slice::<T>(data).ok(), Some(value));
            assert_eq!(gas_used(&ws), cost);
        }
        Err(MeteredBorshDeserializeError::Decode(_)) => {
            assert!(fits(cost, budget));
            assert!(borsh::from_slice::<T>(data).is_err());
            assert_eq!(gas_used(&ws), cost);
        }
        Err(MeteredBorshDeserializeError::Gas(_)) => {
            assert!(!fits(cost, budget));
            assert_eq!(gas_used(&ws), [0; 2]);
        }
    }
}

/// The metered utilities against the unmetered operations, on `DistinctCostSpec`, with a budget
/// from the fuzz bytes (sometimes short, possibly in one dimension only).
fn metered(data: &[u8]) {
    let bytes = |i: usize| u64::from(data.get(i).copied().unwrap_or(0)) * 2;
    let budget = [bytes(0) * DECODE_PER_BYTE[0], bytes(1) * DECODE_PER_BYTE[1]];
    let len = data.len() as u64;
    metered_decode::<Amount>(data, budget);
    metered_decode::<ModuleId>(data, budget);
    metered_decode::<GasUnit<2>>(data, budget);
    metered_decode::<BlockGasInfo<GasUnit<2>>>(data, budget);
    metered_decode::<OperatingMode>(data, budget);
    metered_decode::<Vec<u16>>(data, budget);
    metered_decode::<Option<String>>(data, budget);

    // A reader delivers the bytes it is charged for (`decode_per_byte` per byte, no per-call
    // cost); a refused charge stops it.
    let mut ws = working_set(budget);
    let mut reader = MeteredReader::new(data, &mut ws);
    let mut out = Vec::new();
    let mut chunk = [0u8; 7];
    let result = loop {
        match reader.read(&mut chunk) {
            Ok(0) => break Ok(()),
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(err) => break Err(err),
        }
    };
    assert_eq!(
        gas_used(&ws),
        linear([0; 2], DECODE_PER_BYTE, out.len() as u64)
    );
    assert!(data.starts_with(&out));
    assert_eq!(
        result.is_ok(),
        fits(linear([0; 2], DECODE_PER_BYTE, len), budget)
    );

    // Hashing costs `hash_update + hash_per_byte·len` and gives SHA-256.
    let cost = linear(HASH_UPDATE, HASH_PER_BYTE, len);
    let mut ws = working_set([u64::MAX; 2]);
    let hash = MeteredHasher::digest(data, &mut ws).unwrap();
    assert_eq!(hash, <[u8; 32]>::from(sha2::Sha256::digest(data)));
    assert_eq!(gas_used(&ws), cost);
    let mut ws = working_set(budget);
    let hash = MeteredHasher::digest(data, &mut ws);
    assert_eq!(hash.is_ok(), fits(cost, budget));
}

/// `TxDetails` JSON built from the fuzz bytes: the canonical object, or one with flaws (a
/// field missing, an optional one (`gas_limit`, `fee_token`, `fee_sponsorship`) included; an unknown or duplicate field; the priority fee quoted;
/// `max_fee` a number or with a leading zero; `runtime_version` above `u32::MAX`). Exactly the
/// flawless ones are accepted, as the value they spell.
fn tx_details_json(data: &[u8]) {
    let flags = data.get(3).copied().unwrap_or(0);
    let flaw =
        |bit: u8| flags & (1 << bit) != 0 && data.get(4).copied().unwrap_or(0) & (1 << bit) != 0;
    let bips = u64_at(data, 8);
    let max_fee = u128::from(u64_at(data, 9)) << (u64_at(data, 10) % 65);
    let limit =
        (data.get(5).copied().unwrap_or(0) % 2 == 0).then(|| [u64_at(data, 11), u64_at(data, 12)]);
    let version = if flaw(6) {
        u64_at(data, 13)
    } else {
        u64_at(data, 13) & u64::from(u32::MAX)
    };
    let version_too_large = version > u64::from(u32::MAX);

    let leading_zero = flaw(5) && max_fee != 0;
    let mut fields = vec![
        (
            "max_priority_fee_bips",
            if flaw(3) {
                format!("\"{bips}\"")
            } else {
                bips.to_string()
            },
        ),
        (
            "max_fee",
            if flaw(4) {
                max_fee.to_string()
            } else {
                let zero = if leading_zero { "0" } else { "" };
                format!("\"{zero}{max_fee}\"")
            },
        ),
        (
            "gas_limit",
            match limit {
                Some([a, b]) => format!("[{a},{b}]"),
                None => "null".to_owned(),
            },
        ),
        ("runtime_version", version.to_string()),
    ];
    // The fee token and the sponsorship: `null`, or the id's string (the bytes' hex repeated).
    let id_bytes = |i: usize| -> [u8; 32] {
        let word = u64_at(data, i).to_le_bytes();
        std::array::from_fn(|j| word[j % 8])
    };
    let fee_token =
        (data.get(5).copied().unwrap_or(0) & 2 != 0).then(|| TokenId::new(id_bytes(14)));
    let fee_sponsorship =
        (data.get(5).copied().unwrap_or(0) & 4 != 0).then(|| SponsorshipId::new(id_bytes(15)));
    fields.push((
        "fee_token",
        fee_token.map_or_else(|| "null".to_owned(), |id| format!("\"{id}\"")),
    ));
    fields.push((
        "fee_sponsorship",
        fee_sponsorship.map_or_else(|| "null".to_owned(), |id| format!("\"{id}\"")),
    ));
    let missing = flaw(0);
    if missing {
        // Any field, the options included (a missing option is an error, not `None`).
        let index =
            usize::try_from(u64_at(data, 16) % u64::try_from(fields.len()).unwrap()).unwrap();
        fields.remove(index);
    }
    let extra = flaw(1);
    if extra {
        // Upstream's field.
        fields.push(("chain_hash_fragment", "\"1\"".to_owned()));
    }
    let duplicate = flaw(2);
    if duplicate {
        fields.push(fields[0].clone());
    }
    let shift = usize::from(data.get(6).copied().unwrap_or(0)) % fields.len();
    fields.rotate_left(shift);
    let json = format!(
        "{{{}}}",
        fields
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect::<Vec<_>>()
            .join(",")
    );

    let valid =
        !(missing || extra || duplicate || flaw(3) || flaw(4) || leading_zero || version_too_large);
    match serde_json::from_str::<TxDetails<TestSpec>>(&json) {
        Ok(details) => {
            assert!(valid, "flawed TxDetails accepted: {json}");
            let expected = TxDetails::<TestSpec> {
                max_priority_fee_bips: PriorityFeeBips(bips),
                max_fee: Amount::new(max_fee),
                gas_limit: limit.map(GasUnit::from),
                fee_token,
                fee_sponsorship,
                runtime_version: u32::try_from(version).unwrap(),
            };
            assert_eq!(details, expected);
            assert_eq!(json_canonical::<TxDetails<TestSpec>>(&json), Some(expected));
            round_trips(&details);
        }
        Err(_) => assert!(!valid, "valid TxDetails rejected: {json}"),
    }
}

fuzz_target!(|data: &[u8]| {
    binary(data);
    metered(data);
    arithmetic(data);
    meters(data);
    id_strings(data);
    block_gas_info_json(data);
    tx_details_json(data);
    if let Ok(s) = std::str::from_utf8(data) {
        text(s);
    }
});
