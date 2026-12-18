//! The EVM base types: known answers (borsh bytes and JSON strings), round trips, and what each
//! decoder rejects.

use alloy_primitives::{B256, U256};
use proptest::prelude::*;
use selendra_evm::{
    BANK_BALANCE_GAS, BANK_BALANCE_INPUT_BYTES, BANK_BALANCE_PRECOMPILE, Code, CodeError, EvmFork,
    EvmHash, MAX_CODE_BYTES, PrecompileSet, SelendraPrecompile, StorageKey, Word,
};
use selendra_primitives::EthereumAddress;
use selendra_state::{BorshCodec, EncodeLike};

fn address(byte: u8) -> EthereumAddress {
    EthereumAddress::new([byte; 20])
}

fn word_with_last(byte: u8) -> Word {
    let mut bytes = [0u8; 32];
    bytes[31] = byte;
    Word::from_be_bytes(bytes)
}

/// `U256::from` is `ruint`'s own inherent method; this is the `From<Word> for U256` impl.
fn to_u256(word: Word) -> U256 {
    word.into()
}

fn borsh_of<T: borsh::BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).unwrap()
}

fn json_of<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap()
}

/// Every string the canonical form does not allow, for a 32-byte hex type.
fn bad_hex32() -> Vec<String> {
    let good = "0x".to_string() + &"ab".repeat(32);
    vec![
        // no prefix
        "ab".repeat(32),
        // uppercase
        good.to_uppercase().replacen("0X", "0x", 1),
        // odd length
        good[..good.len() - 1].to_string(),
        // too short, too long, empty
        "0x".to_string() + &"ab".repeat(31),
        "0x".to_string() + &"ab".repeat(33),
        "0x".to_string(),
        String::new(),
        // not hex
        "0x".to_string() + &"zz".repeat(32),
    ]
}

// ---- Word ----

#[test]
fn word_known_answers() {
    let one = word_with_last(1);
    let mut expected = vec![0u8; 31];
    expected.push(1);
    assert_eq!(borsh_of(&one), expected);
    assert_eq!(json_of(&one), format!("\"0x{}01\"", "00".repeat(31)));
    assert_eq!(borsh_of(&Word::ZERO), vec![0u8; 32]);
    assert_eq!(
        json_of(&Word::from_be_bytes([0xab; 32])),
        format!("\"0x{}\"", "ab".repeat(32))
    );
    assert_eq!(Word::default(), Word::ZERO);
}

#[test]
fn word_is_big_endian_and_sorts_by_value() {
    let two_hundred_fifty_six = Word::from(U256::from(256u64));
    let mut expected = [0u8; 32];
    expected[30] = 1;
    assert_eq!(two_hundred_fifty_six.to_be_bytes(), expected);
    assert_eq!(to_u256(two_hundred_fifty_six), U256::from(256u64));
    assert!(word_with_last(255) < two_hundred_fifty_six);
    assert_eq!(Word::from(U256::MAX).to_be_bytes(), [0xff; 32]);
    assert!(Word::from(U256::MAX) > Word::from(U256::MAX - U256::from(1u64)));
}

#[test_strategy::proptest]
fn word_converts_to_u256_and_back(bytes: [u8; 32]) {
    let word = Word::from_be_bytes(bytes);
    prop_assert_eq!(Word::from(to_u256(word)), word);
    prop_assert_eq!(to_u256(word), U256::from_be_bytes(bytes));
    prop_assert_eq!(word.cmp(&Word::ZERO), to_u256(word).cmp(&U256::ZERO));
}

#[test]
fn word_rejects_non_canonical_json_and_short_borsh() {
    for bad in bad_hex32() {
        assert!(
            serde_json::from_str::<Word>(&format!("\"{bad}\"")).is_err(),
            "{bad:?}"
        );
        assert!(bad.parse::<Word>().is_err(), "{bad:?}");
    }
    assert!(serde_json::from_str::<Word>("1").is_err());
    assert!(borsh::from_slice::<Word>(&[0u8; 31]).is_err());
    assert!(borsh::from_slice::<Word>(&[0u8; 33]).is_err());
}

// ---- EvmHash ----

#[test]
fn hash_known_answers() {
    // keccak-256 of the empty string and of "abc".
    let empty = EvmHash::keccak256(b"");
    assert_eq!(
        json_of(&empty),
        "\"0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470\""
    );
    assert_eq!(
        EvmHash::keccak256(b"abc").to_string(),
        "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    assert_eq!(borsh_of(&empty), empty.to_bytes());
    assert_eq!(borsh_of(&EvmHash::from_bytes([7; 32])), vec![7u8; 32]);
}

#[test]
fn hash_converts_to_b256_and_back() {
    let hash = EvmHash::keccak256(b"selendra");
    let b256 = B256::from(hash);
    assert_eq!(b256, alloy_primitives::keccak256(b"selendra"));
    assert_eq!(EvmHash::from(b256), hash);
}

#[test]
fn hash_rejects_non_canonical_json() {
    for bad in bad_hex32() {
        assert!(
            serde_json::from_str::<EvmHash>(&format!("\"{bad}\"")).is_err(),
            "{bad:?}"
        );
    }
    assert!(borsh::from_slice::<EvmHash>(&[0u8; 31]).is_err());
}

// ---- StorageKey ----

#[test]
fn storage_key_known_answers() {
    let key = StorageKey::new(address(0x11), word_with_last(5));
    let mut expected = vec![0x11u8; 20];
    expected.extend_from_slice(&[0u8; 31]);
    expected.push(5);
    assert_eq!(expected.len(), 52);
    assert_eq!(borsh_of(&key), expected);
    assert_eq!(
        json_of(&key),
        format!(
            "{{\"address\":\"{}\",\"slot\":\"0x{}05\"}}",
            address(0x11),
            "00".repeat(31)
        )
    );
    assert_eq!(borsh::from_slice::<StorageKey>(&expected).unwrap(), key);
    // The address accepts EIP-55 (and lowercase), like `EthereumAddress`.
    let json = format!(
        "{{\"address\":\"0x{}\",\"slot\":\"0x{}\"}}",
        "11".repeat(20),
        "00".repeat(32)
    );
    assert_eq!(
        serde_json::from_str::<StorageKey>(&json).unwrap(),
        StorageKey::new(address(0x11), Word::ZERO)
    );
}

#[test]
fn storage_keys_of_one_contract_sort_by_slot() {
    let low = StorageKey::new(address(1), word_with_last(255));
    let high = StorageKey::new(address(1), Word::from(U256::from(256u64)));
    assert!(low < high);
    assert!(borsh_of(&low) < borsh_of(&high));
}

#[test]
fn storage_key_json_rejects_unknown_and_missing_fields() {
    let slot = "00".repeat(32);
    let address = "11".repeat(20);
    for bad in [
        format!("{{\"address\":\"0x{address}\",\"slot\":\"0x{slot}\",\"extra\":1}}"),
        format!("{{\"address\":\"0x{address}\"}}"),
        format!("{{\"slot\":\"0x{slot}\"}}"),
        format!("{{\"address\":\"0x{address}\",\"slot\":\"0x{slot}00\"}}"),
        format!("{{\"address\":\"0x{address}00\",\"slot\":\"0x{slot}\"}}"),
    ] {
        assert!(serde_json::from_str::<StorageKey>(&bad).is_err(), "{bad}");
    }
    assert!(borsh::from_slice::<StorageKey>(&[0u8; 51]).is_err());
    assert!(borsh::from_slice::<StorageKey>(&[0u8; 53]).is_err());
}

#[test_strategy::proptest]
fn storage_key_encode_like_is_the_key_encoding(address: [u8; 20], slot: [u8; 32]) {
    let (address, slot) = (EthereumAddress::new(address), Word::from_be_bytes(slot));
    let key = StorageKey::new(address, slot);
    let like =
        <BorshCodec as EncodeLike<(&EthereumAddress, &Word), StorageKey>>::encode_to_vec_like(
            &BorshCodec,
            &(&address, &slot),
        );
    prop_assert_eq!(like, borsh_of(&key));
}

// ---- Code ----

#[test]
fn code_known_answers() {
    let code = Code::new(vec![0x60, 0x00, 0xf3]).unwrap();
    assert_eq!(borsh_of(&code), vec![3, 0, 0, 0, 0x60, 0x00, 0xf3]);
    assert_eq!(json_of(&code), "\"0x6000f3\"");
    assert_eq!(code.as_bytes(), [0x60, 0x00, 0xf3]);
    assert_eq!(code.code_hash(), EvmHash::keccak256(&[0x60, 0x00, 0xf3]));
    assert_eq!(
        borsh::from_slice::<Code>(&[3, 0, 0, 0, 0x60, 0x00, 0xf3]).unwrap(),
        code
    );
    assert_eq!(serde_json::from_str::<Code>("\"0x6000f3\"").unwrap(), code);
    // revm's `Bytecode` holds the same raw bytes (the analysis only adds padding).
    assert_eq!(code.to_revm().original_byte_slice(), [0x60, 0x00, 0xf3]);
}

#[test]
fn code_constructor_rules() {
    assert_eq!(Code::new(vec![]), Err(CodeError::Empty));
    assert_eq!(Code::new(vec![0xef, 0x01]), Err(CodeError::StartsWithEf));
    assert_eq!(Code::new(vec![0xef]), Err(CodeError::StartsWithEf));
    assert_eq!(
        Code::new(vec![0; MAX_CODE_BYTES + 1]),
        Err(CodeError::TooLong {
            len: MAX_CODE_BYTES as u64 + 1
        })
    );
    // 0xEF anywhere but first, and exactly the cap, are fine.
    assert!(Code::new(vec![0x00, 0xef]).is_ok());
    assert!(Code::new(vec![0; MAX_CODE_BYTES]).is_ok());
    assert!(Code::try_from(&[0x60u8][..]).is_ok());
    assert_eq!(Code::try_from(&[][..]), Err(CodeError::Empty));
    assert_eq!(MAX_CODE_BYTES, 131_072);
}

#[test]
fn code_borsh_decoder_rejects_what_the_constructor_rejects() {
    // Empty.
    let error = borsh::from_slice::<Code>(&[0, 0, 0, 0]).unwrap_err();
    assert!(error.to_string().contains("code is empty"), "{error}");
    // Starts with 0xEF.
    let error = borsh::from_slice::<Code>(&[1, 0, 0, 0, 0xef]).unwrap_err();
    assert!(error.to_string().contains("starts with 0xEF"), "{error}");
    // Too long: the length alone is rejected, with no bytes behind it to read or allocate.
    let too_long = u32::try_from(MAX_CODE_BYTES + 1).unwrap().to_le_bytes();
    let error = borsh::from_slice::<Code>(&too_long).unwrap_err();
    assert!(error.to_string().contains("exceeds the maximum"), "{error}");
    let huge = u32::MAX.to_le_bytes();
    let error = borsh::from_slice::<Code>(&huge).unwrap_err();
    assert!(error.to_string().contains("exceeds the maximum"), "{error}");
    // Truncated.
    assert!(borsh::from_slice::<Code>(&[2, 0, 0, 0, 0x60]).is_err());
    // Trailing bytes.
    assert!(borsh::from_slice::<Code>(&[1, 0, 0, 0, 0x60, 0]).is_err());
    // Exactly the cap decodes.
    let mut at_cap = u32::try_from(MAX_CODE_BYTES)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    at_cap.extend(std::iter::repeat_n(0u8, MAX_CODE_BYTES));
    assert_eq!(
        borsh::from_slice::<Code>(&at_cap).unwrap().as_bytes().len(),
        MAX_CODE_BYTES
    );
}

#[test]
fn code_json_decoder_rejects_what_the_constructor_rejects() {
    // P7-05: the errors say why, so an unrelated decode error cannot satisfy these.
    let error = serde_json::from_str::<Code>("\"0x\"").unwrap_err();
    assert!(error.to_string().contains("code is empty"), "{error}");
    let error = serde_json::from_str::<Code>("\"0xef00\"").unwrap_err();
    assert!(error.to_string().contains("starts with 0xEF"), "{error}");
    for bad in [
        "\"0x\"",
        "\"0xef00\"",
        "\"6000f3\"",
        "\"0x6000F3\"",
        "\"0x6000f\"",
        "\"0xzz\"",
        "\"\"",
        "1",
    ] {
        assert!(serde_json::from_str::<Code>(bad).is_err(), "{bad}");
    }
    let too_long = format!("\"0x{}\"", "00".repeat(MAX_CODE_BYTES + 1));
    let error = serde_json::from_str::<Code>(&too_long).unwrap_err();
    assert!(
        error.to_string().contains("more than 131072 bytes"),
        "{error}"
    );
    let at_cap = format!("\"0x{}\"", "00".repeat(MAX_CODE_BYTES));
    assert!(serde_json::from_str::<Code>(&at_cap).is_ok());
}

// ---- EvmFork ----

#[test]
fn fork_known_answers() {
    assert_eq!(borsh_of(&EvmFork::Prague), [0]);
    assert_eq!(borsh_of(&EvmFork::Osaka), [1]);
    assert_eq!(json_of(&EvmFork::Prague), "\"prague\"");
    assert_eq!(json_of(&EvmFork::Osaka), "\"osaka\"");
    assert_eq!(
        serde_json::from_str::<EvmFork>("\"osaka\"").unwrap(),
        EvmFork::Osaka
    );
    assert!(EvmFork::Prague < EvmFork::Osaka);
}

#[test]
fn fork_rejects_unknown_tags_and_names() {
    for tag in 2..=255u8 {
        assert!(borsh::from_slice::<EvmFork>(&[tag]).is_err(), "{tag}");
    }
    assert!(borsh::from_slice::<EvmFork>(&[]).is_err());
    assert!(borsh::from_slice::<EvmFork>(&[0, 0]).is_err());
    for bad in ["\"Prague\"", "\"cancun\"", "\"\"", "0"] {
        assert!(serde_json::from_str::<EvmFork>(bad).is_err(), "{bad}");
    }
}

/// P7-01: JSON has one encoding, the string; the map forms serde's derived decoder takes are
/// rejected.
#[test]
fn fork_json_accepts_only_the_string_form() {
    for bad in [
        "{\"prague\":null}",
        "{\"osaka\":null}",
        "{\"prague\":{}}",
        "[\"prague\"]",
    ] {
        assert!(serde_json::from_str::<EvmFork>(bad).is_err(), "{bad}");
    }
    assert_eq!(
        serde_json::from_str::<EvmFork>("\"prague\"").unwrap(),
        EvmFork::Prague
    );
    assert_eq!(
        serde_json::from_str::<EvmFork>("\"osaka\"").unwrap(),
        EvmFork::Osaka
    );
}

/// P7-07: the schema bounds the length with `maxLength`, not a repeat count.
#[test]
fn code_schema_bounds_length_without_a_repeat_count() {
    let schema = serde_json::to_value(schemars::schema_for!(Code)).unwrap();
    assert_eq!(schema["pattern"], "^0x(?:[a-f0-9]{2})+$");
    assert_eq!(schema["minLength"], 4);
    assert_eq!(schema["maxLength"], 2 + 2 * MAX_CODE_BYTES);
}

// ---- Round trips (borsh and JSON) through `arbitrary` ----

#[cfg(feature = "arbitrary")]
mod roundtrips {
    use arbitrary::{Arbitrary, Unstructured};

    use super::*;

    selendra_modules_api::consensus_roundtrip_tests! {
        word_round_trips: Word,
        hash_round_trips: EvmHash,
        storage_key_round_trips: StorageKey,
        code_round_trips: Code,
        fork_round_trips: EvmFork,
    }

    fn json_roundtrip<T>(bytes: &[u8])
    where
        T: for<'a> Arbitrary<'a>
            + serde::Serialize
            + serde::de::DeserializeOwned
            + PartialEq
            + std::fmt::Debug,
    {
        let mut data = Unstructured::new(bytes);
        if let Ok(value) = T::arbitrary(&mut data) {
            let json = serde_json::to_string(&value).unwrap();
            assert_eq!(serde_json::from_str::<T>(&json).unwrap(), value, "{json}");
        }
    }

    proptest! {
        #[test]
        fn json_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
            json_roundtrip::<Word>(&bytes);
            json_roundtrip::<EvmHash>(&bytes);
            json_roundtrip::<StorageKey>(&bytes);
            json_roundtrip::<Code>(&bytes);
            json_roundtrip::<EvmFork>(&bytes);
        }
    }
}

// ---- Selendra's precompiles (S8) ----

#[test]
fn selendra_precompile_encodings() {
    let bank = SelendraPrecompile::BankBalance;
    assert_eq!(borsh_of(&bank), [0]);
    assert_eq!(bank.tag(), 0);
    assert_eq!(json_of(&bank), r#""bank_balance""#);
    assert_eq!(borsh::from_slice::<SelendraPrecompile>(&[0]).unwrap(), bank);
    assert!(borsh::from_slice::<SelendraPrecompile>(&[1]).is_err());
    assert_eq!(
        serde_json::from_str::<SelendraPrecompile>(r#""bank_balance""#).unwrap(),
        bank
    );
    // The map form serde derives is refused, and so are other spellings and types.
    for bad in [
        r#"{"bank_balance":null}"#,
        r#""BankBalance""#,
        r#""Bank_balance""#,
        r#""other""#,
        "0",
        "null",
        "[]",
    ] {
        assert!(
            serde_json::from_str::<SelendraPrecompile>(bad).is_err(),
            "{bad}"
        );
    }
    assert_eq!(SelendraPrecompile::ALL, [bank]);
}

/// The constants: the address `0x…010000` (M1), 2,100 gas (M3), 52 input bytes (M2).
#[test]
fn bank_balance_constants() {
    assert_eq!(
        BANK_BALANCE_PRECOMPILE.to_string().to_lowercase(),
        "0x0000000000000000000000000000000000010000"
    );
    assert_eq!(
        SelendraPrecompile::BankBalance.address(),
        BANK_BALANCE_PRECOMPILE
    );
    assert_eq!(BANK_BALANCE_GAS, 2_100);
    assert_eq!(BANK_BALANCE_INPUT_BYTES, 52);
}

#[test]
fn precompile_set_borsh_known_answers() {
    let bank = SelendraPrecompile::BankBalance;
    assert_eq!(borsh_of(&PrecompileSet::EMPTY), [0, 0, 0, 0]);
    assert_eq!(borsh_of(&PrecompileSet::default()), [0, 0, 0, 0]);
    assert_eq!(
        borsh_of(&PrecompileSet::EMPTY.with(bank, true)),
        [1, 0, 0, 0]
    );
    assert_eq!(
        borsh::from_slice::<PrecompileSet>(&[1, 0, 0, 0]).unwrap(),
        PrecompileSet::EMPTY.with(bank, true)
    );
    assert_eq!(
        borsh::from_slice::<PrecompileSet>(&[0, 0, 0, 0]).unwrap(),
        PrecompileSet::EMPTY
    );
    // A bit that names no precompile is refused (one encoding per value), and so are a short
    // and a long input.
    for bits in [2u32, 3, 0x8000_0000, u32::MAX] {
        assert!(
            borsh::from_slice::<PrecompileSet>(&bits.to_le_bytes()).is_err(),
            "{bits:#x}"
        );
    }
    assert!(borsh::from_slice::<PrecompileSet>(&[1, 0, 0]).is_err());
    assert!(borsh::from_slice::<PrecompileSet>(&[1, 0, 0, 0, 0]).is_err());
}

#[test]
fn precompile_set_operations() {
    let bank = SelendraPrecompile::BankBalance;
    let on = PrecompileSet::EMPTY.with(bank, true);
    assert!(PrecompileSet::EMPTY.is_empty());
    assert!(!PrecompileSet::EMPTY.contains(bank));
    assert!(on.contains(bank) && !on.is_empty());
    assert_eq!(on.with(bank, true), on);
    assert_eq!(on.with(bank, false), PrecompileSet::EMPTY);
    assert_eq!(PrecompileSet::EMPTY.with(bank, false), PrecompileSet::EMPTY);
    assert_eq!(on.iter().collect::<Vec<_>>(), vec![bank]);
    assert_eq!(PrecompileSet::EMPTY.iter().count(), 0);
    assert_eq!(PrecompileSet::from_iter([bank, bank]), on);
    assert_eq!(PrecompileSet::from_iter([]), PrecompileSet::EMPTY);
}

#[test]
fn precompile_set_json() {
    let on = PrecompileSet::EMPTY.with(SelendraPrecompile::BankBalance, true);
    assert_eq!(json_of(&PrecompileSet::EMPTY), "[]");
    assert_eq!(json_of(&on), r#"["bank_balance"]"#);
    assert_eq!(
        serde_json::from_str::<PrecompileSet>("[]").unwrap(),
        PrecompileSet::EMPTY
    );
    assert_eq!(
        serde_json::from_str::<PrecompileSet>(r#"["bank_balance"]"#).unwrap(),
        on
    );
    // Whitespace is JSON's, not the value's.
    assert_eq!(
        serde_json::from_str::<PrecompileSet>(r#" [ "bank_balance" ] "#).unwrap(),
        on
    );
    // A duplicate, an unknown name, an element that is not a string, the map form of an
    // element, and a value that is not an array are refused.
    for bad in [
        r#"["bank_balance","bank_balance"]"#,
        r#"["other"]"#,
        r#"["bank_balance","other"]"#,
        r#"[0]"#,
        r#"[null]"#,
        r#"[["bank_balance"]]"#,
        r#"[{"bank_balance":null}]"#,
        r#""bank_balance""#,
        r#"{"bank_balance":true}"#,
        "1",
        "null",
        "true",
    ] {
        assert!(serde_json::from_str::<PrecompileSet>(bad).is_err(), "{bad}");
    }
    let error = serde_json::from_str::<PrecompileSet>(r#"["bank_balance","bank_balance"]"#)
        .unwrap_err()
        .to_string();
    assert!(error.contains("increasing tag order"), "{error}");
}

#[test_strategy::proptest]
fn precompile_set_borsh_round_trips_known_bits_only(bits: u32) {
    let decoded = borsh::from_slice::<PrecompileSet>(&bits.to_le_bytes());
    match bits {
        0 | 1 => {
            let set = decoded.unwrap();
            prop_assert_eq!(borsh_of(&set), bits.to_le_bytes().to_vec());
            prop_assert_eq!(
                serde_json::from_str::<PrecompileSet>(&json_of(&set)).unwrap(),
                set
            );
        }
        _ => prop_assert!(decoded.is_err()),
    }
}

/// With one precompile, "any other order" cannot be reached through JSON; the rule is the
/// decoder's (strictly increasing tags), pinned by the duplicate above and by the error text.
/// This test pins the iteration order the encoder writes: increasing tags.
#[test_strategy::proptest]
fn precompile_set_iterates_in_tag_order(enabled: Vec<bool>) {
    let set = SelendraPrecompile::ALL
        .into_iter()
        .zip(enabled)
        .filter(|(_, on)| *on)
        .map(|(precompile, _)| precompile)
        .collect::<PrecompileSet>();
    let tags: Vec<u8> = set.iter().map(SelendraPrecompile::tag).collect();
    prop_assert!(tags.windows(2).all(|pair| pair[0] < pair[1]));
}
