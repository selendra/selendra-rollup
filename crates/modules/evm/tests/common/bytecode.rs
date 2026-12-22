//! The contracts the execution tests run, hand-assembled (no compiler). Each constant says what
//! the code does, with the assembly it came from; the hex is the code.
//!
//! A *runtime* is the code an account holds; an *init code* is what a creation runs, and returns
//! the runtime. [`deploy`] wraps a runtime in the usual 12-byte init code (`PUSH2 len DUP1 PUSH1
//! 12 PUSH1 0 CODECOPY PUSH1 0 RETURN`: copy the runtime that follows the init code to memory, and
//! return it).
#![allow(dead_code)]

use alloy_primitives::hex;

/// The storage contract's runtime (33 bytes). By the size of its call data:
/// - 32 bytes: `storage[0] = calldata[0..32]` (a zero word deletes the entry);
/// - 1 byte: `storage[1] = storage[0]` (reads the slot back in a second transaction);
/// - anything else, **including none**: stops. So an empty call with value pays the contract
///   (it is payable).
///
/// ```text
/// CALLDATASIZE PUSH1 0x20 EQ PUSH2 store JUMPI
/// CALLDATASIZE PUSH1 0x01 EQ PUSH2 copy JUMPI
/// STOP
/// store: JUMPDEST PUSH1 0 CALLDATALOAD PUSH1 0 SSTORE STOP
/// copy:  JUMPDEST PUSH1 0 SLOAD PUSH1 1 SSTORE STOP
/// ```
pub const STORAGE: [u8; 33] =
    hex!("36602014610011573660011461001957005b600035600055005b60005460015500");

/// The reverting contract's runtime (10 bytes): writes `storage[0] = 1`, then reverts with no
/// data. The write and any value sent with the call must be undone.
///
/// ```text
/// PUSH1 1 PUSH1 0 SSTORE PUSH1 0 PUSH1 0 REVERT
/// ```
pub const REVERTER: [u8; 10] = hex!("600160005560006000fd");

/// The looping contract's runtime (4 bytes): jumps to itself forever, so the transaction runs out
/// of gas.
///
/// ```text
/// JUMPDEST PUSH1 0 JUMP
/// ```
pub const LOOP: [u8; 4] = hex!("5b600056");

/// The factory's runtime (8 bytes): `CREATE`s a contract with empty init code (value 0, offset
/// 0, size 0), then stops. The child has nonce 1 and no code.
///
/// ```text
/// PUSH1 0 PUSH1 0 PUSH1 0 CREATE STOP
/// ```
pub const FACTORY: [u8; 8] = hex!("600060006000f000");

/// Init code (2 bytes) of a contract that self-destructs in its constructor, to itself: the
/// value it was created with is burned (EIP-6780: created in this transaction, so it goes).
///
/// ```text
/// ADDRESS SELFDESTRUCT
/// ```
pub const SELFDESTRUCT_TO_SELF_INIT: [u8; 2] = hex!("30ff");

/// Init code (22 bytes) of a contract that self-destructs in its constructor, to `beneficiary`:
/// the beneficiary gets the value it was created with.
///
/// ```text
/// PUSH20 beneficiary SELFDESTRUCT
/// ```
pub fn selfdestruct_to_init(beneficiary: [u8; 20]) -> Vec<u8> {
    let mut code = vec![0x73];
    code.extend(beneficiary);
    code.push(0xff);
    code
}

/// The runtime (11 bytes) of a contract that self-destructs when it is called (a payable contract
/// that is not created in the transaction that destroys it: EIP-6780 only moves its balance and
/// keeps its code and storage). With no call data the beneficiary is the contract itself (the
/// balance stays: a pre-existing contract that self-destructs to itself keeps it); otherwise it is
/// the address in the first call data word.
///
/// ```text
/// CALLDATASIZE PUSH1 6 JUMPI ADDRESS SELFDESTRUCT
/// JUMPDEST PUSH1 0 CALLDATALOAD SELFDESTRUCT
/// ```
pub const SELF_DESTRUCT: [u8; 11] = hex!("3660065730ff5b600035ff");

/// The block-values contract's runtime (52 bytes): stores what the block shows it, one value
/// per slot, for the test to read:
///
/// | slot | value |
/// |------|-------|
/// | 0 | `NUMBER` |
/// | 1 | `TIMESTAMP` |
/// | 2 | `CHAINID` |
/// | 3 | `BASEFEE` |
/// | 4 | `GASPRICE` |
/// | 5 | `GASLIMIT` |
/// | 6 | `COINBASE` |
/// | 7 | `PREVRANDAO` |
/// | 8 | `BLOCKHASH(NUMBER - 1)` |
/// | 9 | `BLOCKHASH(NUMBER)` (the current block: zero, so no entry) |
/// | 10 | `BLOCKHASH(1)` (zero once block 1 is out of the 256-block window) |
///
/// ```text
/// NUMBER PUSH1 0 SSTORE   TIMESTAMP PUSH1 1 SSTORE   CHAINID PUSH1 2 SSTORE
/// BASEFEE PUSH1 3 SSTORE  GASPRICE PUSH1 4 SSTORE    GASLIMIT PUSH1 5 SSTORE
/// COINBASE PUSH1 6 SSTORE PREVRANDAO PUSH1 7 SSTORE
/// PUSH1 1 NUMBER SUB BLOCKHASH PUSH1 8 SSTORE
/// NUMBER BLOCKHASH PUSH1 9 SSTORE
/// PUSH1 1 BLOCKHASH PUSH1 10 SSTORE STOP
/// ```
pub const BLOCK_VALUES: [u8; 52] = hex!(
    "436000554260015546600255486003553a60045545600555416006554460075560014303406008554340600955"
    "600140600a5500"
);

/// Init code of a contract of `size` zero bytes (`PUSH2 size PUSH1 0 RETURN`: returns that much
/// zeroed memory as the code; zero bytes are `STOP`s, a valid contract). Its size tests the code
/// size limit.
pub fn init_returning_zeros(size: u16) -> Vec<u8> {
    let mut code = vec![0x61];
    code.extend(size.to_be_bytes());
    code.extend([0x60, 0x00, 0xf3]);
    code
}

/// The init code that deploys `runtime`: `PUSH2 len DUP1 PUSH1 12 PUSH1 0 CODECOPY PUSH1 0
/// RETURN`, then the runtime itself.
pub fn deploy(runtime: &[u8]) -> Vec<u8> {
    let len = u16::try_from(runtime.len()).expect("a runtime of at most 64 KiB");
    let mut code = vec![0x61];
    code.extend(len.to_be_bytes());
    code.extend(hex!("80600c6000396000f3"));
    code.extend(runtime);
    code
}

/// A 32-byte call data word with `value` in the last byte.
pub fn word_data(value: u8) -> Vec<u8> {
    let mut data = vec![0; 32];
    data[31] = value;
    data
}

/// A 32-byte call data word holding `value` (big-endian, in the last two bytes).
pub fn word_data_u16(value: u16) -> Vec<u8> {
    let mut data = vec![0; 32];
    data[30..].copy_from_slice(&value.to_be_bytes());
    data
}

/// `PUSHn bytes` (1 to 32 bytes).
fn push(bytes: &[u8]) -> Vec<u8> {
    let len = u8::try_from(bytes.len()).expect("at most 32 bytes");
    assert!((1..=32).contains(&len));
    let mut code = vec![0x5f + len];
    code.extend(bytes);
    code
}

/// Puts `init` (at most 32 bytes) in memory, right-aligned in the first word:
/// `PUSHn init PUSH1 0 MSTORE`.
fn store_init(init: &[u8]) -> Vec<u8> {
    let mut code = push(init);
    code.extend(hex!("600052"));
    code
}

/// `CREATE` with the `init` that [`store_init`] stored: `PUSH1 len PUSH1 (32 - len) <value>
/// CREATE`, with `CALLVALUE` as the value if `endowed`, else 0. Leaves the new address on the
/// stack (zero if the creation failed).
fn create(init: &[u8], endowed: bool) -> Vec<u8> {
    let len = u8::try_from(init.len()).expect("at most 32 bytes");
    let mut code = vec![0x60, len, 0x60, 32 - len];
    code.extend(if endowed {
        hex!("34").to_vec()
    } else {
        hex!("6000").to_vec()
    });
    code.push(0xf0);
    code
}

/// The runtime of a contract that `CREATE`s a child from `init` (at most 32 bytes, value 0), then
/// `CALL`s the child with the value it was itself called with and no data, then stops.
///
/// ```text
/// <store init> <CREATE> PUSH1 0 PUSH1 0 PUSH1 0 PUSH1 0 CALLVALUE DUP6 GAS CALL POP STOP
/// ```
pub fn create_then_pay(init: &[u8]) -> Vec<u8> {
    let mut code = store_init(init);
    code.extend(create(init, false));
    code.extend(hex!("600060006000600034855af15000"));
    code
}

/// The runtime of a contract that `CREATE`s a child from `init` (at most 32 bytes) endowed with
/// the value it was called with, ignores the result and stops.
///
/// ```text
/// <store init> <CREATE with CALLVALUE> POP STOP
/// ```
pub fn create_endowed(init: &[u8]) -> Vec<u8> {
    let mut code = store_init(init);
    code.extend(create(init, true));
    code.extend(hex!("5000"));
    code
}

/// The runtime of a contract that `CREATE`s two children from the same `init` (at most 32 bytes,
/// value 0), then stops.
///
/// ```text
/// <store init> <CREATE> POP <CREATE> POP STOP
/// ```
pub fn create_twice(init: &[u8]) -> Vec<u8> {
    let mut code = store_init(init);
    for _ in 0..2 {
        code.extend(create(init, false));
        code.push(0x50);
    }
    code.push(0x00);
    code
}

/// Init code (5 bytes) that deploys the one-byte contract `STOP`: `PUSH1 1 PUSH1 0 RETURN`
/// (returns one zeroed byte of memory).
pub const DEPLOYS_STOP_INIT: [u8; 5] = hex!("60016000f3");

/// Init code (5 bytes) that returns nothing: no code is deployed. `PUSH1 0 PUSH1 0 RETURN`.
pub const DEPLOYS_NOTHING_INIT: [u8; 5] = hex!("60006000f3");
