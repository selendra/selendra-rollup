# Serialization conventions

Rules for every type that is hashed, signed, proven or stored in state. Breaking one of
them can make nodes disagree, make the prover fail, or let one value have two encodings.

## Which format

| Data | Format | Why |
|---|---|---|
| Anything hashed, signed, proven or stored in state (txs, blobs, state values, proof public outputs) | **borsh** | Specified, canonical, independent of serde attributes. Pinned exactly (`borsh = "=x.y.z"`) |
| Proof public outputs | **borsh**, enforced by the trait bounds of `ZkvmGuest::commit` / `ZkVerifier` | Adapters commit raw bytes (e.g. SP1 `commit_slice`), never the zkVM's default `commit` (bincode) |
| Hints from host to zk guest | serde (any format) for the container (e.g. `StateTransitionWitness`); **borsh** for each storage witness hint | Prover-internal, but the guest decodes them: hints have one accepted encoding (see "Witness hints and storage proofs") |
| RPC / REST / config files | JSON (serde) | Human-readable. JSON shape may change without a fork |
| Tests, local caches | `postcard` or anything | Not consensus |

Never use bincode for consensus data, and never derive a consensus encoding from serde.

## Canonical encodings

Every value has exactly **one** accepted byte string. Decoders reject everything else, and
the fuzz targets check it: whenever decoding succeeds, re-encoding must give back the input.

- Fixed-size types encode as raw bytes with no length prefix: `Address` (28), `EthereumAddress` (20),
  `Ed25519PublicKey` (32), `EthereumPublicKey` (33, compressed SEC1), signatures (64), `CodeCommitmentHash` (32), `StorageRoot` (64), `Word` (32) and `EvmHash` (32).
- Decoding validates: public keys must be valid curve points in their canonical encoding
  (ed25519 keys must also not be of small order, or anyone could sign for them); secp256k1
  signatures must be low-S; ed25519 signatures must have a canonical `R` (`y < p`, no sign bit
  on `x = 0`) and `s < l` (native dalek-ng decodes `R` with `y >= p`, the SP1 guest does not, so
  accepting it would split nodes from the prover); hand-written decoders accept only `0`/`1` as
  an `Option` tag.
- Normalize at construction, not at use: e.g. an uncompressed secp256k1 key is converted to
  compressed when parsed, so `as_ref()`, borsh and serde always agree.
- Store one representation. Do not keep a parsed value next to its bytes unless the bytes are
  derived from the parsed value (never copied from input).
- String and JSON forms are canonical too, and the fuzz targets check that anything accepted
  prints back as the input:
  - hex is `0x` + lowercase digits (no missing prefix, no uppercase);
  - base64 (`FullyBakedTx` JSON) is standard alphabet with exact padding;
  - numbers (`SlotNumber`, `RollupHeight`) are plain decimal, no `+` or leading zeros;
  - transaction JSON (`FullyBakedTx`, `RawTx`) must be an object (not the array form serde
    also accepts) with no unknown fields.

  Documented exceptions that normalize: `sel1…` accepts all-uppercase (bech32 allows it; extra
  padding symbols or non-zero padding bits are rejected); `0x…` addresses accept all-lowercase
  or all-uppercase, but mixed case must be a valid EIP-55 checksum; `EthereumPublicKey::from_str`
  accepts an uncompressed key and stores it compressed.
- Decode with `borsh::from_slice`, which rejects trailing bytes.

## Untrusted input

Every decoder may receive attacker-controlled bytes (from DA blobs, txs, RPC).

- Never panic: no `unwrap`/`expect`/indexing on input-dependent values. A panic in the zk guest
  stops proving for everyone (liveness attack).
- Bound lengths **before** allocating, e.g. `RawTx` ≤ 1 MiB, `FullyBakedTx` ≤ 1.05 MiB. Every
  variable-length field of a decoded input (call messages) is a `SafeVec<T, N>` or a
  `SizedSafeString<N>` (see "Bounded containers and strings"), never a bare `Vec`/`String`.
- Do length arithmetic without overflow. The SP1 guest is **32-bit** (`usize` = 32 bits) and
  overflow checks are on in release builds, so `a + b` on two decoded lengths can panic there.
  Compare by subtraction (`b > MAX - a`) or use `checked_*` / `saturating_*`.
- No `HashMap`/`HashSet` in consensus types (iteration order); use `BTreeMap`/`BTreeSet`.
  Their borsh decoding rejects unsorted or duplicate keys only because the workspace enables
  borsh's `de_strict_order` feature. A "sorted `Vec`" needs its own strictly-increasing check.
- No floats in consensus code (`float_arithmetic` is denied workspace-wide).

## Consensus types

Every type stored in state, signed, sent in a call message or event, or committed to by a
proof is a **consensus type**: it implements the marker trait
`selendra_interface::common::ConsensusType`. The trait is implemented only for types that
contain, at no depth, any of:

- `usize` / `isize`: borsh encodes them as 64 bits, and the 32-bit zk guest fails to decode a
  value above `u32::MAX` that a native node accepts (the block becomes unprovable). Use `u64`
  or `u32`. One exception: a hand-written impl in the Selendra crates for a type whose own
  decoder rejects every such value above `u32::MAX` on every target, documented on the impl
  and tested; today only `NomtProof` (below);
- `f32` / `f64` (see above);
- `HashMap` / `HashSet` (iteration order depends on a per-process seed). Use
  `BTreeMap`/`BTreeSet`.

It is implemented for `bool`, the fixed-width integers, `String`, `str`, `()`, `Bytes`, and
for `Vec`, slices, arrays, `Option`, `Box`, `BTreeMap`, `BTreeSet` and tuples (up to 12) of
consensus types; for `PhantomData<T>` with any `T` (it stores nothing); and for the consensus
types of the Selendra crates (heights and slot numbers, `HexString`, `CredentialId`,
`SafeVec`, `SizedSafeString`, `RawTx`, `FullyBakedTx`, events, proof public data, `Time`,
addresses, keys, signatures, the state roots `StorageRoot` and `TestRoot`, amounts, gas,
module ids, …; "Module system types"). Every
`StateRoot` is one (a supertrait), so generic code can store `<S as Storage>::Root` and put it
in proof public data. Because containers implement it only when their contents do,
the check sees through type aliases, nested structs and generic parameters, which a check of
field syntax cannot. The `DaSpec` slot hash and address and the zkVM code commitment must be
consensus types (trait bounds). Module crates derive it (`#[derive(ConsensusType)]`,
re-exported by `selendra-modules-api`); a hand-written impl outside the Selendra crates is a
review flag. Foreign types get a newtype.

The derive (structs and enums; unions are rejected) bounds the impl by the field types, not
by the type's generic parameters: `Wrapper<T>` is a consensus type exactly when its fields
are, so `Wrapper<usize>` is not, and a `PhantomData<S>` field bounds nothing. A field type
without generic parameters is checked where the type is defined (E0277 there, e.g. a `usize`
field or a field of an alias to `f64`); a field type with generic parameters is checked where
the type is used with concrete ones (as a state value, call message, event, …). Recursive
types (`Option<Box<Self>>`, `Vec<Tree<T>>`) are supported. Two generic types holding each
other (`A<T>` holding a `B<T>` holding an `A<T>`) are not, with the inferred bounds alone: each
impl is bounded by the other's field type, and the trait solver loops (E0275) where they are
used. For them, the container attribute `#[consensus_type(bound(PRED, …))]` (unquoted where
predicates; `bound()` for none) replaces the inferred bounds: the impl's `where` clause is the
type's own plus exactly those predicates, and every field type, generic or not, is checked where
the type is defined under exactly those bounds. So the attribute decides how widely the impl
applies, more or fewer types than the inferred bounds (`bound()` drops the bound a recursive
field puts on the parameters it mentions), but never to a type whose fields are not consensus
types (`#[consensus_type(bound())] struct W<T>(T);` fails with E0277 at the definition).
`bound(T: ConsensusType)` on one type of the pair (or both) breaks the cycle. `bound` on a type
without type parameters is an error (no bound is inferred there). The derive is a marker impl
only: it never changes an encoding.

`selendra-state`'s `BorshCodec` encodes and decodes consensus types only, so every key and
value stored with it, in any module and with or without a derive, is one: `StateValue<usize>`
or `StateMap<u64, f64>` does not compile (E0277). A module's call messages and events
(`CallMessage`, `Module::Event`) and a runtime's call type (`DispatchCall::Decodable`) must be
consensus types too (trait bounds), and `TxDetails` is one; the other transaction types will
be made consensus types as they land.

Every public borsh type of `selendra-state` is a consensus type, each impl documenting why
its encoding is canonical and the same on 32 and 64 bits: `Prefix`, `SlotKey`, `SlotValue`,
`Namespace`, `ProvableNamespace`, `NodeLeaf`, `StorageProof<P>` (when `P` is), `NomtProof`,
`StorageRoot` and `ArrayWitness`. `Storage::Proof` must be one (like `Storage::Root`), so
`StorageProof<<S as Storage>::Proof>` can be stored or signed generically, and so must every
witness hint (`Witness::add_hint`/`get_hint`): the 32-bit guest decodes what the native
prover encoded. `NomtProof` is the one case where the decoder, not the field types, makes
the encoding safe: nomt-core's `MultiProof` has two `usize` fields (a path's `depth`, a
terminator's `node_index`, borsh `u64`s), and `NomtProof`'s decoder accepts only depths up to
256 and the `node_index` derived from the path, so a value above `u32::MAX` is rejected
natively by that check and on 32 bits by borsh: both accept the same bytes. A compile-time
assertion in `selendra-state` (`consensus_types.rs`) lists them; tests check each round trip
and the rejection of non-canonical bytes (other tags, trailing bytes, short keys, the
`usize` fields above `u32::MAX`).

What the trait does not check: that `BorshSerialize` never fails (a documented rule), and the
round-trip precondition below.

## Bounded containers and strings

`selendra_interface::common`:

| Type | borsh | JSON / serde | JSON schema |
|---|---|---|---|
| `SafeVec<T, N>` (at most `N` elements) | as `Vec<T>`: `u32` LE length, then the elements | as `Vec<T>` (a sequence) | `SafeVec_{N}_of_{T}`: `type: array`, `maxItems: N` |
| `SizedSafeString<N>` (at most `N` bytes of printable ASCII `0x20..=0x7e`); `SafeString` = `SizedSafeString<128>` | as `String` | a JSON string | `SafeStringMax{N}`: `maxLength: N`, `pattern: ^[\x20-\x7e]*$` |
| `HexString<SafeVec<u8, N>>` | as `SafeVec<u8, N>` | `0x` + lowercase hex, at most `2N` digits | `HexBytesMax{N}`: `pattern: ^0x(?:[a-f0-9]{2}){0,N}$` |

- Every decoder (borsh, any serde format, `FromStr`) rejects more than `N` elements or bytes
  before allocating for them. borsh and binary serde formats check the claimed length, and
  the count as elements arrive. A string (`SizedSafeString`, a hex string in JSON) is checked
  as the format hands it over, before it is copied or hex-decoded; the format's own buffer
  (e.g. serde_json's for an escaped string) is bounded by the input.
  `crates/interface/tests/decode_allocations.rs` counts the allocations. `HexString` takes the
  cap from its inner type (`HexBytes::MAX_LEN`: `N` for `SafeVec<u8, N>` and `[u8; N]`).
- `SafeVec` rejects collections of zero-sized types (as borsh does for `Vec`). A serde size
  hint only sizes the first allocation: elements are read until the sequence ends, so an
  under-reported hint is accepted.
- Every operation that can grow a `SafeVec` is fallible (`try_*`) and changes nothing when it
  fails; an invalid range is an error, never a panic. So every value that can be built
  encodes to bytes the decoders accept.
- Schema names include `N` (upstream named every capped hex string `HexHash`, so schemas of
  different caps collided), and patterns are lowercase, like the accepted strings.

## Transactions

`RawTx` (at most `MAX_RAW_TX_SIZE` = 1 MiB) and `FullyBakedTx` (data and sequencing data
together at most `MAX_FULLY_BAKED_TX_SIZE` = 1.05 MiB) have private fields and fallible
constructors (`RawTx::new`, `FullyBakedTx::new` / `with_sequencing_data`, `TxTooLarge`), with
the same caps as their decoders: a value that no decoder accepts cannot be built. Encodings:

- `RawTx`: borsh as `Vec<u8>`; JSON `{"data": [bytes…]}` (an object, no unknown fields).
- `FullyBakedTx`: borsh `data` (as `Vec<u8>`), then `sequencing_data` (`Option`, tag `0`/`1`
  only); JSON `{"data": base64, "sequencing_data": base64 | null}` (canonical padded base64,
  no unknown fields). `len()` is the borsh length.
- `MAX_RAW_TX_SIZE + 5 ≤ MAX_FULLY_BAKED_TX_SIZE` (compile-time assertion): a `RawTx` behind
  a one-byte tag always fits in a `FullyBakedTx`.
- Every decoder checks the cap before it allocates, JSON included: a `RawTx` `data` array
  stops at element `MAX_RAW_TX_SIZE + 1`, and a `FullyBakedTx` base64 string longer than
  the padded base64 of `MAX_FULLY_BAKED_TX_SIZE` bytes (1,466,368 characters) is refused
  before it is decoded (P5-63; upstream decoded first).

## State keys

Every value in state is stored under a `SlotKey` (`selendra-state`): a 2-byte `Prefix`
`[module, item]` followed by the encoded item key. Each state item (container) has its own
prefix, so different items can never share a key. Changing any layout below changes every
state root (a fork).

| Container | Key | Value |
|---|---|---|
| `StateValue` | `[module, item]` | `codec(value)` |
| `StateMap` | `[module, item] ‖ key_codec(key)` | `codec(value)` |
| `StateVec` length | `[module, item]` | `codec(len: u64)` |
| `StateVec` element `i` | `[module, item] ‖ i` as `u64` LE (8 bytes, = borsh) | `codec(element)` |
| `VersionedStateValue` at slot `s` | `[module, item] ‖ s` as a `SlotNumber` (borsh `u64` LE) | `codec(value)` |

- `VersionedStateValue` (`selendra-modules-api`) is a kernel map with key `SlotNumber` under its
  prefix; its value is in the field's codec.
- The default codec is `BorshCodec` (borsh for keys and values). E.g. `StateMap<u64, _>` at
  prefix `(1, 2)` stores key `5` under `[1, 2, 5, 0, 0, 0, 0, 0, 0, 0]`.
- `StateVec` element keys use fixed little-endian bytes whatever the codec, so the 2-byte length
  key and 10-byte element keys can never collide. Upstream Sovereign stored elements under item
  `item + 128`, which panicked for `item ≥ 128` and collided with that other item.
- A vec stores exactly elements `0..len` (`pop`, `remove`, `clear`, `set_all` delete what they
  drop) **as long as no operation failed**. Container operations make several accessor calls and
  are not atomic: when an accessor returns `Err` (e.g. out of gas) the caller must discard all
  of that accessor's writes (a metered accessor's failure poisons its phase, whose writes are
  then reverted: see "Metered state access"), never catch the error and keep them. Even so,
  `StateVec` shrinks its length before deleting and grows it after writing, so after a failure
  every element in `0..len` is still present, and every read is bounds-checked against `len` (a
  leftover element past `len` is never returned).
- `User`, `Kernel` and `Accessory` are separate key spaces: the same key in two namespaces
  is two different values.
- Decoding a stored value panics on failure (`StateItemDecoder::decode_unwrap`; the message
  shows at most 32 bytes). A failure means one of:
  - the stored type breaks the **round-trip precondition**: for every value `v` that can be
    constructed, `decode(encode(v))` must succeed and give `v`. A type whose decoder is stricter
    than its encoder (e.g. a public `Vec` field with a size-capped decoder, as `RawTx` and
    `FullyBakedTx` had upstream) must enforce its bound at construction (like `RawTx`,
    `FullyBakedTx`, `SafeVec` and `SizedSafeString` do) or must not be stored, otherwise whoever
    chooses the stored value can make every later read panic. Containers `debug_assert!` the
    round trip on every write (debug builds only);
  - two items share a prefix, or the database is corrupt (bugs);
  - in the zk guest, an invalid witness: reads return the prover's unverified hints, which are
    checked against the state root only later. Panicking (no proof) is the intended result; this
    must never become a recoverable error, or control flow would depend on unverified bytes.
- Encoding a stored key or value panics where borsh refuses it: a collection longer than
  `u32::MAX` or of zero-sized types, a NaN float, or an error from a hand-written
  `BorshSerialize`. State key and value types are consensus types (`BorshCodec` requires it, see
  "Consensus types"), so they contain **no floats**, and their `BorshSerialize` impls must be
  infallible.
- Encodings of the key types (each has exactly one accepted encoding):
  - `SlotKey`: borsh like `Vec<u8>` (the whole key, prefix included), at least 2 bytes. JSON and
    `Display` use `0x` + lowercase hex. `SlotKey::try_from_bytes` rejects < 2 bytes and never panics.
  - `SlotValue`: borsh like `Vec<u8>`; JSON `0x` + lowercase hex.
  - `Prefix`: borsh the 2 bytes; JSON and `Display` `"0x0102"`.
  - `Namespace` / `ProvableNamespace`: borsh one tag byte (`0` user, `1` kernel, `2` accessory);
    JSON only the snake_case string (`"user"`). Serde's derived decoding would also accept `{"user":null}`.

## Metered state access

Transactions access state through metered accessors (`selendra_state::metered`). Their gas
and the order of their storage accesses are part of consensus: the native node and the zk
guest must charge the same gas, fail at the same access, and record the same reads and
witness hints. Changing anything below changes `gas_used` (a fork).

**Formulas.** Every term comes from the spec's gas schedule (`StateAccessCosts`). `key_len` is
the whole `SlotKey` (prefix included), `size`/`len` the value's bytes. All arithmetic is
checked: an overflow is a `GasOverflow` failure, never a wrap or a panic.

| Access | First charge, before touching storage | Second charge, once the value is known present |
|---|---|---|
| read (`get`) | `access + hash_update + hash_per_byte·key_len + read` | `read_per_byte·size + hash_update + hash_per_byte·size` |
| read and decode (`get_decoded`, every typed container read) | the same | the same `+ decode_per_byte·size` |
| `set` (User, Kernel) | `access + hash_update + hash_per_byte·key_len + write + write_per_byte·len + hash_update + hash_per_byte·len` | – |
| `delete` (User, Kernel) | `set` with `len = 0` | – |
| `set`/`delete` (Accessory) | `accessory_write + accessory_write_per_byte·(key_len + len)` (`len = 0` for a delete) | – |
| open a nested scope (`open_scope`; `to_revertable`) | `scope_open`, before the scope is pushed | – |
| per-block cache get (`MeteredRef::cache_get`) | `cache_get`, after the key bound (`MAX_CACHE_KEY_LEN` = 256) | – |
| per-block cache put (`MeteredRef::cache_put`, `size` = `CacheSize::cache_size`) | `cache_put + cache_put_per_byte·(key_len + size)`, after the key bound and the size bound, before the value is kept | – |
| emit an event (`EventContainer::add_event`) | `event_base + event_per_byte·(key_len + borsh_len)`, after the key bound (`key_len` ≤ 256, below), before the event is kept | – |

- A read takes `size` from the transaction's journal, or from the checkpoint's size query
  (in the guest only the value's leaf comes from the witness); an absent value gets no second
  charge. The value is fetched only after the second charge succeeds.
- A read of a key the transaction wrote (a journal hit) is charged the full formula, like a
  first read. `StateVec::get` is two reads (the length, then the element); `iter()` reads the
  length once.
- Accessory writes are charged (upstream: free) and journaled like the others.
- Opening a nested scope is charged `scope_open` (upstream's `to_revertable`: free, so the
  scopes a call opened were bounded only by the number of calls). It is charged only after
  the phase and the accessor's scope are checked, so opening on a poisoned phase or through a
  stale accessor charges nothing. A refused charge opens nothing. Closing a scope is free, and so is the phase's base scope (opened by the state
  transition function, not a module).
- **Value size bound:** a metered write of more than `MAX_STATE_VALUE_SIZE` = 1 MiB
  (`1 << 20` bytes, checked on the value's length before any charge) fails with
  `ValueTooLarge`. Genesis writes are metered (`GenesisStateAccessor`, below), so the bound
  applies to them. An unmetered write (kernel, block hooks, settlement) above the bound is
  refused and recorded, in every build: not applied, the writer returns `Ok`, and the
  checkpoint keeps the first refused write and a count (`RefusedWrites`). The STF runs finalize
  hooks natively on the checkpoint's Accessory writer (`accessory_state`), before the root, so
  their writes are bounded the same way. The native-only `AccessoryDelta` writer (writes after
  the root, e.g. `TestRunner`'s) is not bounded.
- **Event key bound:** an event key of more than `MAX_EVENT_KEY_LEN` = 256 bytes (its UTF-8
  length, `key.len()`; checked before the event is charged) fails with `EventKeyTooLong`
  (`MeteredRef::check_event_key`, called by every `EventContainer::add_event`). It is the
  same constant (`selendra-state`'s) the ledger stores event keys under (`event_by_key`,
  "Node state databases"), so every event a transaction keeps can be stored: a longer key would
  make the node fail to materialize the slot.

**Per-block cache.** In-memory values that are not state, one cache per rollup block
(`PerBlockCache`), held by the `StateCheckpoint`: the EVM's analyzed bytecode by code hash, the block's
pending transactions and receipts that the end hook reads (Phase 7).
- *Keys.* An entry is keyed by the value's `TypeId` and a `SlotKey` the module builds from its
  own prefix, like a state item key: one slot key with two types is two entries, and a lookup
  of type `T` finds only a `T` (a failed downcast reads as absent, never a panic). It is never
  stored, hashed, proven or put in the witness.
- *Lifetime and revert.* A transaction's puts are journaled in its `TxScratchpad` next to its
  state writes and share its scopes: a reverted scope, phase (`finalize(Err)`, a poisoned
  phase) or transaction (`revert`) drops them, a leaked scope's are reverted with it, and an
  overwrite that is reverted restores the previous value. `TxScratchpad::commit` moves the
  rest into the checkpoint's cache, where the block's later transactions and the hooks
  (`StateCheckpoint::cache_get`, `BlockState::cache_get`) see them. One checkpoint spans a
  slot's blocks, so the STF clears the cache at each block's start
  (`StateCheckpoint::clear_per_block_cache`). There is no eviction or delete.
- *Revertable part (P7-10).* The checkpoint's cache has a revertable and a committed part,
  like its storage caches. `TxScratchpad::commit` puts a transaction's entries, and the
  unmetered `StateCheckpoint::cache_put` (a hook's, like a hook's state writes), in the
  revertable part; `commit_revertable_storage_cache` (and `refresh_versions`) moves it into the
  committed part; `discard_revertable_storage_cache` drops it. A lookup checks the revertable
  part, then the committed one. So a transaction the sequencer drops (Phase 11) leaves no
  entry; `freeze` and `materialize_update` drop both parts.
- *Gas.* A key of more than `MAX_CACHE_KEY_LEN` (256) bytes is refused first
  (`CacheKeyTooLong`, poisons, before any charge, on every metered and uncharged get and put:
  `cache_get` is a flat charge, and free through `UnchargedRef`, while a lookup compares key
  bytes). A put is refused above `MAX_STATE_VALUE_SIZE` (`ValueTooLarge { len: u64 }`,
  poisons), then charged as above (checked arithmetic; more than `u32::MAX` units is
  `GasOverflow`, unreachable today: size at most 1 MiB, key at most 256 bytes), then stored: a
  failed put stores nothing. Upstream's cache was free (P5-49), so a transaction
  could fill memory for nothing. The unmetered `StateCheckpoint::cache_put` (state transition
  function, block hooks) refuses and records a size above the bound, like other unmetered
  writes; it only `debug_assert!`s the key length (keys are the modules' own).
- *`CacheSize`* (upstream `BorshSerializedSize`) is an estimate of the memory a value holds,
  not an encoding: `bool`/`u8`/`i8` 1, `u16`/`i16` 2, `u32`/`i32` 4, `u64`/`i64`/`usize`/
  `isize` 8, `u128`/`i128` 16, `[u8; N]` `N`, `Vec<u8>`/`String` `8 + len`, `Box<T>` as `T`,
  `Option<T>` `1 +` (`T`, or 0). Never `size_of` or a `usize` length used as is; sums
  saturate; no float impls; no generic `Vec<T>` (summing zero-sized elements would cost time
  and no memory): composite types implement it by hand. `Vec<u8>` and `String` are charged on
  `len`, not capacity: shrink before a put.
- *No interior mutability (P7-13).* `cache_get` returns `&T` for any `Send + Sync` type, and
  rust has no stable `Freeze` bound, so a cached `Cell`, `RefCell`, `OnceLock`, `Mutex` or
  atomic could be mutated by a later transaction with no journal entry, revert or charge.
  Cached values must have none (documented on `CacheSize`, `MeteredRef::cache_put` and
  `UnchargedRef::cache_put`).
- *Determinism.* A cache hit can change a later transaction's gas, because it skips work, and
  under D8 the cache's contents reach consensus data: the end hook builds the header and block
  hashes from the pending receipts held in it. That is deterministic only because the cache
  depends on the block's earlier committed transactions, in order, natively and in the guest.
  So it must be reverted on every path that reverts state (a scope, phase or transaction, a
  discard of the revertable part), never hold a value derived from native-only data, and never
  let an entry change anything but the work saved and what the block's own transactions put
  there on purpose.

**Uncharged access.** `MeteredRef::uncharged::<PricedByEvmGas>()` (transaction rights only)
gives User state reads and writes that charge **no state gas**: under D1-B revm charges
Ethereum gas for every account, storage and code access, and Selendra charges
`evm_gas_used × EVM_GAS_RATIO[d]`; state gas on top would charge twice.
- *Skipped:* the read and write charges. `cache_get` is uncharged too (the caller's gas prices
  it); `cache_put` is charged exactly like the metered put (the cache outlives the transaction,
  which EVM gas does not price). `charge`/`charge_linear` are as the metered accessor's.
- *Kept:* the poison check (`Poisoned` before storage is touched), the scope check, the
  `ValueTooLarge` bound (poisons, checked first), the journal (writes are kept on `Ok` and
  reverted with the scope, phase or transaction) and the record (a read of storage is
  recorded, put in the witness and verified: uncharged does not mean unrecorded).
- *No* Kernel or Accessory access, scopes, events or versions. But User state is every module's
  (P7-11): `UnchargedRef` implements `StateReader<User>` and `StateWriter<User>`, so through
  the blanket `StateAccessor` impl it can be passed to any module function generic over
  `StateAccessor` (bank, uniqueness, fee-sponsor, capabilities), which then runs with zero
  state gas, and the guard sees nothing in those crates. Intended for S4 (bank balance reads
  priced by EVM gas), but each module function the EVM hands it to must be priced by EVM gas.
- *Opt-in.* The marker is a sealed trait (`UnchargedUse`), so every use names a reason defined
  in `selendra-state` and a new reason needs an edit there. Rust has no visibility for "one
  other crate", so any code holding a transaction accessor could call it: `make guest` fails
  if `UnchargedRef`, `UnchargedUse` or `PricedByEvmGas` appears in a `.rs` file outside
  `crates/state/` and `crates/modules/evm/`; inside the EVM crate it also fails on a bare-`pub`
  `use` or `type` line that mentions one of them and on any `#[macro_export]`; review does the
  rest. Every uncharged
  access must be priced by something the caller charges.

**Failures and reverts.** A metered phase (`MeteredTx`: pre-execution, or the call with its
hooks) runs in a base scope of the transaction's journal (`TxScratchpad`) over the block's
checkpoint.
- The first failed access (`OutOfGas`, `GasOverflow`, `ValueTooLarge`, `EventKeyTooLong`,
  `CacheKeyTooLong`, `ScopeMisuse`; a
  refused scope open included) **poisons** the phase. A refused charge charges nothing. Every
  later access returns `Poisoned` before touching the meter or storage, so it adds neither gas
  nor a witness hint.
- `MeteredTx::finalize(result)` commits the base scope into the scratchpad only if the phase
  is not poisoned **and** `result` is `Ok`; otherwise it reverts it. The gas used is kept either
  way. Reverting a nested scope never clears the poison.
- Nested scopes (`open_scope`/`close_scope`) commit into their parent or revert. Closing a
  scope out of order, twice, or from another phase is `ScopeMisuse` (and poisons). A scope left
  open (a leaked guard) is reverted by the next access through an enclosing accessor and by
  `finalize`. `open_scope` itself never returns an error: if it fails (poisoned phase, closed
  accessor scope, refused `scope_open` charge) it poisons the phase, opens nothing and returns
  a token that matches no scope.
- A scope token is valid only in the phase that issued it: it carries a serial number unique
  within the phase and the phase's identity (a shared allocation compared by address, never
  read as a value), so a token of another phase never matches, even one of another
  checkpoint alive at the same time with the same depth and serial. The identity never
  reaches state, the witness or gas. Tokens are neither `Send` nor `Sync`, so no safe `static`
  can hold one (only a `static mut` could, which needs `unsafe`, forbidden in the workspace;
  the identity check still rejects such a token in a later phase).
- `TxScratchpad::commit` applies the journal to the checkpoint in key order (namespace, then
  key); `revert` drops it, accessory writes included. Reads stay recorded in the checkpoint
  either way, so they are verified against the state root.

**Events.** `key_len` is the event key's length in bytes, `borsh_len` the length of the
event's borsh encoding (`borsh::object_length`, computed the same way natively and in the
guest). An encoding that fails cannot be priced and is a `GasOverflow` failure (borsh encoders
must be infallible). Events are kept only natively (the guest charges and drops them), in the
scope they were emitted in: a committed nested scope hands its events to its parent, a reverted,
dropped or leaked one drops them, and a phase's events are returned only if it is committed.
Events reach the state transition function only through the module system's accessors, which
all charge: `EventContainer` is sealed (no other crate implements it, so none writes its own
`TxState`), and a committed nested scope's charged events go only to the accessor it was opened
on (they cannot be named or built outside the crate). Upstream's events were free.

**Accessors** (`selendra-modules-api`, `state`). Every transaction accessor is a metered
phase or a scope of one, charging the formulas above through `selendra-state`'s blanket impls:

| Accessor | Phase | Rights | Meter |
|---|---|---|---|
| `PreExecWorkingSet` (authentication, gas reservation) | its own | `PreExecRights`: User R/W | the caller's `BasicGasMeter` |
| `WorkingSet` (the call and its hooks; a `TxState`) | its own | `TxRights`: User/Kernel R/W, Accessory W | the caller's `BasicGasMeter` |
| `RevertableTxState` (`to_revertable`; a `TxState`) | its parent's, a nested scope | its parent's | its parent's |
| `GenesisStateAccessor` (a `GenesisState`; true slot = genesis) | its own, over the genesis checkpoint | `TxRights` | `BasicGasMeter` with the most gas at a zero price (genesis is recorded, not paid) |
| `BlockState` (block hooks) | none: unmetered, infallible, on the block's checkpoint | User/Kernel R/W, Accessory W | – |

`WorkingSet::finalize(result)` / `PreExecWorkingSet::finalize(result)` return the scratchpad,
the meter and the outcome (`TxOutcome`: `Committed`, or `Reverted(Poisoned(first failure) |
Module(error))`); the state transition function (Phase 8) settles the gas used on the returned
scratchpad whatever the outcome. Module code charges other work through the accessor's
`GasMeter` (one blanket impl over every metered accessor: a refused charge poisons the phase
like a refused access).

**Metered utilities** (`selendra-modules-api`, `gas`), charged with the spec's
`GAS_SCHEDULE`, all through the accessor's phase (a refused charge poisons it). `MeteredHasher`
and `metered_from_slice` charge before the work; `MeteredReader` charges each call right after
its inner read, for the bytes that read delivered (so it never charges for bytes it did not
deliver; when the charge is refused, the bytes are already in the caller's buffer, but the
phase is poisoned, so they cannot lead to a kept write):

| Utility | Charge |
|---|---|
| `MeteredHasher` (SHA-256, the state hasher) | `hash_per_byte·len` per `update`, `hash_update` for `finalize`: hashing `n` bytes costs `hash_update + hash_per_byte·n` however it is split, like hashing a state value (upstream: a fixed cost per update, the finalization free) |
| `MeteredBorshDeserialize::metered_from_slice` | `decode_per_byte·len` for the whole input, then `borsh::from_slice` (trailing bytes rejected, after being charged). Upstream charged per read call while decoding and left trailing bytes to the caller |
| `MeteredReader` (`io::Read`) | `per_read_bias + per_byte·n` per call that delivers `n > 0` bytes (`new`: `decode_per_byte`, no bias). `read_exact` charges the bytes it consumed also when the input ends or the inner reader fails, and a refused charge is then the error (upstream discarded it: the bytes were free) |

## Witness hints and storage proofs

The native prover records a **witness** for the zk guest (`selendra-state`: `Witness`,
`ArrayWitness`): an ordered list of hints, each the **borsh** encoding of one value. The guest
consumes them in the same order.

- `Witness::try_get_hint` / `get_hint` decode with `borsh::from_slice`, so trailing bytes are
  rejected and each hint has one accepted encoding (upstream used `T::deserialize(&mut slice)`,
  which ignored them). A hint is consumed even when it fails to decode.
- Every hint is unverified until `Storage::compute_state_update` checks the reads against the
  previous state root. A missing or undecodable hint is an **invalid witness**: `get_hint`
  panics, which is the intended result (no proof), and must never become a recoverable error.
  Leftover hints do not change the result but make the witness malleable:
  `Witness::ensure_consumed` reports them, and the guest's state transition must fail on them
  after `materialize_update` (Phase 8; upstream asserts `witness.is_empty()` there).
- `ArrayWitness` itself: borsh like `Vec<Vec<u8>>` (the remaining hints); serde a sequence of
  hints, each `0x` + lowercase hex in JSON and a byte sequence in binary formats.
- Hints are consensus types (`Witness::add_hint`, `try_get_hint` and `get_hint` require
  `ConsensusType`; `compile_fail` doctests on `Witness` pin each with a `usize`): the 32-bit
  guest decodes what the native prover encoded, so every hint type decodes the same natively
  and on 32 bits. No hint has an unbounded `usize`: the only `usize` fields are the two in
  `NomtProof` (the multi-proof hint), which its decoder bounds (see "Consensus types").
- Hint types: a read value is `Option<SlotValue>`; a size query's answer is the bare leaf,
  `Option<NodeLeaf>` (never upstream's `NodeLeafAndMaybeValue` with a `ReadType` tag the guest
  had to check). The exact sequence, including the proof hints of `compute_state_update`, is
  defined by each storage (see the `Storage` docs, "The witness protocol").
- A checkpoint's versions (visible slot number, rollup height) are read from its own state,
  never passed in from outside the checkpoint:
  - by the closure of `StateCheckpoint::new_with`: the checkpoint's first reads, so their
    hints come first in the witness and they are verified against the prior state root;
  - by the closure of `refresh_versions`: reads of the checkpoint's current state, so values
    the kernel wrote earlier in the block come from the checkpoint's write cache (no hint);
    only a key not yet read or written is a first read, with a hint, verified.

  Either way the reads are committed at once, so a later `discard_revertable_storage_cache`
  cannot drop them (or the writes they read) from verification.

  `refresh_versions` commits everything revertable in the checkpoint, so it belongs between
  transactions. The compiler enforces that for transactions run on a `TxScratchpad`: the
  scratchpad (and the `MeteredTx` phases that own it) takes the checkpoint by value and gives
  it back only from `commit`/`revert`, with no way to reach it in between, so refreshing
  during a transaction does not compile (E0382, E0616; doctests on `refresh_versions`). It
  does not cover writes made on the checkpoint directly (kernel, block hooks) or a committed
  scratchpad's writes (a transaction's, or genesis's: `GenesisStateAccessor` writes through a
  scratchpad): a caller that may still drop those with
  `discard_revertable_storage_cache` (a sequencer dropping a transaction) must decide before
  refreshing.

State leaves (changing either changes every state root or witness):

| Item | Encoding |
|---|---|
| `NodeLeaf` (borsh, e.g. a leaf hint) | `size` (u32 LE) ‖ `val_hash` (32 bytes): 36 bytes |
| What a leaf commits to: `val_hash_and_size` | `val_hash` (32 bytes) ‖ `size` (u32 LE): 36 bytes |
| `val_hash` | `Storage::Hasher(value bytes)` (SHA-256) |
| `size` | `SlotValue::size()`: the length as `u32`, saturating at `u32::MAX` (never reached in the 32-bit guest, where a value holds < 2^31 bytes; upstream panicked) |

`StorageProof<P>` (from API clients and light clients): borsh the fields in order — `key`
(`SlotKey`), `value` (`Option<SlotValue>`, tag `0`/`1`), `proof` (`P`), `namespace`
(`ProvableNamespace`). JSON: an object with exactly the fields `key`, `value` (required, `null`
when absent), `proof`, `namespace`; no unknown fields, no array form. Verify a proof with the
container's `verify_proof`, which checks the namespace, that the key belongs to that container
(prefix, and for maps that the key bytes are the canonical encoding of the decoded key), then
opens it against the root; `Storage::open_proof` alone does not check the container.

## NOMT state trees, roots and proofs

Each provable namespace (user, kernel) is one NOMT binary trie hashed with
`BinaryHasher<Storage::Hasher>`, where the hasher is always `selendra_state::StateHasher`
(SHA-256, `sha2 =0.10.9`, the version the SP1 guest patches): internal node `H(left ‖ right)`
with the MSB cleared, leaf `H(key_path ‖ value_hash)` with the MSB set, `[0; 32]` the empty
sub-trie. A slot is the leaf with:

| Item | Value |
|---|---|
| `key_path` | `H(SlotKey bytes)`, the whole key including its prefix (nobody chooses a key's tree position); `selendra_state::key_path` |
| `value_hash` | `H(val_hash_and_size)` (NOMT stores the 36 bytes `val_hash_and_size` as the leaf's value; `selendra_state::leaf_value_bytes`) |

The verifier and the node's prover call the same two functions. The leaf hint's borsh order
(`size ‖ val_hash`) is not what the tree commits to (`val_hash ‖ size`): only the hint's fields
are used. The MSB tag is what keeps a leaf's 64-byte preimage from being opened as an internal
node's children and the reverse (`crates/state/src/nomt/vectors.rs` shows both attacks on an
untagged hasher); it leaves 255 bits of each node hash (collisions about 2^127.5).

Known answer (`crates/state/src/nomt/vectors.rs`, checked against real NOMT and recomputed with
Python's `hashlib`): the slot keys `0x010101` → `0x0a000000` and `0x010102` → `0x14000000`
(`StateMap<u8, u32>` at prefix `[1, 1]`, entries `1 → 10`, `2 → 20`) give the key path
`0x75c8fd04ad916aec3e3d5cb76a452b116b3d4d0912a0a485e9fb8e3d240e210c` and value hash
`0x8779dca21abd1566b0e17b01af2b08520fdd985127b1b8862e193a47d9adc843` for the first, and the
tree root `0x41fb4b75571d866034946fd190e7baaa0e6e8add2e241bd666804ee9e8a50c92`. With that user
tree and an empty kernel tree, the global root (below) is
`0xb92091904e678ae0016fee3132b4468fbe773646fee760e546518bebb0c05c9b`. These are
`selendra_state::test_vectors` (feature `test-utils`), and the node's prover storage is checked
against them (`crates/db/src/prover/tests.rs`).

`StorageRoot` (the state root, `Storage::Root` of the NOMT storages):

- borsh: `user_root ‖ kernel_root`, exactly 64 raw bytes (no length prefix). Stored by the node.
- JSON / `Display`: one `0x` + lowercase hex string of the 64 bytes (binary serde formats: 64
  bytes). Wrong length, missing `0x` and uppercase are rejected.
- Pre-genesis: 64 zero bytes (both trees empty).
- `global_root()` (what the zk proof commits to): `H("SELENDRA/state-root/v1" ‖ user_root ‖
  kernel_root)`, tag `GLOBAL_ROOT_TAG`. Upstream hashed the untagged `user_root ‖ kernel_root`,
  a 64-byte preimage with the exact shape of a NOMT internal node: the global root was (but for
  one bit) the root of a tree with the user tree on the left and the kernel tree on the right.
  Pinned: pre-genesis `0xf47d4e573e5b2d5c704dab9cf25e6e17c14c3675344d4cb0240709bb8c568ad2`.

`NomtProof` (`Storage::Proof` of the NOMT storages, and their multi-proof hint): a nomt-core
`MultiProof` that is well-formed. nomt-core's own type is malleable (a `TriePosition` compares
only its first `depth` bits, so the bits past them and its `node_index` take any value) and its
verification indexes unchecked (it panics on depth > 256, too few siblings, a path depth above
its bisection, a path that is a prefix of another). Decoding therefore checks:

- every terminator position has depth ≤ 256, equal to its path's depth, zero bits past the
  depth and the `node_index` derived from its path (equal to `TriePosition::from_path_and_depth`
  of its masked path; the root position at depth 0);
- terminal paths strictly ascending, none a prefix of the next;
- each path's depth where verification places its terminal, and exactly as many siblings as
  verification consumes (a hash-free walk of nomt-core's `verify_range`);
- the input is the re-encoding of the result.

borsh: nomt-core 1.0.5's borsh encoding of the `MultiProof`: `paths` (`u32` LE count, then per
path the terminal and `depth` as `u64` LE), then `siblings` (`u32` LE count, then 32 bytes each).
A terminal is tag `0` + leaf (`key_path`, `value_hash`) or tag `1` + terminator position (32
path bytes, `depth` `u16` LE, `node_index` `u64` LE). Pinned in `nomt/vectors.rs` (a real NOMT
proof and a three-terminal one), so a nomt-core upgrade that changes it fails the tests. JSON:
the borsh bytes as one `0x` + lowercase hex string (binary serde formats: the bytes);
nomt-core's derived serde form is not accepted (unknown fields, array form).

The verifier also rejects (as an invalid witness, not a decoding error) a multi-proof with a
path that no access of the block needs, and an empty multi-proof for accesses (NOMT proves keys
of an empty tree with one root terminator), so each execution has one witness.

Witness hints of the NOMT storages, in order: one `Option<NodeLeaf>` per `get_leaf`, one
`Option<SlotValue>` per `get` and per `put_in_witness` (the guest reads that one with `get`),
then in `compute_state_update` one `NomtProof` for the user namespace and then one for the
kernel namespace, each only if that namespace has a read or a write in the block
(`namespace_needs_proof`, shared by prover and verifier). Historical and unbound reads add
nothing. A namespace whose only access is a delete of an absent key is accessed: it gets a
proof (the prover must still give NOMT such deletes as reads of the key's absence: NOMT 1.0.5
panics committing a session whose only changes are such deletes into an empty database).

## Node state databases (on disk)

What a node stores (`selendra-db`; node-only, not consensus: a format change needs a migration
or a resync, never a fork). Under the database directory: the NOMT trees `user_nomt/` and
`kernel_nomt/` (key path `H(SlotKey)` → the 36 bytes `val_hash_and_size`, as above; NOMT's own
file format), and four RocksDB instances. Versions (slot numbers) and other numbers in keys are
big-endian (`u64`: 8 bytes, `u32`: 4 bytes), so byte order is number order.

| Column family | RocksDB | Key | Value |
|---|---|---|---|
| `user_state_values`, `kernel_state_values` | `state-db/` (live) | the raw `SlotKey` bytes | the raw `SlotValue` bytes; a deleted key is absent |
| `user_state_historical_values`, `kernel_state_historical_values` | `archival-state-db/` | `SlotKey` bytes ‖ version | `0x01 ‖ value` for a write, `0x00` for a delete |
| `user_state_pruning`, `kernel_state_pruning` | `archival-state-db/` | version ‖ `SlotKey` bytes | empty |
| `user_state_version_metadata`, `kernel_state_version_metadata` | both | `[0]` committed version (live), `[1]` pruned version (archival) | version |
| `state_root_hashes` | both, and `accessory/` | version | the 64 bytes `user_root ‖ kernel_root` (= `StorageRoot` borsh) |
| `module_accessory_state` | `accessory/` | borsh `Vec<u8>` key ‖ version | borsh `Option<Vec<u8>>` (`None`: deleted) |
| `accessory_keys_by_version` | `accessory/` | version ‖ borsh `Vec<u8>` key | empty |
| `db_metadata` | `accessory/` | ASCII name: `state_hasher`, `accessory_pruned_version` | `state_hasher`: the 32 bytes `H("SELENDRA/state-hasher/v1")`; `accessory_pruned_version`: the accessory pruning watermark (`u64`) |
| `slot_by_number` | `ledger/` | slot number | borsh `StoredSlot`: DA hash (32), DA height (`u64`), roots (64: `user ‖ kernel`), timestamp (`i64` ms), then the batch, transaction, event and discarded-blob ranges (each `start ‖ end`, `u64`) |
| `slot_by_hash` | `ledger/` | DA block hash (32) | slot number |
| `batch_by_number`, `tx_by_number`, `event_by_number`, `discarded_blob_by_number` | `ledger/` | item number | borsh `StoredBatch` (hash, tx range, receipt bytes, slot), `StoredTransaction` (hash, event range, `Option` body bytes, receipt bytes, batch), `StoredEvent`, `StoredDiscardedBlob` (`DiscardedBlob`, slot) |
| `batch_by_hash`, `tx_by_hash`, `discarded_blob_by_hash` | `ledger/` | hash (32) ‖ item number | empty |
| `event_by_key` | `ledger/` | `u16` key length ‖ event key (at most `MAX_EVENT_KEY_LEN` = 256 bytes: `selendra-state`'s constant, which the state transition function enforces when an event is emitted) ‖ tx number ‖ event number | empty |
| `event_count_by_key` | `ledger/` | the raw event key | count (`u64` big-endian; no row at 0) |
| `aggregated_proof_by_slot` | `ledger/` | slot number ‖ `u32` index | the proof bytes |
| `proof_receipt_by_slot` | `ledger/` | slot number ‖ `u32` index | borsh `([u8; 32], Vec<u8>)`: blob hash, receipt bytes |
| `proof_receipt_by_hash` | `ledger/` | blob hash (32) ‖ slot number ‖ `u32` index | empty |
| `stf_info_by_slot` | `ledger/` | slot number | the STF info bytes |

- The archival value is tagged so an empty value (e.g. a `StateValue<()>`, borsh of `()` is
  empty) is not read back as a delete; upstream rockbound archived deletes as the empty string,
  so its databases are not readable by ours (any other archival value is reported as
  corruption).
- A historical read of a key at version `v` takes the row `key ‖ v'` with the largest `v' <= v`
  and skips rows of other keys that start with the same bytes (a `StateVec`'s length at `P` and
  its element 0 at `P ‖ 0u64`; upstream rockbound returned "absent" there).
- Every decoder rejects data that is not exactly an encoding (wrong length, trailing bytes):
  stored data that does not decode is an error, never a panic.
- Every committed version stores its root in all four RocksDB instances (the ledger in its slot
  row: one slot per version), and the NOMT trees hold the newest one, so the databases are
  checked against each other when opened.
- Ledger receipts, transaction bodies, proofs and STF info are opaque bytes; their encoding is
  the node's (borsh, Phase 10). Item numbers (batch, transaction, event, discarded blob) count
  from 0 across slots, and each slot records its four ranges, so the next numbers come from the
  newest slot alone. A slot's writes are point writes only (a snapshot reader cannot see range
  deletes); a rollback (startup crash recovery) uses range deletes and is written straight to
  the database.
- Hasher guard: the first open of empty databases writes `db_metadata/state_hasher` with the
  configured hasher `H` (`SHA-256("SELENDRA/state-hasher/v1")` =
  `0x83500e863799fb8a52f07a55b6360bc1e83f638c765875a926ea0fd7ac582aaf`); every later open
  must compute the same tag, before anything writes data hashed with `H`. (Opening the
  databases writes nothing hashed with `H` but can already change files: NOMT's own log replay
  and hash-table growth, RocksDB creating missing column families.) Databases that hold data
  but no tag are refused (databases from before the guard: resync).
- Pruning (`selendra-db` `pruner`) deletes rows of the archival and accessory stores up to a
  cutoff version, consuming the index rows (`*_pruning`, `accessory_keys_by_version`) it
  inspects: a row is deleted when a newer write of its key at or below the cutoff exists, and a
  key's newest row at or below the cutoff only if it is a delete marker. The watermarks
  (`[1]` in each `*_version_metadata` of `archival-state-db/`, `db_metadata/accessory_pruned_version`)
  are the newest version whose reads may have lost a row: reads at or below them are
  `PrunedVersion` errors. The ledger and `state_root_hashes` are not pruned.
- Upstream's legacy `*_jmt_values` column-family names are not used (fresh chain).

## Signatures

Never sign or verify a bare payload. Use `selendra_primitives::signing`, which signs
`0xB5 "SELENDRA" | version | domain | chain_id (u64 LE) | payload`, so a signature is bound to
its purpose (`SigningDomain`) and its network (the chain ID: chain-state's genesis value,
1961 on every network today, read from state per block) and can never be a
valid Ethereum transaction or EIP-191/712 message.

The signed bytes are a `SigningBytes`, a newtype with a private field that only
`signing_bytes(domain, chain_id, payload)` builds; `verify_signing_bytes` and
`sign_signing_bytes` take it, and the `verify`/`sign` convenience functions build it. APIs that
verify signatures over protocol messages (transactions, the authenticator) take
`&SigningBytes`, so a bare payload is a type error. `Signature::verify` / `PrivateKey::sign` on
raw bytes are the low-level layer (key tests, RFC 8032 vectors).

Account addresses: an ed25519 key's native account (and a multisig credential's) is
`Address::from_hash_prefix` of its 32-byte credential (the first 28 bytes); a secp256k1 key's
account is its Ethereum address (`MultiAddress::Vm`). There is no `From<CredentialId>` for
`Address` or `MultiAddress`: a credential does not say which kind of key produced it.

## Mock adapters

`selendra-mock-da` and `selendra-mock-zkvm` (tests and local chains only: the mock DA verifier
accepts every claim, and a mock proof is a claim its verifier believes). Their types are still
held to the rules above, because modules store them (`DaSpec::SlotHash`/`Address`, the code
commitment) and the guest decodes them. Every public borsh type is a consensus type
(`MockHash`, `MockAddress`, `MockDaSpec`, `MockCodeCommitment`, `MockProof`).

| Type | borsh | Text and JSON | Binary serde (postcard) |
|---|---|---|---|
| `MockHash` (block hash, blob hash, transaction id) | the 32 bytes | `0x` + 64 lowercase hex digits | a sequence of 32 bytes |
| `MockAddress` (`MockDaSpec::Address`) | the 32 bytes | `0x` + 64 lowercase hex digits (schema `^0x[a-f0-9]{64}$`) | a sequence of 32 bytes |
| `MockCodeCommitment` (= its `CodeCommitmentHash`; upstream: 8 bytes, zero-padded) | the 32 bytes | JSON only (no `Display`/`FromStr`): `0x` + 64 lowercase hex digits | a sequence of 32 bytes |
| `MockProof` | `is_valid` (`0`/`1`) ‖ `pub_data` (`u32` LE length, bytes) ‖ `code_commitment` (32 bytes) | none | none |
| `MockDaSpec` | nothing (a unit struct) | none | none |
| `MockBlockHeader` (serde only) | none | an object with exactly `height`, `prev_hash`, `hash`, `time` (milliseconds); no array form | the fields in order |
| `MockBlob` (serde only: never stored or signed) | none | an object with exactly `address`, `hash`, `blob`; `blob` an object with exactly `inner` (the bytes not verified yet) and `accumulator` (the verified bytes), each an array of byte values; no array forms, no string form of the bytes | the fields in order (`inner` and `accumulator` each a length, then the bytes) |
| `MockBlock` (native, serde only) | none | an object with exactly `header`, `batch_blobs`, `proof_blobs`; no array form | the fields in order |

- Text and JSON accept only the form they print (no missing `0x`, no uppercase; upstream
  accepted both for addresses and printed no prefix in JSON).
- A `MockProof` is decoded with `borsh::from_slice` by every verifier entry point
  (`verify_with_proof`, `verify_with_pub_values`, `extract_public_data`), and so is its public
  data: trailing bytes are rejected and malformed input is an error, never a panic (upstream:
  bincode, and the host `expect`ed inner proofs to decode). `verify_with_pub_values` takes the
  whole encoded `MockProof` (the mock has no separate proof channel).
- The mock guest's hint is the postcard encoding of one value (`encode_hint`), read with
  `postcard::take_from_bytes` and rejected unless every byte is consumed (upstream:
  `bincode::deserialize`, which ignored trailing bytes). postcard accepts over-long varints, so
  a hint has one accepted value, not one accepted encoding: hints are prover-internal, and the
  proof's public output is what counts. `try_read_from_host` returns the error;
  `ZkvmGuest::read_from_host` panics on it (a guest cannot continue without its hint: no proof).
- The guest's public output is the concatenation of the borsh encodings of every committed
  item, like SP1's `commit_slice` (upstream kept only the last commit).
- `MockBlockHeader::new(height, time)` derives the hashes from the height: `height` (parent)
  and `height + 1` (block), each a big-endian `u128` in the first 16 bytes, then zeros (upstream
  added 1 to a `u64` and overflowed at `u64::MAX`). `MockBlob::new_with_hash` hashes the data
  as `SHA-256(SHA-256(data))`.

## Blob formats

What a DA blob holds, borsh, the whole blob with no trailing bytes. A blob's id is the DA blob
hash (P8-08). One batch per blob (several come with Phase 11).

| Namespace | Sender | Contents |
|---|---|---|
| batch | the preferred sequencer, under `SoftConfirmationsKernel` | `PreferredBatchData` |
| proof | the preferred sequencer, under `SoftConfirmationsKernel` | `PreferredProofData` |
| batch | a registered, active sequencer | `Vec<FullyBakedTx>` |
| batch | anyone else (an emergency registration) | one `FullyBakedTx`, the blob at most 1_000 bytes |
| proof | a registered, active sequencer | `Vec<u8>`, whose bytes are the borsh `ProofBlob` |

The preferred sequencer's formats (Phase 8 S7, `selendra-blob-storage`); under `BasicKernel` it
posts the same formats as everyone else.

- **`PreferredBatchData`**: `sequence_number: u64`, `visible_slots_to_advance: u8` (`0` allowed),
  `timestamp: u64` (the block time it claims, in seconds), `txs: Vec<FullyBakedTx>`.
- **`PreferredProofData`**: `sequence_number: u64`, `proof: Vec<u8>` (the borsh `ProofBlob`).

Batches and proofs share one sequence, starting at 0.

**`ProofBlob`** (Phase 8 S11b, `selendra-modules-api`): what the bytes of a proof blob are.
Blob selection decodes only the outer `Vec<u8>`; the state transition function decodes the
`ProofBlob` with metered borsh (no trailing bytes) on the proof's pre-execution meter.

- `proof: ProofType`: borsh tag, then the value. One variant, `0` `ZkAggregatedProof(
  SerializedAggregatedProof)` (`u32` LE length, then the proof's bytes, which the outer zkVM
  decodes). There is no optimistic mode, so upstream's attestation and challenge variants are not
  ported; the tag leaves room in the format.
- `details: TxDetails`: the transactions' fee details. The sequencer pays `max_fee` in SEL from
  its own rollup address: `fee_token` and `fee_sponsorship` must be `None`. `runtime_version` is
  **not checked** on proofs (a proof is not signed; upstream does not check its chain-hash
  fragment on them either). The tip goes back to the payer.

## Module system types

`selendra-modules-api` (Phase 5). Every public borsh type is a consensus type (`Amount`,
`GasUnit<N>`, `GasPrice<N>`, `BlockGasInfo<G>`, `ModuleId` and every `hash32_id!` type,
`OperatingMode`, `SequencerType`, `PriorityFeeBips`, `Percent`, `TxDetails<S>`, `NotInstantiable`,
`SelendraSpec`, and the transaction types below: `Transaction`, `Version0`, `Version1`,
`PubKeyAndSignature`, `UnsignedTransaction`, the signing payloads, `UniquenessData`,
`RuntimeCommitment`; the authenticator's envelope `AuthenticatorInput`; the sequencer
registry's `AllowedSequencer<S>`), and a spec's `Gas` and `Address`, a module's call messages and events
(`Module::CallMessage`: `CallMessage`; `Module::Event`) and a runtime's call type
(`DispatchCall::Decodable`) must be (trait bounds).

| Type | borsh | JSON (and other human-readable formats) | Binary serde (postcard) |
|---|---|---|---|
| `Amount` (token base units) | `u128` LE (16 bytes) | a decimal **string**: digits only, no sign, no leading zeros (`"0"` itself excepted), at most `u128::MAX`; a JSON number is rejected. `FromStr`/`Display` the same. Schema: `^(0\|[1-9][0-9]*)$`, `maxLength` 39 | `u128` |
| `GasUnit<N>` (gas; `Spec::Gas` = `GasUnit<2>`) | the `N` values, `u64` LE each, no length prefix | an array of exactly `N` numbers (schema `GasUnit{N}`) | as `[u64; N]` |
| `GasPrice<N>` | the `N` amounts, `u128` LE each, no length prefix | an array of exactly `N` amount strings (schema `GasPrice{N}`, items `Amount`; upstream's schema said numbers) | as `[Amount; N]` |
| `BlockGasInfo<G>` | `gas_limit`, `gas_used`, `base_fee_per_gas` (64 bytes for `GasUnit<2>`) | an object with exactly `gas_limit`, `gas_used`, `base_fee_per_gas`; no unknown fields, no array form | the fields in order |
| `ModuleId` and every `hash32_id!` id | the 32 bytes | bech32m `<prefix>1…` (`module_1…` for `ModuleId`): lowercase only, the canonical encoding only (no extra padding symbol, zero padding bits); `FromStr`/`Display` the same. Schema named after the type, pattern `^<prefix>1[02-9ac-hj-np-z]{58}$` | the 32 bytes |
| `OperatingMode` | one byte, explicit tags: `1` = `Zk`, `2` = `Operator` (`0` never assigned) | `"zk"` / `"operator"`, a string only (no map form `{"zk":null}`) | the variant index |
| `SequencerType` | one byte: `0` = `Preferred`, `1` = `NonPreferred` | `"Preferred"` / `"NonPreferred"`, a string only (no map form `{"Preferred":null}`; P7-18) | the variant index |
| `PriorityFeeBips` (basis points: `100` = 1%) | `u64` LE | a number | `u64` |
| `Percent` (a whole percentage) | one byte, `0` to `100`; a larger byte is rejected (`InvalidData`) | a number `0` to `100`; another number, a string, a fraction or a negative one is rejected. Schema: integer, minimum 0, maximum 100 | `u8` |
| `TxDetails<S>` (a transaction's fees, gas limit, fee token, fee sponsorship and runtime version) | `max_priority_fee_bips` (`u64`), `max_fee` (`u128`), `gas_limit` (`Option<S::Gas>`: tag `0`, or tag `1` and the gas), `fee_token` (`Option<TokenId>`), `fee_sponsorship` (`Option<SponsorshipId>`: tag `0`, or tag `1` and 32 bytes), `runtime_version` (`u32`), all LE: 31 bytes with the three options empty, 16 more with a gas limit (`GasUnit<2>`), 32 more for each id | an object with exactly these six fields: `gas_limit`, `fee_token` and `fee_sponsorship` a value or `null` (never missing), `max_fee` an amount string, the others numbers; unknown fields (upstream's `chain_hash_fragment` included) rejected | the fields in order |
| `NotInstantiable` (call message of a module without calls) | never decodes (no values) | never decodes; schema `false` (no value matches), inlined where used, so a runtime's call or event schema admits nothing under the name of a module without calls or events (it was `null`, which `null` matched); as a root schema `{"not": {}}` | never decodes |
| `SelendraSpec` (a marker) | no bytes | `null` | nothing |

- **`ModuleId`** = `SHA-256("SELENDRA/module-id/v1" ‖ name)` with the state hasher, from the
  module's stable name (`^[a-z][a-z0-9_]{0,31}$`, checked by the module derive), not from its
  Rust path. Known answer: `bank` → `module_1hudzpucnkw7pzx8eye8am5g00y7xtduwfr5dcuepvnkhwrkwa07shpzs2t`.
- **`hash32_id!`** prefixes are 1 to 20 characters of `a-z`, `0-9`, `_` (checked at compile
  time); 32 bytes are 52 data symbols, the last holding 4 padding bits, which must be zero
  (upstream accepted any: 16 strings per id).
- **Gas arithmetic** is checked per dimension; an overflow is an error or `None`, never a wrap,
  a saturation or a panic. A gas value in tokens is `Σ gas[i] · price[i]` (`checked_value`).
- **`MAX_SEQUENCER_EXEC_GAS_PER_TX`** = `[1_000_000_000, 1_000_000_000]`: the most pre-execution
  gas a sequencer pays for one transaction that fails before it pays for itself. Blob selection
  escrows it per transaction; the pre-execution meter is to be capped at it. Upstream's value,
  which Phase 12 calibrates.
- **Gas meters** change only through atomic charges: a refused charge changes nothing (upstream's
  slot meter reduced the preferred sequencer's budget before checking the slot's), and their
  fields are private. A transaction meter keeps `remaining + used == initial` and the value of
  the gas used computable at its price. The slot meter gives the preferred sequencer
  `⌊limit / 10⌋ · 9` of each dimension.
- **`Percent`:** `apply(a) = ⌊a · p / 100⌋`, exact for every `u128` and infallible (upstream's
  `BurnRate` panicked out of range). `apply` rounds down; upstream's `BurnRate::apply` returned the
  reward `⌊(100 − rate)% · amount⌋`, which is `rate.complement().apply(amount)` here (the rounding
  unit goes to the burn).
- **Priority fee:** `apply(quantity) = ⌊quantity · bips / 10_000⌋`, exact for every `u128`
  quantity (upstream dropped a remainder above `2^64`), an error if it does not fit;
  `from_percentage` is checked.
- **Gas schedule** (`Spec::GAS_SCHEDULE`): per-operation costs only (state access as in "Metered
  state access", encoding per byte, public-key decode, signature verification fixed and per
  byte per scheme, events). Block and transaction gas limits and the base fee are runtime values
  (Phase 6 `fee-params`), not constants. `SelendraSpec`'s values are placeholders until Phase 6
  calibrates them.
- **`TxDetails::runtime_version`** selects an entry of the runtime's version table (the spec
  version and schema hash the signing payload commits to); it replaces upstream's 64-bit
  `chain_hash_fragment`. Phase 6 S10 added the fee token and the fee sponsorship (a pre-genesis
  format change; "Native transactions" below).
  `Context` and `AuthenticatedTransactionData` are never serialized.

### Receipts (Phase 8 S1)

Receipts are native records: not hashed, not in a proof's public data, not in state, so they are
not consensus types (a revert reason is a `ModuleError`, arbitrary JSON that may hold floats). The
API serves them as serde JSON; the ledger stores them as opaque bytes, whose encoding Phase 10
picks.

- **Transactions** (`tx_receipt`): the contents of a successful, reverted, skipped or ignored
  transaction each hold `gas_used`, with no unknown fields. A reverted one adds `reason`, a skipped
  one `error`, an ignored one `index`: its position in the batch, a `u32`.
- **`TxProcessingError`** (externally tagged, `snake_case`, each with a string reason):
  `authentication_failed`, `check_uniqueness_failed`, `cannot_reserve_gas`,
  `cannot_resolve_context`, `mark_tx_attempted_failed`, `out_of_gas`, `settlement_failed`
  (`GasEnforcer::settle` or `reward_prover_from_sequencer_balance` returned an error: a bug or
  corrupt state; the transaction's writes were dropped and the sequencer is not penalized),
  `not_forced_registration` (a forced transaction whose call is not the sequencer registry's
  `Register`; nothing was marked or paid), `forced_registration_not_from_sender` (a forced
  `Register` of a DA address other than the blob's sender; nothing was marked or paid),
  `registration_in_batch` (a `Register` in a registered sequencer's batch; the sequencer is
  penalized, the signer neither marked nor charged).
- **Batches** (`batch`): `BatchSequencerReceipt` is `{da_address, gas_price, gas_used, outcome:
  {rewards}}`, with no unknown fields. `BatchWithId` has no encoding.
  `SelectedBlob`, `BlobDataWithId` and the blob selector's output are in-process only too.
  A forced registration (Phase 8 S11a) has a batch receipt of its own: `batch_hash` the blob's
  hash, `da_address` the blob's sender (no registered sequencer), zero `rewards`, and one
  transaction receipt, or one ignored receipt at index 0.
- **`Rewards`**: a consensus type. Borsh is two `Amount`s, the reward then the penalty (32 bytes);
  JSON is `{"accumulated_reward": "…", "accumulated_penalty": "…"}`, with no unknown fields.
- **Proof receipts**: `gas_used` and `gas_price` are typed (the STF's `Gas` and `GasPrice`), no
  longer bare vectors.

### Modules

A module's identity is two constants of `ModuleInfo`, written once, intrinsic to the module
type (a module nested in another as a dependency has the same ones):

- **`DISCRIMINANT: u8`** numbers the module for everything: the first byte of every state
  prefix of the module (`Prefix::new(DISCRIMINANT, item)`), and the tag of its calls and events
  in the runtime's encodings. Unique within a runtime, never `0`.
- **`NAME`** (`^[a-z][a-z0-9_]{0,31}$`), unique within a runtime: the key of the module's
  calls and events in JSON, the first half of its event keys, and the source of its
  `ModuleId`.

Upstream named a module three ways: its `prefix()` (REST names) and id from its Rust path,
the module byte of its state prefixes from a `constants.toml` discriminant, its call tags from
its position in the runtime.

**Module discriminants.**

| Range | For |
|---|---|
| 0 | reserved (rejected by the module derive and the runtime's checks) |
| 1–127 | Selendra's runtime modules (allocated below, each pinned by a known-answer test) |
| 128–223 | other modules (future, applications) |
| 224–255 | test modules |

Only `0` is enforced: nothing can tell a test module from a production one.

Selendra's runtime modules (Phase 6 plan, §2). A discriminant is the first byte of every state
prefix of its module and the tag of its calls and events, so once a network has a genesis it is
never reused or renumbered; reserved entries keep their number for the module named. Each
module crate pins its row (`test_utils::assert_module_layout`).

| Discriminant | Name | Crate | Phase |
|---|---|---|---|
| 1 | `governance` | `selendra-governance` | 6 |
| 2 | `bank` | `selendra-bank` | 6 |
| 3 | `accounts` | `selendra-accounts` | 6 |
| 4 | `uniqueness` | `selendra-uniqueness` | 6 |
| 5 | `fee_params` | `selendra-fee-params` | 6 |
| 6 | `sequencer_registry` | `selendra-sequencer-registry` | 6 |
| 7 | `operator_incentives` | `selendra-operator-incentives` | 6 |
| 8 | `prover_incentives` | `selendra-prover-incentives` | 6 (proof processing: 8) |
| 9 | `operating_mode` | `selendra-operating-mode` | 6 |
| 10 | `price_oracle` | `selendra-price-oracle` | 6 |
| 11 | `fee_tokens` | `selendra-fee-tokens` | 6 |
| 12 | `fee_sponsor` | `selendra-fee-sponsor` | 6 |
| 13 | `chain_state` | `selendra-chain-state` | 8 |
| 14 | `blob_storage` | `selendra-blob-storage` | 8 |
| 15 | `evm` | `selendra-evm` | 7 |
| 16 | `sequencing_params` | reserved | 11 |
| 17 | `timelock` | reserved | later |
| 18–127 | | free | |

**`#[derive(ModuleInfo)]`** (`selendra-modules-api` re-exports it; it also implements
`Default`, the module's constructor) reads the identity from
`#[module_info(discriminant = N, name = "…")]` (an integer literal in 1..=255 and a valid
name, each exactly once) and one attribute per field: `#[id]` (exactly one field: the
`ModuleId`, `ModuleId::from_name(NAME)`), `#[state(item = N)]` (optionally
`codec = path`: the codec is `path()` instead of `Default::default()`), `#[module]` (a
dependency, with the same spec) or `#[phantom]`. The first generic parameter is the spec; others
are allowed (the EVM is `Evm<S, C: ChainInfo<S>>`, and its `#[module]` field of type `C` is a
dependency like any other: the derive needed no change).
Anything else (a missing or repeated attribute or key, an unknown key, discriminant 0, an
invalid name, an item id outside 0..=255 or used twice, an enum or tuple struct) is a compile
error spanned at the input. A hand-written `ModuleInfo` gets none of these per-module checks:
it must itself keep a valid name, unique item ids, a `STATE_LAYOUT` that lists the prefixes it
builds, an `IDENTITY` built with `module_identity!` where the type is defined, and an id that is
`ModuleId::from_name(NAME)`. The checks between modules (unique
discriminants and names, dependencies, discriminant `0`: the runtime's layout check, below)
apply to it as to a derived module.

- **State items:** each `#[state(item = N)]` field is stored under the prefix
  `(DISCRIMINANT, N)`. Ids are explicit: reordering fields, renaming or moving the struct
  changes no prefix, and a removed (or `#[cfg]`'d-out) field leaves its id unused instead of
  renumbering every later item (upstream numbered items by position, with two different
  limits). `ModuleInfo::STATE_LAYOUT` lists each item's id (the second prefix byte) and field
  name (without `r#`), in item-id order; each module pins it with a known-answer test, so
  renumbering, renaming or dropping an item fails a test.
- **Identity:** `ModuleInfo::IDENTITY` is `{crate}@{version}::{module path}::{type}`, built
  where the type is defined (the derive; `module_identity!` for a hand-written impl). It is in
  no encoding and no state: the layout check (below) reads it to tell module types apart.
- **Dependencies:** `ModuleInfo::DEPENDENCIES` lists the descriptors of the modules a module
  holds (its `#[module]` fields, in field order: `ModuleDescriptor::of` each, carrying that
  module's discriminant, name, identity, state layout, dependencies and type name). Each must be
  the runtime's module with that discriminant and name. A held module keeps its own
  discriminant, so it reads and writes the same prefixes as the runtime's instance of that
  module. The runtime's
  genesis runs each module after its dependencies (`sort_values_by_modules_dependencies`:
  duplicates, a missing or mismatched dependency and cycles are errors; the order is
  deterministic, no hash collections).
- **Calls and events** of a module are consensus types. A runtime's call type
  (`DispatchCall::Decodable`) and event type (`RuntimeEventProcessor::RuntimeEvent`) encode as
  the module's `DISCRIMINANT` byte followed by the module's message (borsh), so adding,
  removing or reordering modules changes no encoding; an unknown tag does not decode, and
  `DispatchCall::decode` is `borsh::from_slice` (trailing bytes rejected). In JSON they are
  externally tagged by the module's `NAME` ("Runtimes" below).
- **Event keys** are `"{NAME}/{event_name}"` (`EventEmitter::emit_event`, e.g.
  `bank/Transfer`), from `ModuleEvent::event_name` (derived from the variant name), never from
  `Debug` output (upstream's were). An event carries the emitting module's discriminant, by
  which the runtime maps it to its event type (upstream: by `TypeId`). The key's length is
  charged with the event, and a key (derived or custom, `emit_event_with_custom_key`) of more
  than `MAX_EVENT_KEY_LEN` = 256 bytes reverts the call ("Metered state access").
  `#[derive(ModuleEvent)]` (enums only; the name is the variant's, without `r#`) rejects an
  event name of more than `MAX_EVENT_NAME_LEN` = 256 − 32 − 1 = 223 bytes at compile time:
  module names are at most `MAX_MODULE_NAME_LEN` = 32 bytes, so a derived key always fits.

### Runtimes

A runtime is a struct with one module per field, generic over its spec first; its derives
(`selendra-modules-api` re-exports them: `DispatchCall`, `MessageCodec`, `Genesis`, `Event`,
`Hooks`) generate its types next to it, named after it, with its visibility and generic
parameters: `{Runtime}Call`, `{Runtime}Event`, `{Runtime}GenesisConfig` (no fixed names, so two
runtimes can share a Rust module). Each module is the variant named after its field in
`PascalCase` (`sequencer_registry` → `SequencerRegistry`; two fields naming one variant are a
compile error); the encodings use only the module's `DISCRIMINANT` and `NAME`, never the
field's position or name.

| Type | borsh | JSON (and other human-readable formats) | Binary serde (postcard) |
|---|---|---|---|
| `{Runtime}Call` (`DispatchCall::Decodable`) | the module's `DISCRIMINANT` (one byte), then the module's `CallMessage` (borsh); a tag that is no module's discriminant is an error, and so are trailing bytes (`DispatchCall::decode` is `borsh::from_slice`) | an object with exactly one key, the module's `NAME`, holding the module's call message's JSON: `{"bank": …}`. Another key (the field's name included), two keys or none are errors. Schema: `oneOf` one object per module, inlined | the variant index is the module's `DISCRIMINANT` (a varint), then the message |
| `{Runtime}Event` (`RuntimeEventProcessor::RuntimeEvent`) | the same: the emitting module's `DISCRIMINANT`, then its `Event` | the same, keyed by the emitting module's `NAME` (upstream's was `untagged`: two modules' events of one type were the same JSON) | the same |
| `{Runtime}GenesisConfig` (`Genesis::Config`) | none | an object with exactly one field per module, named like the runtime's field, holding the module's `Config`; unknown fields (upstream's `chain_state` coupling included), duplicate fields and missing fields are errors, a missing field whose configuration is an `Option` included (write `null` for `None`: serde's derive would read the missing field as `None`), and so is an array. The serde impls are written out by the derive (strict, through `__private::deserialize_genesis_config`; serde's derive names primitive types unqualified and takes its bounds as strings, in which a `$crate::…` module type does not parse) | the fields in order |

The state transition function's `GenesisParams` (`selendra-stf`, a config file) is JSON: an
object with exactly `runtime` (the `{Runtime}GenesisConfig`) and `genesis_slot_number`.

Upstream tagged calls and events with the module's position in the runtime (a reordering was a
fork), derived strum discriminant enums and names, and named every generated type the same.

- **Layout check.** Within a runtime: no module has the discriminant `0`; no two modules have
  the same discriminant or the same name; every module's `DEPENDENCIES` are the runtime's
  modules with their `(DISCRIMINANT, NAME)`, deeply: the same identity, state layout and
  dependencies (`LayoutError::DependencyTypeMismatch` otherwise). A held module of another type
  with a runtime module's pair (two semver-incompatible versions of one module crate, or a
  copy) would write under that module's prefixes with its own item layout, and hold modules
  nothing else checks. When the held module is the runtime's, its own dependencies are checked
  as that module's (by induction, the whole closure). Constants cannot read type names, so the
  same generic module with other type arguments (`Third<S, u64>` held, `Third<S, u32>` in the
  runtime: one identity) passes the compile-time check; the run-time check
  (`validate_layout`) also compares `core::any::type_name` of each held module with the
  runtime module's. Descriptors cannot form a cycle (it fails to compile, E0391). And every
  held module is listed before its holder, so its hooks run first
  (`LayoutError::DependencyAfterHolder`).
  `check_layout` (a `const fn`) checks it on
  `DispatchCall::MODULES` (each module's descriptor, in field order); the runtime derives
  evaluate it as a constant wherever the runtime is used (its codecs both ways, JSON
  included, its JSON schema, `module_discriminant`/`module_name`, dispatch, `EncodeCall`,
  genesis and its configuration's codecs, event mapping, hooks), so a runtime that
  breaks it fails to compile (E0080, naming the rule) in every build that generates code
  (`cargo build`, `cargo test`, the node and guest binaries; not `cargo check`/clippy, which do
  not evaluate constants of generic code: a concrete runtime adds a free
  `const _: () = Runtime::<…>::__CHECK_LAYOUT;`, as `selendra-runtime` does). Genesis checks it again at run time,
  with the types, and so does `DispatchCall::validate_layout` (the node at startup, Phase 8/10:
  an upgrade does not rerun genesis). Upstream checked only that the runtime's own modules had distinct
  discriminants, and only at genesis.
- **Genesis** runs each module's genesis after its dependencies'
  (`sort_values_by_modules_dependencies`, deterministic; a cycle is an error), otherwise in field
  order; the first error is the runtime's.
- **Dispatch, events, hooks.** A call goes to its variant's module (`Module::call`, fully
  qualified), whose error comes back unchanged. An emitted event maps to the variant of the
  module whose discriminant it carries, if its type is that module's event type (upstream
  matched the `TypeId`: the first module with that type got every such event). The hooks call
  every module's hook in field order, fully qualified (never an inherent method of the same
  name); a transaction hook's first error stops the rest.

### Native transactions

`selendra_modules_api::transaction` (Phase 5 S10; the authenticator that reads them from their
envelope, below, is S11). A transaction is single-key (`Version0`) or multisig (`Version1`), signed
with ed25519 (`Transaction<R, S>`, `C = Ed25519CryptoSpec`) or secp256k1
(`Transaction<R, S, EvmCryptoSpec>`; software keys only, wallets use EIP-712 in Phase 7). No
legacy format (upstream's `legacy_v0`), no chain-hash fragment.

| Type | borsh | JSON |
|---|---|---|
| `Transaction` | tag `0` (V0) or `1` (V1), then the version's fields | `{"v0": …}` / `{"v1": …}` |
| `Version0` | `signature`, `pub_key`, `runtime_call`, `uniqueness`, `details`, `address_override` (`Option<S::Address>`) | an object with exactly these fields; `address_override` `null` for none, never missing |
| `Version1` | `signatures` (`u32` LE count ≤ 21, each `signature` then `pub_key`), `unused_pub_keys` (count ≤ 21, keys), `min_signers` (one byte), `runtime_call`, `uniqueness`, `details`, `address_override` | the same rule |
| `UnsignedTransaction` | `runtime_call`, `uniqueness`, `details`, `address_override` | the same rule |
| `TxDetails` | `max_priority_fee_bips` (`u64` LE), `max_fee` (`u128` LE, in the fee token's base units), `gas_limit` (option of the spec's gas), `fee_token` (option of a `TokenId`, 32 bytes), `fee_sponsorship` (option of a `SponsorshipId`, 32 bytes), `runtime_version` (`u32` LE); an option is a `0`/`1` tag byte then the value | an object with exactly these six fields; `max_fee` a decimal string; the three options `null` for none, never missing; the ids their bech32m strings |
| `TokenId` | the 32 bytes | `token_1…` (bech32m; the bank's ids end in the token's decimals) |
| `SponsorshipId` | the 32 bytes | `sponsor_1…` (bech32m) |
| `FeedId` (`selendra_price_oracle`) | the 32 bytes | `feed_1…` (bech32m; the price oracle's feed ids, defined in its crate) |
| `CallTarget` | tag (`0` = `Module`), then the module's discriminant (`u8`) (2 bytes); tag `1` = `Contract` (Phase 7 S6), then the 20 address bytes (21 bytes); tag 2 and above are rejected | `{"module": n}` (a number) or `{"contract": "0x…"}` (the address in `EthereumAddress`'s form: EIP-55 when written; lowercase, uppercase or a valid checksum when read); unknown fields, both keys and `null` are rejected. Ordered by tag: every `Module` is below every `Contract` |
| `UniquenessData` | tag (`0` = `Nonce`, `1` = `Generation`, `2` = `Window`), then the `u64` LE (9 bytes) | `{"nonce": n}`, `{"generation": n}`, `{"window": n}` (a number) |
| `TransactionSigningPayload` | tag `0` (V0) or `1` (V1), then the payload's fields | `{"v0": …}` / `{"v1": …}` |
| V0 payload | `runtime_call`, `uniqueness`, `details`, `signer` (the key), `address_override`, `runtime_commitment` (32 bytes) | an object with exactly these fields |
| V1 payload | `runtime_call`, `uniqueness`, `details`, `credential_address` (`S::Address`), `address_override`, `runtime_commitment` | the same |
| `RuntimeCommitment` | the 32 bytes | `0x` + 64 lowercase hex digits |

Keys and signatures encode as their raw bytes (ed25519: 32 and 64; secp256k1: the 33-byte
compressed key and `r ‖ s`, low-S) in borsh, `0x` + lowercase hex in JSON (upstream's
`hex_field_format` accepted any case and no prefix).

- **Signed bytes:** `signing_bytes(SigningDomain::Transaction, chain_id, SHA-256(borsh(payload)))`,
  i.e. `0xB5 "SELENDRA" ‖ 0x01 ‖ 0x01 ‖ chain_id (u64 LE) ‖ prehash`, 51 bytes (Phase 5 O2:
  the prehash, so a signature costs the same whatever the call's size; the payload's SHA-256
  is charged per byte, D17). Signatures are checked only against `SigningBytes`
  (`Transaction::verify_signature(&SigningBytes)`), never a bare payload (P5-07). The payload
  is never sent: the signer and the authenticator each build it from the transaction.
- **Runtime commitment:** `SHA-256("SELENDRA/runtime/v1" ‖ chain_id (u64 LE) ‖ spec_version
  (u32 LE) ‖ schema_hash)`, with `spec_version = details.runtime_version` and the schema hash
  the runtime's version table gives for it. A signature is valid only for one network and one
  runtime version's encoding of the call (upstream: a 32-byte `chain_hash`, selected by a
  64-bit fragment of itself). Phase 7's EIP-712 domain carries it as its salt (with
  `name = "Selendra"`, `version` = the spec version, `chainId`).
- **V0 commits to its key** (`signer`): an ECDSA signature verifies under more than one key,
  and upstream's V0 payload had no key, so another key could reuse the signature (P5-36).
- **V1 commits to its multisig** (`credential_address` = `AccountAddress::default_for` of
  `Credential::Multisig(credential)`): every subset and order of signers signs the same bytes,
  and the signatures are valid for no other key set or threshold.
- **Multisig:** `1 ≤ min_signers ≤ keys ≤ MAX_SIGNERS` (21, signers and unused keys
  together), no key twice; each signature by one of its keys, each key at most once, at least
  `min_signers` of them, and all must verify (upstream: a threshold of 0, up to 42 keys,
  duplicates, and signers checked against the signatures themselves, so an outsider's
  signature counted; P5-34). Decoding checks only each list's cap; the rest is checked before
  the credential is computed and before any signature is verified. Credential:
  `SHA-256("SELENDRA/multisig/v1" ‖ scheme ‖ min_signers ‖ borsh(keys sorted by their bytes))`,
  scheme `0` = ed25519, `1` = secp256k1 (`SignatureScheme`: its own number space, never
  reused; envelope tags are allocated separately, and several envelope formats may carry one
  scheme). Its account is `Standard` (the first 28 bytes).
- **Version table** (`VersionTable` of `VersionWindow { spec_version, schema_hash, from_height,
  until_height }`, `until` exclusive, `None` for the current version): the first window starts
  at genesis, only the last is open, each starts after the previous one starts and no later
  than it ends, ends after it ends, overlaps only the next one (its **grace period**: both
  versions accepted, at most two at any height), and spec versions increase. `check_version_table`
  is a `const fn`; `VersionTable::new_or_panic` in a constant makes an invalid table a compile
  error. A grace period is for additive schema changes only (every call of the old version
  decodes to the same call under the new one); Phase 8 adds a compatibility test per grace
  period and derives `schema_hash` in a golden test. Upstream could keep an old hash valid past
  the next override into the one after it (P5-39).
- **Known-answer vectors** (`transaction/tests/vectors.rs`, for the SDKs in Phase 13): one V0
  and one V1 transaction per scheme, with the commitment, the payload's encoding, its prehash,
  the signed bytes, the signatures and the transaction's encoding, computed independently of
  the crate (Python's `hashlib`, RFC 8032's reference ed25519, a pure-Python RFC 6979 ECDSA over
  keccak256; every signature reproduced with OpenSSL). Both schemes sign deterministically:
  `sign` reproduces them. Phase 6 S10 added the fee token and the sponsorship to `TxDetails`
  (a pre-genesis format change): the V0 vectors set both to `None`, the V1 vectors to
  `TokenId([0x11; 32])` and `SponsorshipId([0x22; 32])`, so the SDKs see both encodings. The
  generator is `scripts/signing-vectors.py` (Python standard library only; it checks its
  primitives against published vectors, reproduces the previous format's vectors with
  `--format current`, and its signatures can be reproduced with OpenSSL, `--openssl`).
- **Fee fields:** `fee_token` `None` is SEL, and `Some` of SEL's own id is refused when the gas
  is reserved (the bank's id is not known to `selendra-modules-api`), so SEL has one encoding.
  `fee_sponsorship` `None` means the sender pays; `Some(id)` means that sponsorship pays or the
  transaction is refused (no fallback to the sender). Both are signed. Reserving returns a
  `GasReservation` (payer, token, amount, rate, the gas price checked, the SEL credit the meter
  starts with) and settling consumes it (`GasEnforcer::settle`, which says where the tip goes:
  `TipTo::Sequencer(address)` or `TipTo::Payer`, the tip refunded on the forced path and for
  proofs); neither is serialized. The reservation's payer is `FeePayer::Account(address)` or
  `FeePayer::Sponsorship { id, sender }` (the resolved sender, whose usage the sponsorship
  counted and whose refund it corrects). `FeeEnforcer` (`selendra-capabilities`) settles in
  SEL (the base share burned by the fee parameters' percentage, `reward = (100 - burn)% of
  base` rounded down and `burned = base - reward`, the rest to the operator's reward address
  or the provers' reward pool (`prover_incentives`' `REWARD_POOL`, apart from the bonds); the SEL tip stays in the bank's account for the batch's
  rewards; what goes to the pool is added to `reward_pool_income`) and in a fee token (the whole base share to the `fee_tokens` treasury, the tip to the
  sequencer's address in the token; no SEL moves and nothing is burned). The burn happens at
  settlement: the proof rewards do not burn again. Every error `settle` finds by its checks
  (before the first write) wrote nothing; a bank error after them means corrupt state and may leave
  earlier writes, as may a prover incentives error (adding to the reward pool's income), so the
  caller drops the scratchpad it settled on (`settle` reads kernel state
  only, and runs on the transaction's `TxScratchpad`). A slashed sequencer's remaining escrow is
  taken into the registry's `owed_burn` (the same bank transfer as a registered sequencer's
  stake), not burned at once. A `CallTarget` is what a transaction
  calls, for a sponsorship's target check (the state transition function builds
  the module's own `call_target` where it has one, as the EVM's `CallMessage::call_target`, else
  `CallTarget::Module(call.module_discriminant())`).
- **Authorization data** (`AuthorizationData`, never serialized): the credential id and the
  default address are derived from the typed `Credential` when it is built, so an EVM key's
  default address is its `0x…` account on every path (P5-08).
- **Fees:** `TransactionConsumption::from_meter` (the meter's gas used and its value, the tip
  capped by the funds left) gives the `ProverReward`, `SequencerReward` and `RemainingFunds`;
  their fields are private, they have no public constructor (but `SequencerReward::ZERO`) and
  do not decode (upstream's were `pub` and `SequencerReward` and `TransactionConsumption`
  decoded, P5-41), and they serialize for display only.
- **The signing payload is borrowed:** the signer and the authenticator encode the payload from
  the transaction's own fields (`SigningPayloadRef`, the same bytes as
  `TransactionSigningPayload`'s encoding, pinned by the vectors), so the call (up to 1 MiB) is
  never copied, in particular not before the authenticator charges for encoding it.

### Authenticator

`selendra_modules_api::authenticator` (Phase 5 S11): `SelendraAuthenticator<S, R, V>` reads a
`FullyBakedTx` and authenticates the native transaction in it; `R` is the runtime (its calls),
`V: RuntimeVersions` gives the runtime's version table (a constant: an invalid table does not
compile), and the chain ID is an input (Phase 8 reads it from kernel state per network).

**Envelope** (`AuthenticatorInput`, the whole of `FullyBakedTx.data`): a tag byte, then the
transaction as a `RawTx` (`u32` LE length ≤ `MAX_RAW_TX_SIZE`, then exactly that many bytes, the
transaction's borsh encoding). Nothing may follow. The tags are part of the protocol and never
reused; they are their own number space (`AuthenticatorKind`), separate from the
`SignatureScheme` byte hashed into multisig credentials:

| Tag | Authenticator | Transaction |
|---|---|---|
| `0` | native ed25519 | `Transaction<R, S, Ed25519CryptoSpec>` |
| `1` | native secp256k1 (software keys) | `Transaction<R, S, EvmCryptoSpec>` |
| `2` | EIP-712 (Phase 7 S7) | an `Eip712Transaction<R, S>` (below); the signer is recovered |
| `3` | Ethereum RLP (Phase 7 S5) | an EIP-2718 signed transaction; `UnsupportedAuthenticator` unless a runtime plugs `EthereumAuthenticator` (the default `NoEthereumAuthenticator`) |
| other | none | `FatalError::DeserializationFailed` |

**Ethereum RLP (tag 3, Phase 7 S5)**: the `RawTx` holds the signed EIP-2718 bytes (legacy with
EIP-155, `0x01`, `0x02`; `0x03`, `0x04`, `0x53` and unknown types are `DeserializationFailed`).
Stages, each charged before its work: R1 the SHA-256 of the envelope (`tx_hash`); R2
`decode_per_byte·n`, then `hash_update + hash_per_byte·n` (the keccak of the bytes, the Ethereum
hash), then the decode chosen by the first byte (a list header is a legacy transaction, `0x01`
and `0x02` their types; `0x03` and `0x04` are refused undecoded, any other byte is unknown; a
trailing byte is refused); R3 (no charge) the chain ID, then the bounds in this order: gas limit ≤ `MAX_EVM_TX_GAS`,
value ≤ `u128::MAX`, data, access-list addresses and keys, nonce, priority fee ≤ max fee,
`gas_limit × max_fee_per_gas` and the EVM gas charge not overflowing, and last (S6, P7-53) the gas
limit covering the authentication's own gas and the settlement charge (Phase 8 D7): `gas_limit × EVM_GAS_RATIO[d]` at least `authentication_gas + settlement`
in every dimension (stage 1 `hash_update + hash_per_byte·(n + 5)`, R2, R4 and R5, computed statically from `n`,
`m` and the schedule, never from a meter), else `FatalError::Other("the gas limit {gas_limit} is below the
gas the authentication needs, [{d0}, {d1}] per dimension at the EVM gas ratio")` (a static check, like
Ethereum's intrinsic-gas check, which the sequencer can run; a refused transaction is not charged R4
and R5; `decode_rlp` makes it too); R4 `hash_update +
encode_per_byte·m`, `hash_per_byte·m` (m is the signing payload's length), then the signing hash;
R5 `sig_verify.secp256k1 + 2·pubkey_decode.secp256k1`, then the low-S signature and the key
recovery. The credential is `Secp256k1(recovered key)`, the uniqueness `Nonce(tx.nonce)`, `tx_hash`
the SHA-256 of the envelope and `non_malleable_hash` the Ethereum keccak. `TxDetails` (S6): the tip
`max_priority_fee_bips = priority_fee_bips(base, max_fee_per_gas, max_priority_fee_per_gas)` (D6:
`base` is the EVM base fee at the meter's gas price, `Σ price[d] × EVM_GAS_RATIO[d]`; `0` for a zero
base fee, for `max_fee_per_gas < base` and for a base fee that overflows a `u64`; otherwise
`⌊t × 10,000 / base⌋` with `t = min(max_priority_fee_per_gas, max_fee_per_gas − base)`, at most
`u64::MAX`; a legacy or EIP-2930 transaction's two fields are its gas price), `max_fee = gas_limit ×
max_fee_per_gas`, `gas_limit = gas_limit × EVM_GAS_RATIO`, no fee token and **never a sponsorship**
(D7, the user's decision: an Ethereum transaction is paid by its sender, with no automatic matching).
A `max_fee_per_gas` below the base fee is not refused here (the price at execution need not be the
one the sequencer saw, so the sequencer must not be slashed): the fee enforcer's gas limit check
refuses it at the reservation (`gas_limit × base ≤ gas_limit × max_fee_per_gas`). The unregistered path refuses tag 3 after stage 1. **Replay exposure**: an RLP
transaction binds only the chain ID (1961, the old Selendra mainnet's too), not the runtime
commitment a native transaction signs. Every EIP-155, EIP-2930 or EIP-1559 transaction ever signed
for chain 1961 therefore authenticates here, and each key's uniqueness nonce starts at 0, so once
`Vm(0x…)` holds SEL anyone can replay that key's old history in nonce order (likewise between the
devnet, testnet and mainnet); see `TODO.md` (S5 review, P7-43).

The authenticator never decodes the envelope into a value: `Envelope::parse` reads the 5-byte
header and borrows the transaction's bytes, accepting exactly what `AuthenticatorInput`'s borsh
decoder accepts (the `authenticator` fuzz target checks it). Upstream decoded it with borsh,
copying up to 1 MiB before any gas was charged (P5-37).

**Hashes** (both SHA-256, the state hasher):
- the **transaction hash** is the hash of `FullyBakedTx.data`, so it covers the tag: the same
  transaction bytes under two tags have two hashes (upstream hashed the inner bytes, P5-38);
- the **replay hash** (`AuthorizationData::non_malleable_hash`) is the hash of the 51 signed
  bytes, for every version: another encoding of the same signed transaction (its multisig
  signatures in another order) has the same replay hash (upstream used the transaction hash for
  V0, P5-35). The key and signature encodings are canonical anyway (Phase 3: compressed SEC1
  keys only, low-S signatures; "Canonical encodings" above), but replay protection no longer
  depends on it.

**Checks**, each charged before its work (`GasSchedule` of the spec; `n` a length in bytes), in
the order they run (numbered as in the Phase 5 plan, D17):

| | Work | Gas |
|---|---|---|
| 1 | the transaction hash, then the envelope (5 bytes) | `hash_per_byte·n + hash_update` over `data` |
| 2 | borsh decode of the transaction (`from_slice`: trailing bytes rejected) | `decode_per_byte·n` |
| 4 | the public keys decoded in 2 (curve decompression, checks) | `pubkey_decode[scheme]` per key: V0 one, V1 its signers and its unused keys |
| 3 | the runtime version, at the accessor's rollup height | none (a lookup in a small constant table) |
| 5 | V1: the multisig's credential (the threshold and key count checked first, the keys sorted and checked for duplicates after the charge) | `hash_update + hash_per_byte·(20 + 2 + 4 + key bytes)` |
| 5 | the signing payload's encoding and prehash (borrowed, not copied; the encoding stops at `n` bytes) | `encode_per_byte·n + hash_update + hash_per_byte·n`, `n` = the payload's length from the transaction's (below) |
| 6 | the replay hash | `hash_per_byte·51 + hash_update` |
| 7 | the signatures, all charged before any is verified | `sig_verify[scheme] + sig_per_byte[scheme]·51` each |

**The signed gas limit** (Phase 8 D7, P7-53): a native or EIP-712 transaction with a
`gas_limit` must cover, in every dimension, all these stages plus `GasSchedule::settlement`
(computed from the transaction's bytes; EIP-712: stage 1, the decode, the digest and the
recovery). It is checked before the signature work is charged (native: once the signing
payload's length is known, before its encoding; EIP-712: before the digest), else
`FatalError::Other("the gas limit {gas_limit} is below the gas the authentication needs,
{needed}")`. With no `gas_limit` it is not checked.

The keys are decoded inside stage 2 and their number is known only after it, so stage 4 is
charged right after the work it pays for, before anything else can reject the transaction: a
decode that fails, or a refused charge, leaves at most 42 key decodes unpaid (the `SafeVec`
caps of a V1 transaction; P5-62, upstream priced keys by their bytes only). A V0 secp256k1 key's
credential id and default address are both its Ethereum address, derived once when the
authorization data is built (`AccountAddress::default_and_credential_id`: one decompression and
one keccak256 of 64 bytes per transaction), and priced in its `pubkey_decode`.

Stage 5 does nothing proportional to the call before its charges. The payload's length `n` is
computed from the transaction's length (the bytes stage 2 decoded and paid for), not by walking
the call:

- V0: `len(tx) - len(signature) + 32`;
- V1: `len(tx) - len(signatures) - len(unused keys) - 1 + len(credential address) + 32`

(the payload holds the transaction's other fields, the same values and so the same bytes, and
the 32-byte runtime commitment). The encoding is then hashed as it is written and stops at the
first write past `n` bytes, so at most `n` bytes are encoded and hashed: a payload that does not
encode to exactly `n` bytes (a call decoded from bytes other than its own encoding, i.e. a call
type whose decoding is not canonical) is `DeserializationFailed`, having paid stages 1 to 5. For V1, the
multisig's threshold and key count are checked before the credential's charge (constant
time), and its keys are copied, sorted and checked for duplicates after it (the charge pays
for that: the credential hashes the same keys). An invalid multisig is `SigVerificationFailed`
having paid stages 1, 2 and 4, and for a duplicate key also the credential's charge. Gas grows
linearly with the call's size (`2·hash_per_byte + decode_per_byte + encode_per_byte` per byte)
and the signatures cost the same for any size (they sign the prehash).

A refused charge is `AuthenticationError::OutOfGas` and poisons the pre-execution phase (the
sequencer pays for the checks, it is not slashed); anything else is
`AuthenticationError::FatalError(error, tx_hash)` (the sequencer should have caught it):

- `DeserializationFailed`: the envelope or the transaction does not decode, or its signing
  payload does not encode to the length its encoding gives (not canonical);
- `UnsupportedAuthenticator { tag }`: tag `3` with no Ethereum authenticator plugged;
- `InvalidChainId { expected, got }`: an RLP transaction whose chain ID is not the chain's (`got` is `None` for a legacy transaction without EIP-155; JSON `{"invalid_chain_id":{"expected":1961,"got":null}}`);
- `InvalidRuntimeVersion { expected, got }`: the version the transaction names is not accepted
  at this height (unknown, or outside its window; `expected` is the newest version accepted, a
  version in its grace period is accepted too);
- `SigVerificationFailed`: a signature does not verify over the signed bytes for this chain ID
  and this version's schema hash (a signature for another network, domain, runtime version or
  schema, over a bare payload, by another key), or the multisig is invalid;
- `Other`: a payload that does not encode (consensus types never fail to encode).

Upstream's chain-hash errors (`InvalidChainHash`, `InvalidChainHashFragment`, `MissingChainId`,
`InvalidChainId`) do not exist: the chain ID and the version are in the signed bytes.
`FatalError`/`AuthenticationError` JSON: externally tagged, snake_case variant names (for
receipts and APIs; never decoded by the STF).

**Unregistered sequencers** (`authenticate_unregistered`, a forced registration): the same
checks (tag `2` included: it signs any call, a sequencer registration too); an envelope that does
not parse is `InvalidAuthenticationDiscriminant`, and tag `3` is refused after stage 1.

**Authorization data:** the credential is typed (`Credential::Ed25519`, `Secp256k1`, or
`Multisig(credential)`), and the default address derives from it
(`AccountAddress::default_for`): an EVM key's account is its `0x…` address on the authenticator
path too (P5-08). The credential id and the default address are derived together
(`AccountAddress::default_and_credential_id`; for an EVM key, its Ethereum address once).

**EIP-712 (tag 2, Phase 7 S7)**: a transaction signed with `eth_signTypedData_v4` (MetaMask and
every EIP-712 wallet) over a fixed typed-data struct that holds **any runtime call** as its borsh
bytes, its uniqueness and every `TxDetails` field, `fee_token` and `fee_sponsorship` included. It
is a rewrite of upstream's `sov-eip712-auth`, not a port: that derived the typed data from the
borsh payload through a wallet schema (Selendra has none yet; a later step adds one so wallets
show a decoded call, not hex), carried the public key, checked no runtime version, ran an
unmetered schema visitor and accepted a `None` visitor result as an all-zero digest (U25 to U29).
The signer is **recovered** (as for an Ethereum transaction): a key's EIP-712, native tag-1 and
Ethereum RLP transactions are one account, `Vm(0x…)`, with one nonce sequence (D4).

*Domain*: `EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)`. `name` is
`"Selendra"`, `version` the transaction's runtime version (`details.runtime_version`) as a decimal
string (`"1"`), `chainId` the chain ID, `salt` the `RuntimeCommitment` of that version on that
chain (`SHA-256("SELENDRA/runtime/v1" ‖ chain_id ‖ spec_version ‖ schema_hash)`). The salt binds
the version's schema hash, so (unlike an RLP transaction, P7-43) a signature never authenticates
on another network or runtime.

*Message*, primary type `Transaction`:

```text
Transaction(bytes call,uint8 uniquenessKind,uint64 uniqueness,uint64 maxPriorityFeeBips,
uint128 maxFee,uint64[] gasLimit,bytes32[] feeToken,bytes32[] feeSponsorship,uint32 runtimeVersion)
```

| Field | Value |
|---|---|
| `call` | the runtime call's borsh bytes (wallets show hex) |
| `uniquenessKind`, `uniqueness` | `0` nonce, `1` generation, `2` window; its `u64` |
| `maxPriorityFeeBips` | `details.max_priority_fee_bips` |
| `maxFee` | `details.max_fee` |
| `gasLimit` | `[]` for `None`, else the `GAS_DIMENSIONS` values |
| `feeToken`, `feeSponsorship` | `[]` for `None`, else one `bytes32` (the id) |
| `runtimeVersion` | the domain's version again, as a number (wallets show it) |

An `Option` is an array, so `None` and `Some(0…)` never hash alike. The digest is `keccak256(0x19
0x01 ‖ domainSeparator ‖ hashStruct(Transaction))` (`eip712_digest`, pure and unmetered). The type
strings' hashes, the hash of `"Selendra"` and the byte and call counts below are `pub` constants,
each pinned by a test; the digest is cross-checked in tests against `alloy-sol-types` (`sol!`) and
`alloy-dyn-abi` (the JSON document), which are dev-dependencies only (nothing new in the guest).

*Wire form* (the envelope's `RawTx`): borsh `Eip712Transaction<R, S> { signature: Eip712Signature,
runtime_call: R::Call, uniqueness: UniquenessData, details: TxDetails<S> }`, nothing after.
`Eip712Signature` is 65 bytes `r ‖ s ‖ v` (borsh: the 65 bytes, no length; JSON: `0x` and 130 hex
digits); `v` is **27 or 28** (what `eth_signTypedData_v4` returns: an SDK maps 0 and 1), `s` low
(EIP-2), `r` and `s` non-zero and in range. There is no public key and no address override: the
sender is the recovered key's default address. JSON: an object with exactly the four fields.

*Stages*, each charged before its work (E1 is the dispatcher's stage 1, `tx_hash` the SHA-256 of
the envelope):

| | Work | Gas |
|---|---|---|
| E2 | borsh decode (`from_slice`: trailing bytes rejected) | `decode_per_byte·n` |
| E3 | the runtime version at the accessor's height (`InvalidRuntimeVersion` if not accepted), its commitment | none (a lookup) |
| E4 | the digest, the call's bytes hashed in place (the slice of the transaction they were decoded from: nothing re-encoded or copied) | `EIP712_DIGEST_HASHES·hash_update + hash_per_byte·(c + EIP712_DIGEST_FIXED_BYTES)`, `c` the call's length |
| E5 | the recovery: `v`, then `EthereumSignature::from_bytes` (low-S, range), then the key | `sig_verify.secp256k1 + 2·pubkey_decode.secp256k1` (R5's: a verification, the decompression of `R`, the address derivation) |

`EIP712_DIGEST_HASHES` is 8 (the version string, the domain, the call, the three arrays, the
message, the digest: exactly 8 keccak-256 calls) and `EIP712_DIGEST_FIXED_BYTES` is 684 (at most
10 + 160 + 64 + 32 + 32 + 320 + 66 bytes besides the call); a test counts both and the bound is
tight when every `Option` is set and the version has ten digits. Any E5 failure is
`SigVerificationFailed`. The non-malleable hash is the digest, the credential
`Credential::Secp256k1(recovered key)`, the uniqueness and `TxDetails` exactly as signed, no
address override. No digest is ever compared with zero or defaulted: every path computes it from
the fields.

A signature made for another domain is **not an error**: recovery always yields some key, so a
signature over another chain ID, version, commitment or field recovers another key, another
account, which then fails for its own reasons (nonce, funds): Ethereum's semantics too. An
`Rlp` call inside an EIP-712 transaction does not decode (`DeserializationFailed`, it has no wire
form).

Example `eth_signTypedData_v4` document (chain 1961, version 1, `Generation(7)`, the fixture of the
tests; the digest is `0x0875c244…ad9ef6`, and the key `0x4c0883a6…362318` signs it with `r ‖ s ‖ v`
= `0xa91fff75…51e21b`):

```json
{
  "types": {
    "EIP712Domain": [
      {"name": "name", "type": "string"}, {"name": "version", "type": "string"},
      {"name": "chainId", "type": "uint256"}, {"name": "salt", "type": "bytes32"}
    ],
    "Transaction": [
      {"name": "call", "type": "bytes"}, {"name": "uniquenessKind", "type": "uint8"},
      {"name": "uniqueness", "type": "uint64"}, {"name": "maxPriorityFeeBips", "type": "uint64"},
      {"name": "maxFee", "type": "uint128"}, {"name": "gasLimit", "type": "uint64[]"},
      {"name": "feeToken", "type": "bytes32[]"}, {"name": "feeSponsorship", "type": "bytes32[]"},
      {"name": "runtimeVersion", "type": "uint32"}
    ]
  },
  "primaryType": "Transaction",
  "domain": {"name": "Selendra", "version": "1", "chainId": "1961",
             "salt": "0x898b8a52faf3f07978fb7a4aed043add96ab4678ee2c021e1abe29b0b4898346"},
  "message": {
    "call": "0x011000000073656c656e647261204549502d373132",
    "uniquenessKind": 1, "uniqueness": "7", "maxPriorityFeeBips": "250",
    "maxFee": "1267650600228229401496703205383",
    "gasLimit": ["500000", "1099511627776"],
    "feeToken": ["0x1111111111111111111111111111111111111111111111111111111111111111"],
    "feeSponsorship": ["0x2222222222222222222222222222222222222222222222222222222222222222"],
    "runtimeVersion": 1
  }
}
```

Ethereum RLP transactions (tag `3`) use EIP-155 with the chain ID, as above.

**Test support** (`test-utils`): `MockCapabilities` implements every capability over in-memory
maps (and `HasCapabilities`, for runtimes overriding one capability); `TestUser` (with `native`)
signs native transactions (and, for a secp256k1 key, EIP-712 ones: `sign_eip712`) and gives the
account the authenticator assigns them.

### EVM types (Phase 7)

`selendra-evm` (S1). The EVM's base types, newtypes with their own encodings (nothing of revm's
or alloy's is serialized). Each is a consensus type with a borsh round-trip proptest; the
log and receipt types are defined by the steps that store them (S4, S9), from these; the account,
configuration, block environment and header records are in "EVM module (Phase 7 S3)" below. JSON hex is `0x` and lowercase digits, exactly 64 for a
fixed 32-byte type, and the decoders reject anything else (no prefix, uppercase, odd or wrong
length).

| Type | Holds | borsh | JSON |
|---|---|---|---|
| `Word` | a 256-bit EVM word (a storage slot or value) | 32 bytes, **big-endian** | `0x` + 64 lowercase digits |
| `EvmHash` | a keccak-256 hash (of code, a block, a transaction) | 32 bytes | `0x` + 64 lowercase digits |
| `StorageKey` | `{ address: EthereumAddress, slot: Word }`, the `account_storage` key | 52 bytes: address (20) then slot (32) | `{"address": "0x…", "slot": "0x…"}`, no unknown fields; the address accepts EIP-55 |
| `Code` | the raw bytecode of a deployed contract | `u32` LE length, then the bytes (the borsh of `SafeVec<u8, 131072>`) | `0x` + lowercase hex |
| `EvmFork` | the forks Selendra can schedule | one byte: `0` = `Prague`, `1` = `Osaka` (tags never reused) | `"prague"`, `"osaka"` |

- **`Word` is big-endian**, Ethereum's order, rather than the little-endian of Selendra's
  integers: the keys of one contract's storage (address, then slot) sort by slot value, and the
  derived order is the numeric one. Conversions to and from `U256` are exact.
- **`StorageKey`** can be looked up from an address and a slot by reference, without building the
  key: `BorshCodec` implements `EncodeLike<(&EthereumAddress, &Word), StorageKey>` with the same
  bytes (tested).
- **`Code` rules**, enforced by the constructor and by both decoders, so what encodes also
  decodes: not empty (an account with no code has no entry); at most `MAX_CODE_BYTES` = 131,072
  bytes (128 KiB, the cap governance may raise the code size limit to, plan D12; the limits of
  a deployment are smaller and are checked at deployment); not starting with `0xEF` (EIP-3541;
  EIP-7702 delegation designators, which start with it, are not supported, plan D3). Each has
  its own error (`CodeError`). A length over the cap is rejected before any allocation (borsh by
  the `SafeVec`, JSON before decoding the hex). `to_revm` builds revm's `Bytecode` from the raw
  bytes (`Bytecode::new_raw`), whose jump-table analysis grows with the code: the caller
  charges for it (S4, per byte).
- **`EvmFork`** orders chronologically (a later fork is greater) and maps to revm's `SpecId`.
  An unknown tag or name is rejected.
- **revm** is pinned exactly (`=43.0.3`) and built without default features: no C backends and no
  `std`, so native nodes and the guest run the same precompile code. `crates/modules/evm/tests/revm_smoke.rs`
  checks a contract and every Prague precompile (including the KZG point
  evaluation and BLS12-381) against known vectors in both builds.

### `SelendraRuntime` (Phase 8 S12)

`selendra-runtime`'s modules, in field order, which is the order their hooks run (each after the
modules it holds; `evm` is `Evm<S, ChainStateModule<S>>`):

`governance` (1), `bank` (2), `accounts` (3), `uniqueness` (4), `fee_params` (5),
`sequencer_registry` (6), `prover_incentives` (8), `operating_mode` (9), `operator_incentives`
(7), `price_oracle` (10), `fee_tokens` (11), `fee_sponsor` (12), `chain_state` (13),
`blob_storage` (14), `evm` (15). 16 (`sequencing_params`) and 17 (`timelock`) stay reserved.

The kernel is `SoftConfirmationsKernel`, the capabilities `SelendraCapabilities`, the
authenticator `SelendraAuthenticator` with `RlpAuthenticator`. The genesis is documented in
`docs/genesis.md`, the Kernel-state review in `docs/kernel-access.md`.

**Schema hash.** Spec version 1's `schema_hash` (`selendra_runtime::SCHEMA_HASH`, one open
window from height 0) is `SHA-256(borsh(BorshSchemaContainer::for_type::<Root>()))`, where
`Root` is the tuple of the signing payload (`TransactionSigningPayload`) and the envelope
(`Transaction`) of ed25519 and of secp256k1; they hold the runtime call and `TxDetails`. A
golden test computes it (`crates/runtime/tests/schema.rs`). borsh's `unstable__schema` is turned
on by the runtime crate's dev-dependencies only, through a `borsh-schema` feature on each crate
that owns one of the types. In the call's schema each module's message declarations are prefixed
with the module's name (every module calls its enum `CallMessage`). The DA layer's address type
is part of the hash: the constant is the mock DA's, and Phase 9's Avail runtime needs its own.

## Runtime modules

The encodings of each runtime module's own types (Phase 6). Every call message is tagged by
an explicit borsh discriminant and externally tagged in JSON by its variant's `snake_case` name;
addresses are in their string form (`sel1…` or `0x…`) in JSON. Each crate pins its layout, tags
and round trips in tests (`crates/modules/README.md`).

### `governance` (1)

| Item | Name | Type |
|---|---|---|
| 0 | `admin` | the admin's address |
| 1 | `pending_admin` | the proposed admin's address, while a handover is in progress |

| Tag | Call | JSON |
|---|---|---|
| 0 | `ProposeAdmin { new_admin }` | `{"propose_admin": {"new_admin": "sel1…"}}` |
| 1 | `AcceptAdmin` | `"accept_admin"` |
| 2 | `CancelAdminProposal` | `"cancel_admin_proposal"` |

Events (borsh: declaration order): `AdminProposed { admin, proposed }`,
`AdminChanged { previous, admin }`, `AdminProposalCancelled { proposed }`. Genesis:
`{"admin": "sel1…"}` (unknown fields rejected). Errors: `{"error_code": "not_admin" |
"not_proposed_admin" | "no_proposal" | "already_admin" | "missing_admin" | "state", …}`.

### `bank` (2)

| Item | Name | Key → value |
|---|---|---|
| 0 | `tokens` | `TokenId` → `Token { name, symbol, total_supply, supply_cap, admins }` |
| 1 | `balances` | `BalanceKey { holder, token_id }` → `Amount` (a zero balance has no entry) |

- **`TokenId`** (`selendra_modules_api::TokenId`, `token_1…`): 32 bytes whose last byte is the
  token's decimals (at most 18). A created token's id is
  `SHA-256("SELENDRA/token-id/v1" ‖ borsh(creator) ‖ borsh(name) ‖ borsh(symbol))` with the last
  byte replaced by the decimals. SEL's is `SHA-256("SELENDRA/gas-token/v1")` with the last byte
  18: `token_1e60n8tjy4suum47z4rd6qf2tv355x02lv2lh8f0np6uadyx4yufqjwgh0q`. Genesis tokens have
  chosen ids, which must end in their decimals too.
- **`TokenHolder`**: borsh tag `0` user (then the address's borsh), `1` module (`ModuleId`), `2`
  derived (`DerivedHolder`, `derived_1…`); JSON and `Display`: the string form (`sel1…`, `0x…`,
  `module_1…`, `derived_1…`), at most 128 bytes. A balance key's string form is
  `{holder}:{token_id}`.
- **`Token`**: name `SizedSafeString<64>`, symbol `SizedSafeString<16>` (printable ASCII, not
  empty), `Amount`s, `admins: SafeVec<TokenHolder, 20>` (empty: frozen). The decimals are the
  id's. SEL: `Selendra`, `SEL`, cap `Amount::MAX`, no admins.

- **Fees.** The bank's own account (`TokenHolder::Module`, `module_1hudzpucnkw7pzx8eye8am5g00y7xtduwfr5dcuepvnkhwrkwa07shpzs2t`)
  holds reserved fees. `reserve_from(payer, coins)` moves coins into it, `release_to(holder,
  coins)` out of it (refunds, rewards), `burn_from_module(coins)` burns them: its balance and the
  token's `total_supply` fall, so a token's balances still sum to its supply. (Upstream's fee
  "burn" left the burned share in the module account and the supply never fell.) None emits an
  event (the fee enforcer decides what it emits); `reserve_from` with the module account as payer
  and `release_to` with it as holder fail `module_account_as_holder` (they would move nothing); each checks everything before its first write
  and works on any state accessor, an infallible one included.

| Tag | Call | Fields (JSON names) |
|---|---|---|
| 0 | `CreateToken` | `name`, `symbol`, `decimals` (required; at most 18), `initial_balance`, `mint_to_address`, `admins` (≤ 20, no duplicates), `supply_cap` (`null`: none; required) |
| 1 | `Transfer` | `to`, `coins` (`{"amount": …, "token_id": …}`) |
| 2 | `Burn` | `coins` |
| 3 | `Mint` | `coins`, `mint_to_address` (a token admin; for SEL, the governance admin) |
| 4 | `Freeze` | `token_id` |
| 5 | `UpdateAdmin` | `new_admin` (`null`: leave; required), `token_id`; the last admin leaving freezes the token (event `TokenAdminUpdated`, `added: null`, not `TokenFrozen`) |
| 6 | `TransferWithMemo` | `to`, `coins`, `memo` (`SizedSafeString<512>`) |

Events (borsh: declaration order): `TokenCreated`, `TokenTransferred` (`memo` optional),
`TokenBurned`, `TokenMinted`, `TokenFrozen`, `TokenAdminUpdated` (new: upstream emitted none). The
functions other modules call (`transfer_from`, …) emit nothing (so does `apply_balance_changes`,
the EVM's: credits and debits of one token in one pass, errors `duplicate_holder` and
`changes_mint`). Errors:
`{"error_code": "token_not_found" | "insufficient_balance" | "not_token_admin" | …, …}`, one flat
enum (`BankError`); a failed call or function writes nothing. Genesis:
`{"gas_token_balances": [["sel1…", "1000"], …], "tokens": [TokenConfig, …]}`, strict; an
address listed twice for one token is an error.

**`Scheduled<T>`** (a governed value that changes at a rollup height; other modules store it):
borsh `current` then `Option<Activation<T>>`, an activation being the height (`u64` LE) then
the value; JSON `{"current": …, "next": null | {"at": 10, "value": …}}`, unknown fields
rejected. A change is scheduled at least one block ahead, so every reader within a block sees
one value.

### `accounts` (3)

| Item | Name | Key → value |
|---|---|---|
| 0 | `account_owners` | `AccountOwnerKey { address, credential_id }` → `bool` |
| 1 | `enable_custom_account_mappings` | `bool` (set at genesis, never changed) |

- **Entries.** The key is the address's borsh (`MultiAddressEvm`: tag `0` `Standard` then 28 bytes,
  tag `1` `Vm` then 20), then the 32 bytes of the `CredentialId`; its string form is
  `{address}/{credential_id}`. A value `true`: the credential may act as the address; `false`: it
  was revoked (the default path is closed too); no entry: never touched. Only genesis and the
  calls write entries.
- **Admission** (`Accounts::resolve_sender`; the flag does not gate it): with no address
  override, the credential's default address unless the entry for `(default, id)` is `false`; with
  an override `x`, `x` if the entry for `(x, id)` is `true`, else rejected. `Some(default)` is not
  `None`: it needs an explicit entry.
- **The caller's own canonical pair** is the only pair the calls know without an entry: the default
  address of the credential that signed (`AccountAddress::default_for`) and that credential's id.
  A call never derives an address from a `CredentialId`.

| Tag | Call | Fields (JSON names) |
|---|---|---|
| 0 | `InsertCredentialId` | the `credential_id` (a newtype: `{"insert_credential_id": "0x…"}`) |
| 1 | `AddCredentialToAddress` | `address` (the sender), `credential_id` |
| 2 | `RemoveCredentialFromAddress` | `address` (the sender), `credential_id` |
| 3 | `RotateCredentialOnAddress` | `address` (the sender), `old_credential_id`, `new_credential_id` |

Tag 4 is free (`CreateSyntheticAddress`, Later). Every call checks the flag first
(`custom_mappings_disabled`), then the sender (`not_owner`), then its own conditions
(`already_authorized`, `already_revoked`, `same_credential`), then writes: a failed call writes
nothing. Removing a pair with no entry writes `false`; removing the last credential leaves the
address unusable (no orphan guard).

Gas: besides the state accesses and the event, a call whose check finds no entry for the pair
derives the caller's canonical pair (calls 0, 1, 3, for the new credential), and for a secp256k1
caller charges `pubkey_decode.secp256k1` first (the point decompression and keccak256 that
cost covers); ed25519 and multisig callers, pairs with an entry and removals pay nothing extra.
Out of gas fails the call (nothing written).

Events (borsh: declaration order): `CredentialAdded { address, credential_id }`,
`CredentialRemoved { address, credential_id }`, `CredentialRotated { address, old_credential_id,
new_credential_id }` (upstream's `authorizer_address` is dropped: it equalled `address`). Genesis:
`{"accounts": [{"address": "sel1…", "credential_id": "0x…"}, …], "enable_custom_account_mappings":
true}`, strict, the flag required; entries need the flag, and a pair listed twice is an error.
Errors: `{"error_code": "custom_mappings_disabled" | "mappings_flag_unset" | "not_owner" |
"already_authorized" | "already_revoked" | "same_credential" | "override_not_authorized" |
"default_address_revoked" | "genesis_entries_while_disabled" | "genesis_duplicate_entry" |
"state", …}`.

### `uniqueness` (4)

| Item | Name | Key → value |
|---|---|---|
| 0 | `generations` | `CredentialId` → `BTreeMap<u64, BTreeSet<TxHash>>` (hashes by generation) |
| 1 | `nonces` | `CredentialId` → `u64` (the nonce the next `Nonce` transaction carries) |
| 2 | `window` | `CredentialId` → `Window` |

No calls and no events. Everything is keyed by the credential id, for every address the
credential acts as. `UniquenessData` (a transaction's `Nonce`, `Generation` or `Window`, above)
selects the mode; the constants are `PAST_TRANSACTION_GENERATIONS` 5000,
`PAST_TRANSACTIONS_WINDOW` 1000, `MAX_STORED_TX_HASHES_PER_CREDENTIAL` 1700 (at most `1700 × 44 +
4` bytes, about 75 KB, per credential).

- **`Window`**: borsh `start_nonce` (`u64` LE), then `bits` (`u32` LE length, then the bytes: the
  same bytes as upstream's `VecDeque<u8>`). Byte `j`, bit `i` (least significant first) is nonce
  `start_nonce + 8j + i`. Invariants, kept by the writes and not enforced on decoding (a read
  treats an out-of-range index as unseen): `start_nonce % 8 == 0`, at most `ceil(1000 / 8) = 125`
  bytes. A nonce at or above `start_nonce + 1000` moves the window: the new start is
  `round_up_8(nonce - 999)` and the bytes below it are dropped.
- **Generations**: a map length, then per generation its `u64` LE key and a set of 32-byte hashes
  (a length, then the hashes in order; borsh rejects an unsorted or repeated one). The hash is the
  transaction's non-malleable one.
- **Nonce**: the stored nonce, zero if none; the check needs it equal (at least, when the
  sequencer warms up its cache), and marking adds one. At `u64::MAX` it is `nonce_exhausted`.
- **Limits.** A generation above `max(latest × 2, latest + 5000 + 1)` is too far ahead, and one
  below `latest - 4999` is too old; a credential with nothing stored accepts any generation. A
  transaction at a new latest generation `g` keeps the buckets from `g - 5000` (one more than
  accepted; its hashes count toward the 1700 until a newer generation prunes it). A
  window nonce above `max(2 × highest seen, 1000)` is too far ahead (with none seen: 1000, so a
  first nonce near `u64::MAX` is rejected).
- **Check and mark.** `mark_tx_attempted` re-runs the check on the value it read and returns its
  error instead of writing: a check that passes means the mark succeeds, and neither panics.

Errors: `{"error_code": "bad_nonce" | "nonce_exhausted" | "generation_too_far_ahead" |
"generation_too_old" | "duplicate_transaction" | "generation_full" | "generation_exhausted" |
"window_nonce_too_far_ahead" | "window_nonce_outdated" | "window_nonce_duplicate" |
"window_corrupt" | "state", "credential_id": …, …numbers}`.

### `fee_params` (5)

Holds `governance`. Both items are **kernel** state: Phase 8's kernel reads them before a block's
transactions, and the admin's call writes them through the transaction's kernel write right
(`TxRights`; Phase 8's least-privilege review must keep this one writer).

| Item | Name | Value |
|---|---|---|
| 0 | `params` | `Scheduled<FeeParams<Gas>>` (the current parameters, and at most one next set with its activation height) |
| 1 | `initial_base_fee_per_gas` | `GasPrice<2>`: the first block's base fee (Phase 8's first `BlockGasInfo`) |

**`FeeParams`** (`GasUnit<2>` and `GasPrice<2>` are `2 × u64` and `2 × u128`, little-endian,
without length prefixes). borsh, in this order, 83 bytes:

| Field | Type | Devnet value |
|---|---|---|
| `block_gas_limit` | `GasUnit<2>` | `[1e11, 1e11]` |
| `max_tx_gas` | `GasUnit<2>` | `[1e9, 1e9]` |
| `max_forced_tx_gas` | `GasUnit<2>` | `[5e5, 5e5]` |
| `min_base_fee_per_gas` | `GasPrice<2>` | `[1e8, 1e8]` (0.1 gwei) |
| `base_fee_max_change_denominator` (`D`) | `u8` | 48 |
| `elasticity_multiplier` (`E`) | `u8` | 2 |
| `percent_base_fee_to_burn` | `Percent` (one byte, at most 100) | 10 |

JSON: an object with exactly these fields (gas as arrays of numbers, prices as arrays of decimal
strings; no unknown fields, no array form). Every way of decoding validates, so a call or a
genesis config carrying invalid parameters does not decode (`InvalidData` in borsh). The rules
validate correctness, not policy; per dimension unless said:

1. `D ≥ 1`; 2. `E ≥ 1`;
3. `block_gas_limit ≥ E` (the gas target `limit / E` is at least 1: upstream divided by zero when
   the target was 0 and the block used gas);
4. `max_forced_tx_gas ≤ max_tx_gas ≤ block_gas_limit`;
5. `max_tx_gas ≥ MIN_MAX_TX_GAS = [10_000_000, 10_000_000]` (1 % of the devnet value; a
   placeholder until the Phase 12 benchmark): every transaction, the admin's fix included, is
   capped at `max_tx_gas`, so a mistaken value near zero would leave no transaction able to
   change it back;
6. `1 ≤ min_base_fee_per_gas ≤ MAX_MIN_BASE_FEE_PER_GAS = [10^15, 10^15]` (0.001 SEL per gas,
   10^7 × the devnet floor; a placeholder recalibrated with `MIN_MAX_TX_GAS` in Phase 12): a floor
   with no upper bound lets one mistaken call (a units typo, `u128::MAX`) price every transaction
   above the total supply from the next block on, the admin's fix included;
7. `max_forced_tx_gas ≥ MIN_MAX_FORCED_TX_GAS = [100_000, 100_000]` (upstream's
   `GAS_FORCED_SEQUENCER_REGISTRATION_COST`, defined there and read nowhere; a placeholder until
   the Phase 12 benchmark): the forced path is how a new sequencer registers
   (`sequencer_registry`, below), so a smaller limit (even 0) would close the way into the
   sequencer set. The `InvalidFeeParams` variant is `MaxForcedTxGasBelowMinimum`.

Tightening any rule (a higher `MIN_MAX_TX_GAS` or `MIN_MAX_FORCED_TX_GAS`, a lower `MAX_MIN_BASE_FEE_PER_GAS`) needs a state
migration, or a release that rewrites the stored value, in the same upgrade: the stored
`Scheduled<FeeParams>` is decoded through the validating borsh decoder, so a stored value that
breaks the new rule would make every read fail, and `SetFeeParams` (which reads it first) could not
repair it. The same holds for every validated type stored in state.

Not rules: upstream's `(limit / E) × D ≤ u64::MAX` (P6-01: the update below is exact for every
input, so nothing needs it), and the TODO's "`min_base_fee ≤ current base fee`" (a raised floor
applies from its activation height: `next = max(computed, floor)`).

| Tag | Call | JSON |
|---|---|---|
| 0 | `SetFeeParams { params, activate_at }` | `{"set_fee_params": {"params": {…}, "activate_at": 7}}` |

`SetFeeParams`: the sender must be the governance admin (`not_admin`), and `activate_at` at least
`MIN_ACTIVATION_LEAD = MAX_ROLLUP_BLOCKS_PER_SLOT + 1 = 66` blocks after the current height
(`too_early`, or `no_height_left`): further than the blocks of one DA slot, so a change that
applies to a slot's block was scheduled before blob selection ran (P8-91). It
replaces a change still pending (how a mistake is undone before it activates; there is no cancel
call). Event `FeeParamsScheduled { params, activate_at, replaced }` (tag 0; `replaced`: the
activation height of the pending change it replaced, an `Option`). Errors: `{"error_code":
"not_admin" | "governance" | "too_early" | "no_height_left" | "params_unset" |
"initial_base_fee_unset" | "initial_base_fee_below_floor" | "state", …}` (`too_early` and
`no_height_left` carry the schedule error's fields: `at`, `earliest`, or `height`).

Reads (`params_at(height)`, `pending_params(height)`, `initial_base_fee_per_gas`) are for the
current block's height or a later one: a write folds an activated change into the current value.

Genesis: `{"params": {…}, "initial_base_fee_per_gas": ["1000000000", "1000000000"]}` (unknown
fields rejected). Rule 7: per dimension `initial_base_fee_per_gas ≥ min_base_fee_per_gas`
(`initial_base_fee_below_floor`). The devnet values are the table's, with the initial fee
`[1e9, 1e9]` (1 gwei); the devnet `genesis.json` is Phase 8's.

**The base fee** (`next_base_fee`, which chain-state calls with the parameters in effect at the
new block's height; `base_fee_after_empty_slots` is unused since the 2026-12-29 decision of no
gap decay with a rollup block per preferred batch). Per dimension, from the parent
block's `limit`, `used` and `base` fee:

```text
target = limit / E
if target == 0 or used == target:  next = base
else:
  change = ⌊ base · |used − target| / (target · D) ⌋       exact, a 256-bit intermediate
  used > target:  next = base + max(change, 1)              saturating at u128::MAX
  used < target:  next = base − change
return max(next, floor)
```

Each dimension updates alone, with the parent's own `gas_limit` and `gas_used`. After `n` slots
with no block, per dimension `fee = max(fee − ⌊fee / D⌋, floor)` is repeated at most `n` times
and stops once the fee stops changing (at the floor, or when `fee < D`), so at most about
`89 · D` steps (about 22 700 at `D = 255`) whatever `n` is. Differences from upstream's
`sov-chain-state/src/gas.rs`: upstream's limb arithmetic floored two partial quotients, so its
change could be one below the exact floor (base `2^64 + 1`, limit 100, used 1, `D = 8`, `E = 2`:
upstream's change is 2259726149029420072, the exact 2259726149029420073); it asserted
`target · D ≤ u64::MAX` on every block (P6-01); it divided by zero on a zero target; its floor
was 1 (ours is `min_base_fee_per_gas`); it looped once per empty slot (P6-02); and its
`NonZeroRatio` panicked on zero (P6-03; validated `FeeParams` replaces it). Our functions panic
on no input: a zero target, `D` or `E` leaves the fee unchanged (raised to the floor).

**The gas dimensions.** Dimension 0 is native execution and dimension 1 zk proving, as upstream's
charges imply. But upstream charges EVM gas only to dimension 0
(`DEFAULT_GAS_TO_CHARGE_PER_EVM_GAS = [1, 0]`), which conflicts with that reading: flagged for
Phase 7, to be measured in the Phase 12 benchmark.

### `sequencer_registry` (6)

Holds `bank` (and so `governance`). All stake and escrowed tokens are SEL in the registry's own
bank account, `TokenHolder::Module(<the module's id>)`.

| Item | Name | Namespace | Key → value |
|---|---|---|---|
| 0 | `known_sequencers` | kernel | DA address → `KnownSequencer` |
| 1 | `preferred_sequencer` | kernel | the preferred DA address (genesis sets it, a slash clears it; no call writes it) |
| 2 | `minimum_bond` | user | `Amount` |
| 3 | `escrow` | kernel | `DerivedHolder` → `Amount`: how much of the registry's SEL is escrowed for each holder (a deferred blob's reserved stake) |
| 4 | `owed_burn` | kernel | `Amount` (borsh `u128` LE; missing is zero): SEL in the registry's account that waits for a burn (slashed stakes, blob decoding charges, and the escrow of a batch whose sequencer was slashed meanwhile; burned as below) |
| 5 | `slashed` | kernel | DA address → nothing (the value is empty): the slashed DA addresses, which cannot register again |
| 6 | `burn_queue` | kernel | `u64` index → `(SlotNumber, Amount)`: what is to burn, oldest first, one entry per true slot that charged `owed_burn` |
| 7 | `burn_queue_head` | kernel | `u64`: the index of the oldest entry (missing is zero) |
| 8 | `burn_queue_tail` | kernel | `u64`: the index one past the newest entry (missing is zero; equal to the head when the queue is empty) |
| 9 | `queued_burn` | kernel | `Amount`: the sum of the queue's entries, the part of `owed_burn` that is queued (missing is zero) |

The key of item 0 is the DA layer's address type (the mock's: 32 bytes; JSON `"0x…"`). Phase 9:
the DA layer's address type must be the canonical form the layer reports as a blob's sender.

- **`KnownSequencer`**: borsh `address` (the rollup address), `balance` (`u128` LE, the stake),
  `balance_state`: tag `0` `Active`, or tag `1` `PendingWithdrawal` then `ready_at` (a visible slot
  number, `u64` LE). JSON: `{"address": "sel1…", "balance": "1000", "balance_state": "active"}`, or
  `"balance_state": {"pending_withdrawal": {"ready_at": 300}}`; no unknown fields.
- **The stake, the escrow and `owed_burn`** add up: the registry's account holds exactly the sum of
  the stakes, the sum of the escrow entries and `owed_burn` (a supply-invariant test).
- **The burn (Phase 8 D6).** The functions that charge `owed_burn` only grow it; the STF queues
  `owed_burn - queued_burn` at the true slot before each block's burn and at the end of each DA
  slot (adding to the newest entry if it has that slot). At the start of each rollup block, before
  the begin hooks, the entries whose slot is at most the visible slot are popped, oldest first and
  at most 64 (`MAX_BURN_ENTRIES_PER_BLOCK`, P8-72; the rest in the next blocks), and their sum is
  burned from the registry's account (`Bank::burn_from`, no event) and taken off `owed_burn` and
  `queued_burn`. A failure burns nothing and leaves the queue.

| Tag | Call | JSON |
|---|---|---|
| 0 | `Register { da_address, amount }` | `{"register": {"da_address": "0x…", "amount": "1000"}}` |
| 1 | `Deposit { da_address, amount }` | `{"deposit": {…}}` |
| 2 | `InitiateWithdrawal { da_address }` | `{"initiate_withdrawal": {"da_address": "0x…"}}` |
| 3 | `Withdraw { da_address }` | `{"withdraw": {"da_address": "0x…"}}` |

borsh: the tag, the 32-byte DA address, then (calls 0 and 1) the amount (`u128` LE).

- **The DA-address binding (P6-17).** `Register`'s `da_address` must be the DA address of the blob
  that carries the call (`Context::sequencer_da_address`; `da_address_not_sender`), so the DA
  layer's signature proves the owner of the address registers it. Upstream took any address:
  anyone could register someone else's DA address with their own rollup address and bond, and the
  owner could not register it (`already_registered`) while the squatter collected the rewards of
  the owner's batches. A new sequencer registers by posting its own blob (Phase 8's forced path,
  which runs the call under `max_forced_tx_gas ≥ MIN_MAX_FORCED_TX_GAS`) or at genesis; it can no
  longer register through another sequencer's batch.
- **One key, one registration (D7).** The registry is keyed by DA address alone and relies on no
  rollup-address or credential uniqueness (one rollup address may own several DA registrations,
  as upstream). With the binding, a DA address is registered only by the holder of its DA key, so
  no ed25519 prime-order check is needed (the mixed-order note on `Ed25519PublicKey`).
- **Order of checks.** `Register`: the binding, never slashed (`slashed`), not registered yet
  (`already_registered`), the
  minimum bond set (`minimum_bond_unset`) and `amount ≥ minimum_bond` (`bond_too_small`), then
  the transfer, then the write. `Deposit`, `InitiateWithdrawal`, `Withdraw`: registered
  (`not_registered`), the sender is the registered rollup address (`sender_mismatch`), then the
  call's own checks, the transfer, the write. `Deposit` re-activates a pending withdrawal
  (`balance_overflow` if the stake would pass `u128::MAX`). `InitiateWithdrawal` not in a batch of
  the sequencer's own DA address (`cannot_withdraw_during_own_batch`), only when active
  (`withdrawal_already_pending`): `ready_at = current visible slot + 241`
  (`DEFERRED_SLOTS_COUNT = 240`, plus one; Phase 8's blob storage uses the same constant;
  `slot_overflow` if the sum passes `u64::MAX`, upstream panicked). `Withdraw` needs a pending
  withdrawal (`no_pending_withdrawal`) and `ready_at ≤` the current visible slot
  (`withdrawal_not_ready`, with `ready_at`), pays the stake to the sender **first**, then deletes
  the entry (P6-11: upstream deleted, then `expect`ed the payout).
- **A bank error keeps its cause** (P5-58: upstream reported every transfer failure as
  "insufficient funds"): `{"error_code": "bank", "error": {"error_code": "insufficient_balance",
  …}}`. A failed state access (out of gas) stays `state` (pinned in-crate by
  `register_maps_a_failed_bank_access_to_state`), and the outcome is out of gas.
- **Events** (borsh: declaration order, tags 0 to 3): `Registered { sequencer, amount }`,
  `InitiatedWithdrawal { sequencer }`, `Withdrew { sequencer, amount_withdrawn }`, `Deposited {
  sequencer, amount }` (`sequencer` is the rollup address; upstream's `Deposited.amount` was a
  bare `u128`). The functions below emit none.
- **Genesis**: `{"seq_rollup_address": "sel1…", "seq_da_address": "0x…", "seq_bond": "1000",
  "minimum_bond": "500", "is_preferred_sequencer": true}`, strict, all five required. The bond
  is moved from `seq_rollup_address` through the bank (a bank error fails genesis: the bank comes
  first in the runtime) and must be at least `minimum_bond` (`bond_too_small`; upstream wrote the
  minimum after registering, so the genesis sequencer skipped it). `minimum_bond` must be at least
  1 (`minimum_bond_zero`, checked first: with 0, `Register { amount: 0 }` would make an active
  sequencer with no stake).
- **Errors**: `{"error_code": "da_address_not_sender" | "slashed" | "owed_burn_overflow" | "already_registered" |
  "minimum_bond_unset" | "minimum_bond_zero" | "bond_too_small" | "not_registered" |
  "sender_mismatch" | "balance_overflow" | "cannot_withdraw_during_own_batch" |
  "withdrawal_already_pending" | "no_pending_withdrawal" | "withdrawal_not_ready" |
  "slot_overflow" | "not_active" | "stake_too_low" | "escrow_holder_in_use" | "escrow_not_found" |
  "escrow_too_low" | "registry_account_as_holder" | "bank" | "state", …}`; `AddToStakeError`
  (`sequencer_not_registered` | `balance_overflow` | `owed_burn_overflow` |
  `registry_account_as_payer` | `bank` | `state`) and `NotAllowed` (`not_registered` | `not_active` | `state`) are separate.

**Functions for other modules** (Phase 8 wires them; they run on an accessor of user and kernel
state, read and write, and every one checks before its first write, the balances the bank would find
short included): `is_sender_allowed(da)` (known and active), `is_sender_known`, `sender_balance`,
`sequencer_address`, `preferred_sequencer` (the preferred sequencer if still registered and active:
`None` from `InitiateWithdrawal` on; `Withdraw` leaves the stored item, so registering the same DA
address again makes it preferred again, as upstream, and a slash deletes it), `escrowed`,
`minimum_bond`; `remove_part_of_the_stake(da, amount, beneficiary)` (stake down, SEL to the
beneficiary); `charge_stake_to_owed_burn(da, amount)` (stake down, `owed_burn` up, kernel records only: blob
storage's decoding cost, which upstream sent to the registry's own account, where it was
stranded); `reserve_part_of_the_stake(da, amount, holder)` (stake down, escrow
entry, no transfer; a holder with an entry is `escrow_holder_in_use`, upstream `assert!`ed);
`retrieve_funds_from_escrow(holder, needed, recipient, beneficiary)` (`needed` to the beneficiary,
the rest to the recipient, then the entry is deleted: P6-11);
`refund_all_reserved_gas(holder, recipient)` (the whole entry to the recipient; no entry is a no-op,
upstream's); `add_to_stake(da, amount, from)` (any state of sequencer, so a refund lands during a
pending withdrawal); `absorb_unregistered_escrow(amount, from)` (what `add_to_stake` does for a
sequencer that is no longer registered: the very same bank transfer from `from` to the registry's
account, and `owed_burn` grows by `amount`; nothing is burned, so the user state does not depend
on kernel state; `owed_burn_overflow` if the sum passes `u128::MAX`), `owed_burn()` (the read); `slash_sequencer(da)` (removes the sequencer, clears the preferred sequencer if
it is this one, moves the **stake to `owed_burn`** and records the DA address in `slashed`: kernel
records only, no SEL moves and the supply stays, so user state does not depend on a slash the
preferred sequencer has not seen; `owed_burn_overflow`, which the supply bound excludes, writes
nothing; P6-18: upstream left the SEL in the registry's account for good). The slashed
sequencer's escrow entries are untouched: they belong to its deferred blobs. None of these accepts
the registry's own account as payer or payee (`registry_account_as_holder`): the transfer would
move nothing while the records changed.

### `operator_incentives` (7)

Holds `governance`.

| Item | Name | Namespace | Key → value |
|---|---|---|---|
| 0 | `reward_address` | user | the address the operator's rewards are paid to (`S::Address`) |

In Operator mode `FeeEnforcer::settle` (`selendra-capabilities`) pays the operator's share of the SEL base
fee to this address; Phase 8 must not pay it again.

| Tag | Call | JSON |
|---|---|---|
| 0 | `UpdateRewardAddress { new_reward_address }` | `{"update_reward_address": {"new_reward_address": "sel1…"}}` |
| 1 | `SetRewardAddress { new_reward_address }` | `{"set_reward_address": {"new_reward_address": "sel1…"}}` |

borsh: the tag, then the address (a `Standard` address is a tag byte and 28 bytes). Call 0: the
sender must be the current reward address (`not_reward_address`); the new address is not checked
(the same address is allowed; the holder's responsibility). One step, unlike the admin's two.
Call 1 is the governance admin's override (lost or stolen key, typo): the sender must be the admin
(`not_admin`); the current address may be missing (it recovers a corrupt, unset value).

- **Events** (borsh: tags 0 and 1): `RewardAddressUpdated { old, new }` (upstream emitted none);
  `RewardAddressSetByAdmin { admin, old, new }` (`old` an `Option`: borsh `0`, or `1` then the
  address).
- **Genesis**: `{"reward_address": "sel1…"}`, strict, required (governance has its own).
- **Errors**: `{"error_code": "not_reward_address" | "not_admin" | "governance" |
  "reward_address_unset" | "state", …}`. A missing address is `reward_address_unset` for the
  holder's call and the reader, not a panic (P6-09). `governance` is a failure of the governance
  module other than not-the-admin, with `message`.

### `prover_incentives` (8)

Holds `bank` (and so `governance`); it reads `chain_state` (passed in by the capabilities, not
held). Registration, and proof processing (Phase 8 S11b). All bonds are SEL in the module's own bank account, `TokenHolder::Module(<the module's
id>)`: it holds exactly the sum of `bonded_provers`. The provers' rewards are not held there: in
Zk mode the fee enforcer pays the provers' share of the SEL base fee into the reward pool,
`TokenHolder::Derived(REWARD_POOL)` (`derived_1qzc4wkksq0ukc5h47a9frvepxr38f0c4ek3z2gsynf6hd60t4mpq2lvp08`),
`REWARD_POOL` = `SHA-256("SELENDRA/prover-reward-pool/v1")`; the proof rewards are paid from it,
and nothing else spends it.

| Item | Name | Namespace | Key → value |
|---|---|---|---|
| 0 | `bonded_provers` | user | rollup address → `Amount` (the bond) |
| 1 | `minimum_bond` | user | `Amount` (SEL; upstream's was gas) |
| 2 | `last_claimed_reward` | user | `SlotNumber` (`u64` LE): the last slot a proof was paid for; unset is 0 |
| 3 | `proving_penalty` | user | `Amount` |
| 4–7 | reserved | | `latest_proof_successfully_verified`, `admin`, `admin_upgrades`, `latest_admin_upgrade_slot` (upstream's order): never reuse them |
| 8 | `bonded_prover_count` | user | `u32`: the number of entries of `bonded_provers` (keeps the operating-mode switch's check O(1)) |
| 9 | `reward_pool_income` | user | `Amount`: the SEL the fee enforcer has ever paid into the reward pool; unset is 0 |
| 10 | `income_through` | user | true slot (`SlotNumber`, from 1) → `Amount`: `reward_pool_income` at the end of that slot, written by the state transition function at every slot's end. Never pruned |

| Tag | Call | JSON |
|---|---|---|
| 0 | `Register { amount }` | `{"register": {"amount": "1000"}}` |
| 1 | `Deposit { amount }` | `{"deposit": {"amount": "50"}}` |
| 2 | `Exit` | `"exit"` |

borsh: the tag, then (calls 0 and 1) the amount (`u128` LE). Upstream's tuple variants have named
fields here. The calls work in every operating mode.

- **Order of checks** (nothing is written on an error). `Register`: not registered
  (`already_registered`), the minimum set (`minimum_bond_unset`) and `amount ≥ minimum_bond`
  (`bond_too_small`; upstream let a prover bond less and checked a gas-price-converted minimum at
  proof time), the count set (`prover_count_unset`) and count + 1 fits a `u32`
  (`prover_count_overflow`), then the transfer sender → module account, then the bond and the
  count. `Deposit`: registered (`not_registered`), bond + amount fits (`bond_overflow`), the
  transfer, the write; zero moves nothing, as the registry's. `Exit`: registered, count − 1
  (`prover_count_underflow`: corrupt state), the payout of the whole bond first, then the delete
  and the count. No delay (upstream's).
- **Events** (borsh: declaration order, tags 0 to 2): `Registered { prover, amount }`,
  `Deposited { prover, deposit }`, `Exited { prover, amount_withdrawn }`, then (tags 3 to 5)
  `ProverSlashed { prover, amount }`, `ProverPenalized { prover, amount }` and
  `ProverRewarded { prover, amount, start, final }` (slots as `u64`). A proof receipt carries no
  events, so those of proof processing are not stored.
- **Genesis**: `{"minimum_bond": "500", "initial_provers": [["sel1…", "1000"]], "proving_penalty":
  "100"}`, strict, all required (upstream's `admin` is not ported). Checked before any write:
  `minimum_bond ≥ 1` (`minimum_bond_zero`), `proving_penalty ≤ minimum_bond`
  (`proving_penalty_above_minimum_bond`), each bond at least the minimum (`bond_too_small`), no address twice
  (`duplicate_prover`; upstream failed on the second registration), the count fits a `u32`. Zero
  provers is allowed (upstream required one): the chain starts in Operator mode. Each bond is moved
  from the prover through the bank (the bank comes first in the runtime).
- **A bank error keeps its cause** (P5-58): `{"error_code": "bank", "error": {…}}`; a failed state
  access stays `state` (pinned in-crate by `register_maps_a_failed_bank_access_to_state`).
- **Errors**: `{"error_code": "already_registered" | "not_registered" | "bond_too_small" |
  "bond_overflow" | "prover_count_overflow" | "prover_count_underflow" | "prover_count_unset" |
  "minimum_bond_unset" | "minimum_bond_zero" | "duplicate_prover" | "bank" | "state" |
  "not_zk_mode" | "slots_not_visible" | "slashed" | "penalized" | "reward" | "unset" |
  "proving_penalty_above_minimum_bond" | "reward_pool_income_overflow" | "outcome_not_covered" |
  "prover_not_rewarded" | "slots_skipped", …}`.
- **Proof processing** (`process_proof`), in order; a refusal is `PreconditionNotMet` and its
  state is reverted:
  1. the mode is Zk; the proof's meter holds, in gas and funds, the verification charge of step 3
     plus `GAS_TO_COVER_PROOF_OUTCOME` (30_000 per dimension, required and not charged: it covers
     the processing's state accesses, so that too little gas cannot escape a slash); the prover
     (the blob's sequencer) is bonded, at least `minimum_bond`;
  2. it decodes the claimed public data, unverified (failure: **slash**, as verification would),
     and the prover must be in its `rewarded_addresses`, else **refused without a slash** and
     without a verification (a proof copied from DA is useless to the copier: the prover service,
     Phase 10, must list its own address);
  3. it charges `FIXED_GAS_TO_CHARGE_PER_PROOF` (100 per dimension) plus
     `GAS_TO_CHARGE_PER_PROOF_BYTE` (1) per byte of the proof, and verifies with chain-state's
     outer commitment, which proves the list of step 2 (failure: **slash**);
  4. `origin_state_root` = the genesis root, `inner_vkey_hash` = the inner commitment's, and
     `initial_slot_number ≤ final_slot_number` (else slash);
  5. `initial ≠ 0` and `final + 1 ≤` the visible slot, else **refused without a slash** (an honest
     proof may arrive before its slots are visible; upstream slashes);
  6. `initial_state_root` = `slot_roots[initial]`, `initial_slot_hash` = `slot_hashes[initial]`,
     `final_slot_hash` = `slot_hashes[final]`, `final_state_root` = `slot_roots[final + 1]` (else
     slash);
  7. `initial > last_claimed_reward + 1` is **refused without a slash** (the skipped slots' income
     could never be claimed). `start = max(initial, last_claimed_reward + 1)`. If `start > final`, the proving penalty is
     burned from the bond (`ProverPenalized`; the prover stays registered even below the
     minimum). Else the prover is paid `income_through[final] − income_through[start − 1]`
     (`income_through[0]` = 0) from the reward pool, and `last_claimed_reward = final`.

  A slash burns the whole bond and unregisters the prover (`ProverSlashed`); the writes of a slash
  or a penalty are kept. `origin_slot_number` and `outer_vk_hash` are not checked.
- No `StakeRegistration` trait (upstream's `registration_lib`): see `docs/provenance.md`.

### `operating_mode` (9)

Holds `governance` and `prover_incentives`. The rollup starts in Operator mode and switches once
to Zk; the switch is scheduled by the admin and applied by a begin-block hook.

| Item | Name | Namespace | Key → value |
|---|---|---|---|
| 0 | `mode` | user | `OperatingMode` (borsh: `1` Zk, `2` Operator; JSON `"zk"` / `"operator"`) |
| 1 | `pending` | user | `Activation<OperatingMode>`: borsh `at` (rollup height, `u64` LE), then the mode's byte |
| 2 | `last_outcome` | user | `SwitchOutcome` |

- **`SwitchOutcome`**: borsh tag `0` `Applied` or `1` `Aborted`, then `at` (`u64` LE, the height of
  the block whose hook acted) and `mode` (one byte). JSON `{"applied": {"at": 3601, "mode": "zk"}}`.
  A block hook cannot emit events, so the hook's outcome is this item (Phase 8: emit it too if
  block receipts gain events).

| Tag | Call | JSON |
|---|---|---|
| 0 | `ScheduleSwitch { activate_at }` | `{"schedule_switch": {"activate_at": 3601}}` |
| 1 | `CancelSwitch` | `"cancel_switch"` |

borsh: the tag, then (call 0) `activate_at` (`u64` LE).

- **Order of checks** (`ScheduleSwitch`): the sender is the admin (`not_admin`); the mode is
  Operator (`not_in_operator_mode`: also the answer to a Zk → Operator switch, which needs a
  runtime upgrade); at least one prover is bonded (`no_bonded_prover`); `activate_at ≥ height +
  MIN_MODE_SWITCH_LEAD` (3600, a placeholder: time to cancel a mistaken switch), else `too_early`
  `{"at", "earliest"}` or `no_height_left` `{"height"}` (governance's `ScheduleError`, flat); then
  the write. A new schedule replaces the pending one. `CancelSwitch`: admin, then a switch is
  pending (`no_pending_switch`).
- **The hook** (begin of block, unmetered, O(1): at most three reads and three writes): if a switch
  is pending and the block's height ≥ its `at`: delete it; if the bonded count is at least 1 (a
  missing count counts as 0) set `mode` and `last_outcome = Applied`, else `last_outcome =
  Aborted`. The mode changes only between blocks, so a block never sees two modes, provided this
  hook runs before anything else in the block reads the mode (the begin hooks of modules ordered
  before it, the kernel): Phase 8 must guarantee that order. No operator rewards are settled at
  the switch.
- **Accepted risk: the last prover can leave.** The prover check holds only when the hook runs.
  The only bonded prover can `Exit` right after the switch (no delay; prover calls are not gated
  by mode), leaving Zk without a prover until someone bonds (anyone can; blocks continue, proving
  stalls). It can also make a pending switch abort by exiting before `at` (the admin
  reschedules). The team runs its own prover at the switch. Phase 8 decides an exit delay.
- **Events** (borsh: tags 0 and 1): `SwitchScheduled { mode, activate_at, replaced }` (`replaced`
  an `Option` of the replaced pending height), `SwitchCancelled { activate_at }`.
- **Genesis**: no configuration (`()`); `mode = Operator`.
- **Errors**: `{"error_code": "not_admin" | "governance" | "not_in_operator_mode" |
  "no_bonded_prover" | "no_pending_switch" | "mode_unset" | "prover_incentives" | "state" |
  "too_early" | "no_height_left", …}`.

### `price_oracle` (10)

Holds `governance`. Price feeds (USD per whole token) set by the governance admin or by one named
updater, with staleness, confidence and max-change checks on the read side.

| Item | Name | Namespace | Key → value |
|---|---|---|---|
| 0 | `configs` | user | `FeedId` → `FeedConfig` |
| 1 | `prices` | user | `FeedId` → `PriceRecord` |

- **`FeedId`**: `hash32_id!`, the 32 bytes, `feed_1…`. `SEL_USD_FEED_ID` =
  `SHA-256("SELENDRA/price-feed/SEL-USD/v1")` = `50c2cb385c0c04863f4bc836dc50797cd9f881bfb5ce2a203e415feb0a333fad`
  = `feed_12rpvkwzupszgv06teqmdc5re0nvl3qdlkh8z5gp7g907kz3n87kszjett7` (computed independently
  with Python `hashlib` and the BIP-350 reference). An ordinary feed: genesis or the admin
  registers it.
- **`Price`**: borsh `price` (`u64` LE), `conf` (`u64` LE), `expo` (`i32` LE); the value is
  `price × 10^expo` USD per whole token, `conf` on the same scale. JSON `{"price": 1234567,
  "conf": 1000, "expo": -8}`. Set prices need `price > 0` and `expo` in `[-18, 0]`.
- **`PriceRecord`**: borsh `price`, `updated_at` (`u64` LE, the block time it was set at, in seconds
  since the Unix epoch), `tripped` (one byte).
- **`FeedSource`**: borsh tag `0` `Admin`, `1` `Updater { address }` (then the address). JSON
  `"admin"` / `{"updater": {"address": "sel1…"}}`.
- **`PriceBand`**: borsh `min` (`u64` LE), `max` (`u64` LE), `expo` (`i32` LE); the usable prices
  are `min × 10^expo` to `max × 10^expo` USD per whole token, both inclusive. Needs `0 < min ≤ max`
  (`band_invalid`) and `expo` in `[-18, 0]` (`expo_out_of_range`). JSON `{"min": 1, "max":
  18446744073709551615, "expo": -18}`, unknown fields rejected.
- **`FeedConfig`**: `source`, `band` (a `PriceBand`, required), `max_age_secs` (`u64` LE, seconds,
  `1..=604800`), `max_conf_bps` (`u16` LE, `0..=5000`), `max_change_bps` (`u16` LE, `1..=10000`);
  bounds are placeholders, checked by every write path (calls and genesis). JSON the five fields,
  unknown fields rejected: `{"source": "admin", "band": {"min": 1, "max": 1000000, "expo": -8},
  "max_age_secs": 100, "max_conf_bps": 500, "max_change_bps": 1000}`.

| Tag | Call | JSON |
|---|---|---|
| 0 | `RegisterFeed { feed_id, config }` | `{"register_feed": {"feed_id": "feed_1…", "config": {…}}}` |
| 1 | `SetFeedConfig { feed_id, config }` | `{"set_feed_config": {…}}` |
| 2 | `SetPrice { feed_id, price }` | `{"set_price": {"feed_id": "feed_1…", "price": {…}}}` |
| 3 | `ResetCircuitBreaker { feed_id, expected }` | `{"reset_circuit_breaker": {"feed_id": "feed_1…", "expected": {"price": 1234567, "conf": 1000, "expo": -8}}}` |

borsh: the tag, then the fields in order.

- **Authorization**: calls 0, 1 and 3 are the admin's (`not_admin`). `SetPrice` is the feed's
  source's: the admin for `Admin`, the address for `Updater` (`not_feed_source` otherwise; the
  admin cannot set an updater feed's price, it changes the source).
- **`SetPrice`** checks, before any write: the feed is known (`unknown_feed`), the sender is the
  source, `price > 0` (`zero_price`), `expo` in `[-18, 0]` (`expo_out_of_range`). It stores the
  price with `updated_at` = the block's time (`Context`'s `block_timestamp`), even when it repeats the value (a heartbeat). If a
  record exists, both values are brought to the smaller exponent in 256 bits and the breaker trips
  when `|new − old| × 10 000 > max_change_bps × old` (exactly the bound does not trip); `tripped`
  becomes `old.tripped || exceeded`. The first price never trips.
- **`ResetCircuitBreaker`**: `no_price` without a record, `breaker_not_tripped` if not tripped,
  then `unexpected_price` (with the stored price) unless the stored price equals `expected`: the
  admin names the price it reviewed, so a price posted just before the reset is not approved
  unseen. No write on a refusal.
- **Bands**: `SetPrice` does not check the band: an out-of-band price is stored and is unusable
  until an in-band one arrives (no trip, no extra event).
- **Reading** (`usable_price(feed, now_secs)`), in order: `unknown_feed`, `no_price`,
  `breaker_tripped`, `stale` (`updated_at > now` or `now − updated_at > max_age_secs`), `confidence_too_wide`
  (`conf × 10 000 > max_conf_bps × price`), `outside_band` (the price and the band's bounds brought
  to the smaller exponent in 256 bits; `min ≤ price ≤ max`; an overflow counts as outside).
- **Accepted risks**: a source can also widen `conf` up to `max_conf_bps`, which the band does not
  bound: it moves the rate against the payer only (bounded by each `max_fee`), never in the
  payer's favour; each payer is bounded by their signed `max_fee`; the chain by the bands (a
  compromised source moves a usable price only within `[min, max]`, for each of the two feeds a
  rate uses); the max change is per update, so a repeating source can walk the price inside the
  band (it guards typos and jumps; a drop never exceeds 100%, so `max_change_bps = 10000` never
  trips on a drop); staleness counts from when a price was posted, not observed (the Pyth sub-phase
  adds Pyth's `publish_time`).
- **Events** (borsh: tags 0 to 4): `FeedRegistered { feed_id, config }`, `FeedConfigUpdated
  { feed_id, config }`, `PriceUpdated { feed_id, price }`, `CircuitBreakerTripped { feed_id,
  previous, new }` (with `PriceUpdated`, also when already tripped), `CircuitBreakerReset
  { feed_id, price }` (the price the admin reviewed).
- **Genesis**: `{"feeds": [{"feed_id": "feed_1…", "config": {…}, "price": null | {…}}]}` (`price`
  required; a price is stored at the genesis header's time in whole seconds, `0` if before the
  epoch, untripped). Refused: a duplicate id
  (`feed_exists`), an invalid config, an invalid price, a price outside its feed's band
  (`outside_band`). An empty list is allowed.
- **Errors**: `{"error_code": "not_admin" | "governance" | "not_feed_source" | "feed_exists" |
  "unknown_feed" | "no_price" | "breaker_tripped" | "breaker_not_tripped" | "stale" |
  "confidence_too_wide" | "outside_band" | "unexpected_price" | "band_invalid" | "zero_price" |
  "expo_out_of_range" | "max_age_out_of_range" | "max_conf_out_of_range" |
  "max_change_out_of_range" | "state", …}`.

### `fee_tokens` (11)

Holds `governance`, `bank` and `price_oracle`. The admin's list of tokens accepted for gas, and
`rate_for`, the token's rate in SEL from the oracle's prices.

| Item | Name | Namespace | Key → value |
|---|---|---|---|
| 0 | `tokens` | user | `TokenId` → `FeeTokenConfig` |
| 1 | `count` | user | `u32`: how many are listed (genesis sets it; missing is `count_unset`) |
| 2 | `treasury` | user | the address that receives the fees paid in fee tokens (genesis sets it; missing is `treasury_unset`) |

- **`FeeTokenConfig`**: borsh `feed_id` (32 bytes), `enabled` (one byte), `fee_margin_bps` (`u16`
  LE, `0..=5000`, a placeholder). JSON the three fields, unknown fields rejected.
- **Cap**: `MAX_FEE_TOKENS = 32` listed at once, enabled or not.

| Tag | Call | JSON |
|---|---|---|
| 0 | `AddFeeToken { token_id, feed_id, fee_margin_bps }` | `{"add_fee_token": {"token_id": "token_1…", "feed_id": "feed_1…", "fee_margin_bps": 100}}` |
| 1 | `UpdateFeeToken { token_id, feed_id, fee_margin_bps }` | `{"update_fee_token": {…}}` |
| 2 | `EnableFeeToken { token_id }` | `{"enable_fee_token": {"token_id": "token_1…"}}` |
| 3 | `DisableFeeToken { token_id }` | `{"disable_fee_token": {"token_id": "token_1…"}}` |
| 4 | `RemoveFeeToken { token_id }` | `{"remove_fee_token": {"token_id": "token_1…"}}` |
| 5 | `SetTreasury { treasury }` | `{"set_treasury": {"treasury": "sel1…"}}` |

borsh: the tag, then the fields in order (`SetTreasury`: the tag and the address, which is its own
tag byte then 28 bytes for a `Standard` one). Every call is the admin's (`not_admin`).

- **`AddFeeToken`** is refused, in order, for SEL's id (`sel_is_implicit`), a token the bank does
  not have (`unknown_token`), a token already listed (`already_listed`), a feed the oracle does
  not have (`unknown_feed`), a margin above 5 000 (`margin_out_of_range`) and a full list
  (`too_many_fee_tokens`). It adds the token enabled and increments `count`.
- **`UpdateFeeToken`** (`not_listed`, the same feed and margin checks) keeps `enabled`.
  **`EnableFeeToken`** and **`DisableFeeToken`** are errors when they change nothing
  (`already_enabled`, `already_disabled`). **`RemoveFeeToken`** deletes the entry and decrements
  `count` (it frees a place under the cap). **`SetTreasury`** replaces the treasury (any address,
  the same one too: it is not checked). The treasury is an address, so a multisig can spend what
  it receives without a withdrawal call of this module (the operator's reward address works the
  same way).
- **`rate_for(token, now_secs)`**: `None` (SEL) is rate 1/1 with no read. `Some(t)`: `not_a_fee_token`
  if not listed (SEL's own id included), `disabled`, `token_price { feed_id, cause }` if the
  token's feed is not usable at `now_secs` (the block time), `sel_price { cause }` if the SEL/USD feed is not (a
  failed state access stays `state`), then `fee_rate`, else `rate_out_of_range`. The decimals are
  the token id's last byte (more than 18 is `rate_out_of_range`).
- **`fee_rate(sel, token, token_decimals, margin_bps)`**, token base units per SEL base unit, every
  choice against the payer: `P_S = sel.price + sel.conf`, `P_T = token.price − token.conf` (must be
  above zero), `k = sel.expo − token.expo + token_decimals − 18`, `num = P_S × (10 000 + margin) ×
  10^max(k,0)`, `den = P_T × 10 000 × 10^max(−k,0)` in 256 bits; each must fit a `u128`. Not
  reduced by a gcd. A price exponent outside `[-18, 0]` has no rate. Known answers (Python
  `fractions`): token 6 decimals, price 99 990 000, conf 50 000, expo -8 against SEL price
  1 234 567, conf 1 000, expo -8, margin 100: `12479226700 / 999400000000000000000000`; token 18
  decimals, price 50 000 000, conf 1 000 000, expo -8 against SEL price 3, conf 1, expo 0, margin
  250: `4100000000000 / 490000000000`.
- **Events** (borsh: tags 0 to 5): `FeeTokenAdded { token_id, config }`, `FeeTokenUpdated
  { token_id, config }`, `FeeTokenEnabled { token_id }`, `FeeTokenDisabled { token_id }`,
  `FeeTokenRemoved { token_id }`, `TreasuryUpdated { previous, new }`.
- **Genesis**: `{"tokens": [{"token_id": "token_1…", "feed_id": "feed_1…", "fee_margin_bps": 100,
  "enabled": true}], "treasury": "sel1…"}` (`treasury` required). The checks of `AddFeeToken`
  apply to each entry, a token named twice is refused (`already_listed`), and `count` and the
  treasury are set. The bank's and the oracle's genesis must run
  first (the test runtime lists the modules in discriminant order).
- **Errors**: `{"error_code": "not_admin" | "governance" | "sel_is_implicit" | "unknown_token" |
  "already_listed" | "not_listed" | "unknown_feed" | "margin_out_of_range" |
  "too_many_fee_tokens" | "already_enabled" | "already_disabled" | "count_unset" |
  "count_corrupt" | "treasury_unset" | "not_a_fee_token" | "disabled" | "token_price" | "sel_price" |
  "rate_out_of_range" | "bank" | "oracle" | "state", …}`; `token_price` and `sel_price` carry the
  oracle's error as `cause`.

### `fee_sponsor` (12)

Holds `bank` and `fee_tokens`. Many concurrent sponsorships, each a deposited budget that pays the
fees of the transactions it covers (a transaction names its sponsorship in
`TxDetails::fee_sponsorship`). No genesis configuration (`()`).

| Item | Name | Namespace | Key → value |
|---|---|---|---|
| 0 | `sponsorships` | user | `SponsorshipId` → `Sponsorship` |
| 1 | `budgets` | user | `SponsorshipId` → `Amount` (its own item: written twice per transaction) |
| 2 | `managers` | user | `SponsorshipId` → at most 8 addresses (missing: none) |
| 3 | `payees` | user | `SponsorshipId/address` → `()` (an empty value; present means listed) |
| 4 | `targets` | user | `SponsorshipId/module:n` or `SponsorshipId/contract:0x{40 lowercase hex}` (Phase 7 S6) → `()`; the key's borsh is the 32 bytes then the `CallTarget` (`[0, n]` or `[1, 20 bytes]`). The text form parses `module:` and a `u8`, and `contract:0x` and 40 hex digits (lowercase, uppercase, or a valid EIP-55 checksum when mixed; no checksum required); anything else is refused |
| 5 | `usage` | user | `SponsorshipId/address` → `Usage` |
| 6 | `next_index` | user | owner address → `u64`: how many sponsorships it created |

- **Id**: `SHA-256("SELENDRA/sponsorship-id/v1" ‖ borsh(owner) ‖ index as u64 LE)`, `index` the
  owner's own counter (`next_index`). Known answer (Python `hashlib`): the owner `sel1…` of 28
  bytes `0x02` (borsh: a `0` tag byte then the 28 bytes), index 0, is
  `701dad0f68ec8cdd98a23e75b738fca1adc4cf2ee583d9e9aa18fec898405e42`. The hash is metered.
- **Types** (borsh, all fields in order): `PayeeRule` (`All` = 0, `Listed` = 1; JSON `"all"` / `"listed"`, a string only, no map form: P7-18); `TxPolicy`
  `{ max_fee: u128, max_priority_fee_bips: u64, max_gas_price: Option<price>, gas_limit:
  Option<gas> }`; `AccountLimits { max_txs: u32, max_fee: u128, period_heights: u64 }`; `Terms
  { payees, policy, account_limits: Option, expires_at: Option<u64> }`; `Sponsorship { owner,
  token: Option<TokenId>, terms, paused, closed }`; `Usage { period_start: u64, txs: u32, fees:
  u128 }`. JSON: the fields, unknown fields rejected, an `Option` may be `null` but not missing.
- **Placeholders**: at most 8 managers, 32 entries per call, a tip cap of at most 10 000 bips.
- **Terms' checks**: `policy.max_fee > 0`, `max_priority_fee_bips <= 10 000` (`0`: no tips),
  every part of the account limits at least 1, `expires_at` above the current height.

| Tag | Call | Who |
|---|---|---|
| 0 | `CreateSponsorship { token, terms, targets, managers, deposit }` | anyone (the owner) |
| 1 | `AddPayees { sponsorship_id, payees }` | owner, managers |
| 2 | `RemovePayees { sponsorship_id, payees }` | owner, managers |
| 3 | `AddTargets { sponsorship_id, targets }` | owner, managers |
| 4 | `RemoveTargets { sponsorship_id, targets }` | owner, managers |
| 5 | `UpdateTerms { sponsorship_id, terms }` | owner |
| 6 | `SetManagers { sponsorship_id, managers }` | owner |
| 7 | `Deposit { sponsorship_id, amount }` | anyone |
| 8 | `Withdraw { sponsorship_id, amount }` | owner |
| 9 | `Pause { sponsorship_id }` | owner, managers |
| 10 | `Resume { sponsorship_id }` | owner, managers |
| 11 | `Close { sponsorship_id }` | owner |

borsh: the tag, then the fields in order. `token` is `null` for SEL (`Some(SEL's id)` is
`sel_is_implicit`) or a token listed in `fee_tokens` (`not_a_fee_token`); it is fixed. Every call
on an unknown sponsorship fails `unknown_sponsorship`, on a closed one `closed`. The deposit of a
creation may be 0, a `Deposit` or `Withdraw` needs at least 1; managers choose who is
sponsored and for what, within the owner's terms: they can let the budget be spent on fees, and
they never move the budget. What bounds a manager is the budget, the per-transaction policy and
the account limits; the tip cap bounds only the tips, and a manager colluding with the operator (or
whoever controls its reward address) can direct the budget to it: besides the tips the cap allows
(none with a cap of 0), in Operator mode the operator earns the unburned base share of every
sponsored fee. Only the owner changes the terms; a
manager can resume a sponsorship the owner paused (`SetManagers` is what stops a manager); `Withdraw` works while paused or expired, and takes only the unreserved
budget (`insufficient_budget`); `Close` pays the budget to the owner and is permanent.
`Pause` and `Resume` fail `already_paused` and `not_paused` when they change nothing. A creation
with the same manager twice fails `duplicate_manager`.

- **Held tokens**: the tokens of every budget sit in the module's bank account
  (`TokenHolder::Module`). Invariant: per token, that account's balance is the sum of the budgets.
- **`reserve(&SponsoredTx, state)`** (for the gas enforcer), checks in this order, before any
  write: the sponsorship exists, is not closed, not paused (`paused`), and `height < expires_at`
  (`expired`); `fee_token` is the sponsorship's token (`token_mismatch`); the policy, inclusive:
  `max_fee` (`max_fee_above_policy`), the tip (`tip_above_cap`), the gas price per dimension
  (`gas_price_above_policy`), the gas limit (`gas_limit_required`, `gas_limit_above_policy`); the
  target is listed (`target_not_allowed`), then for `Listed` payees the sender (`not_a_payee`);
  the account limits (a period over at `height >= period_start + period_heights`, an overflowing
  sum is not over, starts again at `height`; `tx_limit_reached`, `account_fee_limit_reached`);
  the budget (`budget_exhausted`). It then moves `max_fee` from the module's account to the
  bank's (`reserve_from`) and writes the budget and the usage. No event.
- **`refund(sponsorship, sender, refund, state)`** reads the state again: open, the tokens return
  to the module's account and the budget grows; closed, they go to the owner. Only if the account
  limits are set, the sender's usage `fees` fall by `refund` (saturating), `txs` stays; with the
  limits off `reserve` counted nothing, so the entry is left alone (the one case not corrected:
  limits the owner turned on by the sponsored transaction itself). A zero refund succeeds; an unknown id is
  `unknown_sponsorship` (corrupt state). No event.
- **Reads**: `sponsorship`, `budget`, `managers`, `is_payee`, `is_target`, `usage`, `next_index`.
- **Events** (borsh tags 0 to 11): `SponsorshipCreated { sponsorship_id, owner, token, terms,
  targets, managers, budget }`, `PayeesAdded`, `PayeesRemoved`, `TargetsAdded`, `TargetsRemoved`,
  `TermsUpdated`, `ManagersSet`, `Deposited { …, depositor, amount, budget }`, `Withdrawn { …,
  amount, budget }`, `Paused`, `Resumed`, `SponsorshipClosed { sponsorship_id, refunded }`.
- **Notes**: `CallTarget::Module` is module-wide, so a module that dispatches nested calls must
  not be listed; `CallTarget::Contract(address)` (S6) is one EVM contract: `Module(15)` (the EVM)
  is any EVM work (creations and the administration directly, and through a creation's init code
  any contract's code), though not a direct call to a contract, so a dApp that wants to pay only
  for its own contracts lists `Contract(..)` targets only and never `Module(15)` (a plain transfer
  to an address is a `Contract` call too); with `All` payees an attacker can use many accounts, so the budget is the only
  real bound; the tip cap stops a payee colluding with a sequencer from turning `max_fee` into a
  tip.
- **Errors**: `{"error_code": "not_owner" | "not_owner_or_manager" | "unknown_sponsorship" |
  "closed" | "paused" | "already_paused" | "not_paused" | "expired" | "expiry_in_past" |
  "sel_is_implicit" | "not_a_fee_token" | "token_mismatch" | "zero_policy_max_fee" |
  "tip_cap_too_high" | "zero_max_txs" | "zero_account_max_fee" | "zero_period" |
  "duplicate_manager" | "zero_amount" | "insufficient_budget" | "max_fee_above_policy" |
  "tip_above_cap" | "gas_price_above_policy" | "gas_limit_required" | "gas_limit_above_policy" |
  "target_not_allowed" | "not_a_payee" | "tx_limit_reached" | "account_fee_limit_reached" |
  "budget_exhausted" | "budget_overflow" | "budget_missing" | "index_overflow" | "id_taken" |
  "bank" | "fee_tokens" | "state", …}`.

### `chain_state` (13)

`selendra-chain-state`. Holds `fee_params`, so a runtime lists `governance` and `fee_params` before
it. It implements `Kernel`, `ChainState` and `ChainInfo`; it has no runtime hooks (the kernel
calls it). Every item is **kernel** state, borsh. The based kernel (`selendra-kernels`,
`BasicKernel`) owns no state.

| Item | Name | Key → value | Written by |
|---|---|---|---|
| 0 | `true_slot_number` | `SlotNumber` (`u64` LE) | `synchronize_chain` |
| 1 | `visible_slot_number` | `VisibleSlotNumber` (`u64` LE) | `begin_rollup_block` |
| 2 | `rollup_height` | `RollupHeight` (`u64` LE) | `begin_rollup_block` |
| 3 | `slot_roots` | `SlotNumber` → state root (64 bytes: user, kernel) | `synchronize_chain` |
| 4 | `slot_da_times` | `SlotNumber` → `u64`, seconds | genesis (slot 0), `synchronize_chain` |
| 5 | `block_time` | `u64`, seconds | genesis, `begin_rollup_block` |
| 6 | `block_gas` | `BlockGasInfo<Gas>`: limit, used, base fee | `begin_rollup_block`, `end_rollup_block` |
| 7 | `chain_id` | `u64` | genesis |
| 8 | `inner_code_commitment` | `CodeCommitmentHash` (32 bytes) | genesis |
| 9 | `outer_code_commitment` | `CodeCommitmentHash` (32 bytes) | genesis |
| 10 | `slot_hashes` | `SlotNumber` → the DA slot hash (`Da::SlotHash`) | `synchronize_chain` |

Genesis does not write the versions (items 0 to 2): absent is zero. Seconds from a DA header's
milliseconds are rounded down, and `0` for a time before 1970.

- **Slots**: `synchronize_chain` moves the true slot `t` on by one and stores `slot_roots[t]`, the
  state root before slot `t`, and `slot_da_times[t]`, its DA time. One of each per DA slot is kept
  and none is pruned; `slot_roots[1]` is the root after genesis, and `slot_da_times[0]` the
  genesis DA header's time.
- **Slot hashes**: `slot_hashes[t]` is the hash of slot `t`'s DA header (none for slot 0), never
  pruned. The proof checks read it and `slot_roots` through `visible_slot_hash` and
  `visible_slot_root`, which give nothing past the visible slot.
- **Visible slot**: a block's is `min(true, visible + increase)`, saturating.
- **Time**: a block's is `max(parent, visible DA time, min(claimed or DA time, DA time))`, where
  the DA time is `slot_da_times[t]` and the visible DA time `slot_da_times[v]`, `v` the block's
  visible slot (an absent value counts as 0). It never decreases, and passes the current DA slot's
  only where the parent's or the visible slot's does. The visible slot's floor keeps a sequencer
  claiming an old time from freezing it. Before the first block it is the genesis DA header's.
- **Gas**: a block's limit is the `block_gas_limit` of the fee parameters at its height, and its
  base fee is `next_base_fee` from the parent's `BlockGasInfo` (the first block's is
  `initial_base_fee_per_gas`, which `ChainInfo::base_fee_per_gas` also returns before the first
  block). Nothing decays it for DA slots, seconds or visible slots without
  blocks. `next_base_fee_per_gas` computes the next block's base fee the same way before that
  block begins, and writes nothing. Only the current block's info is kept. After a validated genesis the parameters are
  always there; if they were not, a block keeps its parent's limit and fee (a first block gets
  zero of both, so no transaction fits), and a missing initial fee is the parameters' floor.
- **Visible state root**: `slot_roots[max(visible, 1)]`, so every block of a visible slot sees the
  same root; a missing entry gives `slot_roots[1]`, and with neither, all zeros (neither happens
  after the first slot).

Genesis: `{"chain_id": 1961, "inner_code_commitment": …, "outer_code_commitment": …}`, each
commitment in the zkVM's own JSON (the mock's: `"0x…"`, 64 hex digits); an object only, unknown
fields rejected. `chain_id` is in `1..=MAX_CHAIN_ID` = 4_503_599_627_370_476, the EVM's bound
(`chain_id_out_of_range`), and `fee_params`' parameters and initial base fee must be set.

No calls and no events. Not ported from `sov-chain-state`: setup mode and its admin, the oracle
time (the block time replaces it), the operating mode (`operating_mode`), the per-height gas
history, the slot and height histories and `KernelWithSlotMapping`, the queries (archival and APIs), the delayed user-space state root, the genesis DA height (the node's config) and the state
version (the version table).

### `blob_storage` (14)

`selendra-blob-storage`. Holds `sequencer_registry`, `chain_state` and `bank` (the escrow goes to
the bank's module account), so a runtime lists them before it. No calls, no events, genesis
`null`. It is the kernels' blob selection (from `sov-blob-storage` d9bd0556a):
`select_blobs_in_da_order` for based sequencing (`BasicKernel`) and
`select_blobs_for_soft_confirmations` (`SoftConfirmationsKernel`). The blob formats are in "Blob
formats".

Every item is **kernel** state, borsh; genesis writes none.

| Item | Name | Key → value |
|---|---|---|
| 0 | `deferred_count` | `SlotNumber` → `u32`: the blobs deferred under that true slot |
| 1 | `deferred_blobs` | `DeferredKey` (`SlotNumber`, `u32` LE index) → `DeferredBlob` |
| 2 | `preferred_sequence` | `PreferredSequence { next: u64, saved: BTreeSet<u64> }` |
| 3 | `saved_preferred_blobs` | sequence number (`u64`) → `SavedPreferredBlob` |

- `DeferredBlob`: `id` (32 bytes), `sender` (DA address), `sequencer:
  Option<{ address, escrow: DerivedHolder }>` (`None`: an emergency registration), `payload`
  (tag `0` batch `Vec<FullyBakedTx>`, `1` proof `Vec<u8>`, `2` emergency registration
  `FullyBakedTx`).
- `SavedPreferredBlob`: `id` (32 bytes), `data` (tag `0` `PreferredBatchData`, `1`
  `PreferredProofData`).
- Entries are deleted when their blob runs or is dropped.

| Constant | Value | |
|---|---|---|
| `MAX_VISIBLE_HEIGHT_INCREASE_PER_SLOT` | 10 | over all of a slot's preferred batches |
| `MAX_PREFERRED_BLOBS_PER_SLOT` | 32 | batches and proofs together; the rest wait |
| `MAX_SAVED_PREFERRED_BLOBS` | 64 | |
| `MAX_DEFERRED_BLOBS_PER_SLOT` | 128 | registered senders' blobs; emergency registrations have 5 places beside them |
| `MAX_DEFERRED_BLOBS_PER_SENDER_PER_SLOT` | 16 | per DA sender |
| `MAX_STORED_BLOB_BYTES` | 1 MiB − 4 KiB | the DA blob's length, saved or deferred |
| `DEFERRAL_PRICE_FACTOR` | 2 | |

#### Based sequencing

It takes the batch namespace's blobs, then the proof namespace's, each in DA order. Per blob:

1. **Size:** the blob's length must fit what is left of the slot's non-preferred bytes, else
   `OutOfCapacity` (the blob is not read). `MAX_ALLOWED_DATA_SIZE_RETURNED_BY_BLOB_STORAGE` =
   48 MiB (50_331_648); the preferred share is 9/10 (`PREFERRED_DATA_FRACTION`) and the rest,
   5_033_172 bytes, is the others'. Of those, `5 × 1_000` = 5_000 are kept for unregistered
   senders (emergency registrations): registered senders' blobs, run or deferred, have
   5_028_172. Only a selected blob takes its length from it. The 48 MiB
   bounds the blobs arriving in a slot; deferred releases and saved preferred blobs come on top.
2. **A batch blob of a sender that may not sequence** (unknown, or withdrawing) is an emergency
   registration: after `UNREGISTERED_BLOBS_PER_SLOT` = 5 of them,
   `MaxAllowedUnregisteredBlobs`; above 1_000 bytes, `EmergencyRegistrationTooLarge` (it does not
   count towards the five); undecodable, `InvalidSerialization`. Nobody is charged or slashed,
   and nothing is escrowed.
3. **A batch or proof blob of an active registered sequencer:** it is charged
   `decode_per_byte · length · price` (stake to the registry's `owed_burn`), decoded (an
   undecodable one slashes the sender), then `checks · MAX_SEQUENCER_EXEC_GAS_PER_TX · price` is
   moved from its stake to the bank's module account, where the fee enforcer expects it
   (`checks`: the batch's transaction count, or 1 for a proof). `price` is the base fee of the
   next block (chain-state's `next_base_fee_per_gas`, as upstream's: selection runs before the
   block begins, so `ChainInfo::base_fee_per_gas` would give the parent's). Every failure, a slash included, discards the blob
   with `SenderInsufficientStake`: a product that overflows, a stake below the charge
   (no slash) or below the escrow (the charge is kept).
4. **A proof blob of any other sender:** `SenderInsufficientStake`.

The only user state written is the escrow transfer of each selected blob of a registered
sequencer: the charge and the slash are kernel records.

#### Soft confirmations

The preferred sequencer is read once per slot. Decoding charges and reservations use the next
block's base fee `p_0`. Escrows of what runs use the most the base fee of its block can be: for a
block with `k` blocks before it in the slot, `p_k` is the fee rule (`next_base_fee`) applied `k`
times from `p_0` to a parent that used its whole gas limit: what `k` full blocks give, saturating
at `u128::MAX` (the blob is then short of stake). Step `j` takes the fee parameters in effect at
the next block's height plus `j`. A change pending then can still be replaced by a transaction
before it applies, so each step is the greater of the scheduled rule's and the current one's,
per gas dimension. Chain-state's `max_base_fee_per_gas_after`.

**With one**, its blobs (batch namespace, then proof) share 9/10 of the 48 MiB
(45_298_476 bytes), everyone else's the rest. Each is charged and decoded as above; then by its
sequence number:

- below `next`: `SequenceNumberTooLow`; already saved or seen in this slot:
  `DuplicateSequenceNumber`;
- the run is `next, next+1, …` from this slot's blobs and the saved ones, up to its last batch and
  at most 32 blobs, batches and proofs together; `next` moves past it. If 32 blobs in a row are
  all proofs, no slot could reach the batch after them: they are dropped (`TooManyDeferred`) and
  `next` moves past them;
- the others are saved: `TooManyDeferred` if 64 are, `TooLargeToDefer` if above the stored cap.
  None of these slashes.

Each batch of the run makes a rollup block with `timestamp` the batch's and `increase =
min(requested, true − visible, 10 − the slot's increases so far)`, holding the proofs before it
and the batch, each escrowed at its block's `p_k` (`SenderInsufficientStake` discards one; its
block is made all the same). After a block with an increase, a block with `increase = 0` and that
batch's timestamp holds
the blobs deferred under the slots it made visible, in slot then stored order, followed, if it
reached the true slot, by this slot's blobs of the others (selected as in based sequencing). It is
omitted if empty. If the slot's increase is 0 and `visible + DEFERRED_SLOTS_COUNT ≤ true`, one
block with `increase = 1` runs the next slot's deferred blobs (the forced catch-up).

**Deferral.** The others' blobs that do not run in their slot are deferred under it. In this
order: they must fit the non-preferred bytes (`OutOfCapacity`), be at most 1 MiB − 4 KiB
(`TooLargeToDefer`) and, for a registered sender, be among the slot's first 128 and the sender's
first 16 (`TooManyDeferred`), all before any charge. A registered sender's empty batch is charged
its decoding and discarded (`EmptyBatch`). Emergency registrations take none of the 128 places.
A registered sender is charged the decoding, then `checks · MAX_SEQUENCER_EXEC_GAS_PER_TX · price
· 2` is reserved from its stake in the registry's `escrow` map, under
`DerivedHolder = SHA-256(blob id ‖ index u32 LE ‖ true slot u64 LE)`. No user state changes. An
emergency registration (same limits as above) reserves nothing.

**Release.** What is needed is one check at the release block's `p_k`. If the reservation is
short of it, the rest is taken from the sender's stake, if the sender is still active and has it.
The reservation, or what is needed if more, moves to the bank's module account as the blob's
escrow; else the reservation is refunded to the sender's rollup address and the blob is dropped
(`InsufficientReservedGas`). A released blob of a sequencer slashed or gone since still runs if
its reservation covers the check; its escrow is returned as any unregistered sender's. Size is
not checked again.

**Limit of forced registration.** Nothing is charged for an emergency registration, so junk
blobs of at most 1_000 bytes from fresh DA addresses can take a slot's 5 places for free (as
upstream).

**Limit of forced inclusion.** A blob above `MAX_STORED_BLOB_BYTES` (1 MiB − 4 KiB) can't be
deferred, and that is below `MAX_FULLY_BAKED_TX_SIZE`: a transaction of about that size or more
can be forced into the chain only if its blob runs in the slot it arrives in.

**Without a preferred sequencer (recovery).** The saved preferred blobs are deleted. While `true
− visible ≥ 2`, the slot's blobs are deferred and one block advances by 2, running those two
slots' deferred blobs. Then the slot is based: one block with `increase = true − visible`.

### EVM module (Phase 7 S3)

`selendra-evm`, discriminant 15, name `evm`. `Evm<S, C: ChainInfo<S>>` holds `governance` (1),
`fee_params` (5) and the chain info `C` (in tests `TestChainInfo`, 230), in that order. S3 is the
skeleton: state, genesis, the admin's calls and the block hooks. Execution came after it: `Execute`
(tag `1`, S4a) and `Rlp` (tag `0`, S5, write-only: it serializes and never decodes, see "EVM `Rlp`
call and block leaves"). The items below are User state and provable; the block records are the
accessory items 10 to 16 (S9, "Accessory items").

| Item | Name | Key → value |
|---|---|---|
| 0 | `chain_id` | `u64`: genesis sets it, never changes (D14) |
| 1 | `forks` | `Scheduled<EvmFork>`: the fork in effect, and at most one pending |
| 2 | `config` | `EvmConfig` |
| 3 | `creators` | `EthereumAddress` → `()` (an empty value; present means listed) |
| 4 | `accounts` | `EthereumAddress` → `EvmAccount` (contracts only; D4) |
| 5 | `storage` | `StorageKey` → `Word` (no zero value is stored) |
| 6 | `code` | `EvmHash` (the keccak-256 of the code) → `Code` |
| 7 | `block_hashes` | `u64` block number → `EvmHash`: the last 256 sealed blocks |
| 8 | `head` | `EvmHeader`: the last block's header |
| 9 | `block_env` | `EvmBlockEnv`: what the current block executes against |

State keys display and parse as `{address}/{slot}` for a `StorageKey` (`0x` and 40 hex digits, `/`,
`0x` and 64 lowercase digits).

**Types** (all consensus types with a borsh round-trip proptest; JSON rejects unknown fields,
hashes and words are `0x` and lowercase hex, addresses are written in EIP-55 and read in EIP-55
or all lowercase):

| Type | borsh | JSON |
|---|---|---|
| `EvmAccount` | `nonce` `u64` LE, `code_hash` 32 bytes | `{"nonce", "code_hash"}`. No balance (the bank's, D5). `code_hash` is `KECCAK_EMPTY` (`0xc5d246…a470`) for a contract with no code; then there is no `code` entry |
| `EvmConfig` | `coinbase` 20 bytes, `max_code_size` `u32` LE, `creation_policy` 1 byte, `precompiles` `u32` LE (S8) | `{"coinbase", "max_code_size", "creation_policy", "precompiles"}` |
| `CreationPolicy` | one byte: `0` `Everyone`, `1` `Allowlist` | `"everyone"`, `"allowlist"`; the map form `{"everyone":null}` is refused |
| `EvmBlockEnv` | `number` `u64`, `timestamp` `u64`, `coinbase` 20 bytes, `base_fee` `u64`, `gas_limit` `u64`, `tx_gas_cap` `u64`, `prevrandao` 32 bytes, `fork` 1 byte, `max_code_size` `u32`, `creation_policy` 1 byte, `precompiles` `u32` (S8), `parent_hash` 32 bytes (all integers LE) | the fields by name (`creation_policy` as `"everyone"` or `"allowlist"`, `precompiles` as an array of names) |
| `EvmHeader` | `parent_hash` 32, `coinbase` 20, `state_root` 32, `transactions_root` 32, `receipts_root` 32, `logs_bloom` 256, then `number`, `gas_limit`, `gas_used`, `timestamp` `u64` LE, `prevrandao` 32, `base_fee` `u64` LE | the fields by name; `logs_bloom` is `0x` and 512 lowercase digits |

`EvmHeader::hash` is the keccak-256 of the Ethereum RLP of the full Prague header, built with
`alloy_consensus::Header`; the fixed fields are not stored: ommers hash = the hash of the empty
list, difficulty 0, extra data empty, nonce 0, withdrawals root = the empty trie root
(`0x56e81f…b421`), blob gas used 0, excess blob gas 0, parent beacon block root zero, requests
hash = `sha256("")` (`0xe3b0c4…b855`). Osaka adds no header field. A known-answer test assembles
the RLP by hand and checks the hash. `EvmBlockEnv` is a snapshot the begin hook takes, so a block
never sees two values of anything: admin changes apply from the next block, including the creation
policy (`creation_policy`; S4's deploy check reads it from the environment). The one exception is
the creators list: a map cannot be snapshotted in O(1), so `UpdateCreators` applies immediately,
to the transactions after it in the same block. A header's `state_root` is zero until sealed: a
zero root means "not sealed yet" (a real user root is a hash, never zero).

**Calls** (`CallMessage`, JSON externally tagged by the variant's `snake_case` name). Every call is
the governance admin's only (`ensure_admin`, checked first), and every check comes before the
first write. Changes apply from the next block, except `UpdateCreators`, which applies immediately.

| Tag | Variant | Checks | Effect |
|---|---|---|---|
| 0 | `Rlp(RlpTransaction)` | write-only: borsh is the tag and the signed bytes (`Vec<u8>`), JSON `{"rlp":"0x…"}`; it never decodes (only the RLP authenticator makes it) | |
| 1 | `Execute { to, value, data, gas_limit, access_list }` | see "`Execute` (S4a)" below | runs the transaction in revm and commits its effects |
| 2 | `ScheduleFork { fork, activate_at }` | `fork` newer than the fork in effect now (`fork_not_newer`); `activate_at` at least `MIN_FORK_LEAD` = 3,600 heights ahead (`too_early`) | replaces the pending fork |
| 3 | `CancelFork` | a fork is pending (`no_pending_fork`) | removes it |
| 4 | `SetCreationPolicy { policy }` | | from the next block (snapshotted in `block_env`); `Everyone` keeps the `creators` entries (a map cannot be cleared in O(1)); `Allowlist` reinstates them |
| 5 | `UpdateCreators { add, remove }`, each at most 32 addresses | no address in both lists (`creator_in_both_lists`) | idempotent set and delete; applies immediately (the one exception to the next-block rule) |
| 6 | `SetMaxCodeSize { bytes }` | in 24,576..=131,072 (`max_code_size_out_of_range`) | |
| 7 | `SetCoinbase { coinbase }` | | |
| 8 | `SetPrecompile { precompile, enabled }` (S8) | | sets or clears the precompile's bit in `config.precompiles`; from the next block (snapshotted in `block_env`); setting the value it has is accepted and emits the event |

**Events**: `ForkScheduled { fork, activate_at, replaced }` (`replaced`: the `Activation` of the
pending fork it replaced, or `null`), `ForkCancelled { fork, activate_at }`,
`CreationPolicySet { policy }`, `CreatorsUpdated { added, removed }` (the call's lists),
`MaxCodeSizeSet { bytes }`, `CoinbaseSet { coinbase }`, `Executed { sender, to, created, status, gas_used }` (tag 6; `to` and `created` are `null` for none, never missing), `PrecompileSet { precompile, enabled }` (tag 7, S8, appended after `Executed`: the existing tags are unchanged). Hooks emit none.

**Errors**: `{"error_code": "not_admin" | "governance" | "fork_not_newer" | "no_pending_fork" |
"max_code_size_out_of_range" | "creator_in_both_lists" | "chain_id_unset" | "forks_unset" |
"config_unset" | "head_unset" | "block_env_unset" | "state" | "too_early" | "no_height_left", …}`.
A value genesis sets that is missing is a typed `…_unset` error from the reads, never a panic.
S4a adds `sender_not_evm`, `block_env_stale`, `create_needs_nonce`, `create_needs_own_key`, `gas_price_too_high`,
`creator_not_allowed`, `invalid_transaction`, `inconsistent`, `balance_too_large`, `invalid_code`,
`bank` and `gas_overflow`. S4b adds `missing_tx_hash` and `block_gas_exceeded` (`gas_limit`,
`remaining`). S6 adds `max_fee_per_gas_below_base_fee` (`max_fee_per_gas`, a decimal string, and
`base_fee`). S11 adds `gas_limit_above_tx_cap` (`gas_limit`, `cap`).

**`Execute` (Phase 7 S4a)**. `to` is an `Option<EthereumAddress>` (`null` creates a contract; the
field is required in JSON), `value` a `u128` amount, `data` a `CallData`, `gas_limit` a `u64`
and `access_list` a `SafeVec<AccessListItem, 256>`.

| Type | Borsh | JSON |
|---|---|---|
| `CallData` | a `u32` LE length, then the bytes (at most 262,144 = 2 × the code size limit's maximum) | a `0x` string of lowercase hex; the length is checked before it is decoded |
| `AccessListItem` | `address` (20 bytes), then `storage_keys` (a `u32` LE count of at most 256, then 32 bytes each) | `{"address", "storage_keys"}`, no other field |
| `ExecutionStatus` | one byte: `0` success, `1` revert, `2` halt | `"success"`, `"revert"`, `"halt"` only |

Gas: revm counts Ethereum gas and the call charges `gas_used × EVM_GAS_RATIO[d]` in every
dimension (checked `u64`), before any state write. The gas limit is the least of the call's,
the block's (`gas_limit` of `block_env`), `tx_gas_cap` (at most 2^24, EIP-7825, and what the
transaction gas limit allows; an `Rlp` call that signs more does not run, S11) and what the meter can pay for, less what the `Executed` event and
the transaction's pending entries cost (S4b: see "EVM block"), and the block's remaining gas. A revert or a halt is `Ok` with the status in the event. What a failure charges (EVM
gas, times the ratio per dimension):

- nothing: `sender_not_evm`, `missing_tx_hash`, `block_env_stale`, `create_needs_nonce`,
  `create_needs_own_key` (all before the effective limit is known), `block_gas_exceeded`
  (S4b, P7-41: earlier transactions filled the block, so the sender does not pay; the work
  before it is a few uncharged reads and a length over input already paid for), and a failed
  state access (out of gas, corrupt bytes: the phase is poisoned, nothing is left to charge to);
- `min(21,000, effective limit)`, the validation failures: `gas_price_too_high`,
  `max_fee_per_gas_below_base_fee` (S6, `Rlp` only), `gas_limit_above_tx_cap` (S11, `Rlp` only),
  `creator_not_allowed` found before running (the sender is not a creator), and
  `invalid_transaction` from revm's validation (`Transaction` or `Header` errors);
- the whole effective limit: a failure revm raises while running (`invalid_transaction` from a
  precompile provider's `Err`: none of revm's precompiles returns a `Fatal` error and Selendra's
  provider never returns `Err` (S8); kept as defence), and code missing for a stored hash (a `state` error, corrupt state);
- the full `gas_used`, nothing committed: failures after the charge, `creator_not_allowed` found
  after running (a nested `CREATE`), `gas_overflow`, `inconsistent`, `balance_too_large`,
  `invalid_code` and `bank`.

revm's fee handling is off: the sender pays the gas through the meter, never through a balance.
The sender's nonce is the transaction's own (D4; revm's nonce check is off, uniqueness checked
it, and a caller's own record keeps its stored nonce): a creation needs a nonce
(`create_needs_nonce`) **and must be signed by the address's own Ethereum key**, the context's
credential being the secp256k1 key whose address is the sender (`create_needs_own_key`: other
credentials can act as the same `Vm(a)` through the accounts module, and the nonce follows the
credential); its address is `keccak(rlp(sender, nonce))`. A call has no such rule.
`Executed.gas_used` is EVM gas (the charge is `gas_used × EVM_GAS_RATIO[d]`).
A self-destructed account (EIP-6780: created in the same transaction) ends with a zero balance:
what it held, value received after the self-destruct included, is burned.
Balances are the bank's `Vm` holders (D5), applied as one `apply_balance_changes` call; bank
errors `duplicate_holder` and `changes_mint` mean the EVM's result did not add up.

**Genesis** (`EvmGenesisConfig`, strict JSON, not a consensus type: genesis writes what it
describes). Everything is validated in memory before the first write (upstream wrote the admin
first, U17); then the values block 0's header needs are read and the `chain_id` is compared with
the chain info's (Phase 8, D9: `chain_id_mismatch`; an unavailable one is a genesis
error); then the writes, in a fixed order: `chain_id`, `forks`, `config`, `creators` (address
order), the accounts in address order (`accounts`, `code` once per distinct hash, `storage` in
slot order), `head`. Rules (each error names the rule and the entry):

- `chain_id` in `1..=4,503,599,627,370,476` (`MAX_CHAIN_ID`, MetaMask's largest chain ID; the
  value is inferred, not cited). The networks use 1961, devnets included (plan §8: the replay
  overlap with the old Selendra mainnet is accepted); it is still a genesis value.
- `fork`: any supported fork (the networks use `prague`).
- `coinbase`: the network's choice; value sent to the zero address is stuck (D13).
- `max_code_size` in `24,576..=131,072` (EIP-170 up to `Code`'s cap); the init code limit is twice
  it (EIP-3860), derived.
- `creation_policy` and `creators` (at most 1,024, no duplicates, allowed with either policy).
  Devnets use `everyone`; the testnet starts with `allowlist` until Phase 12.
- `precompiles` (S8, required; `[]` for none): the Selendra precompiles switched on from the first
  block, a JSON array of names in increasing tag order (`["bank_balance"]`; see "Precompiles
  (Phase 7 S8)"). The devnet and the testnet enable `bank_balance`.
- `accounts`, the predeployed contracts, at most 1,024, with at most 65,536 storage slots in all.
  Each `{address, nonce, code, storage}`: the code hash is computed (upstream took it from the
  config, U18); `code` is required (not empty, no `0xEF` prefix, at most `max_code_size`);
  `nonce` below `u64::MAX` (EIP-2681); `storage` is a JSON object slot → value (both `Word`),
  refused with a duplicate key (the decoder checks it; serde's maps keep the last silently) or a
  zero value (zero means absent); no duplicate address; no address whose first 17 bytes are zero
  (`0x…000000`–`0x…ffffff`: Ethereum's precompiles, `0x0000`–`0xffff` (EIP-1352), and Selendra's,
  `0x01_0000`–`0xff_ffff`, present and future; S3's rule was 18 bytes, which did not cover S8's
  precompile at `0x…010000`). No balance
  field: SEL comes from the bank's genesis.
- Genesis runs after its dependencies', and reads Kernel state through the genesis accessor
  (`GenesisState` reads and writes Kernel state): the chain info's time, base fee and chain ID and
  the fee
  parameters' block gas limit at height 0.

Block 0's header: number 0, parent hash zero, state root zero (the begin hook of block 1 fills
it), empty-trie roots, zero bloom, gas used 0, timestamp and base fee from the chain info, gas
limit from `fee_params`, the coinbase of the config, `prevrandao` zero.

**Hooks** (unmetered, O(1), none panics). `EVM_GAS_RATIO = [1, 1]` (a placeholder until Phase 12;
at least one entry must be non-zero, checked at compile time), `evm_base_fee(price, ratio)` =
`Σ price[d] × ratio[d]` in checked `u128` arithmetic, returning `Option<u64>` (`None` above
`u64::MAX`; `u64::MAX` itself is `Some`; genesis refuses a `None`), and
`evm_gas_limit(limit, ratio)` = `min ⌊limit[d] / ratio[d]⌋` over the dimensions with a non-zero
ratio (`0` if none).

- *Begin hook* at height `h` (the EVM block number is the rollup height). 1. **Seal the
  parent**: if `head` exists, `head.number + 1 == h` and its `state_root` is zero (not sealed yet), set its `state_root` to the user root of
  the visible root, write `head`, write `block_hashes[head.number] = head.hash()`, and delete
  `block_hashes[head.number − 256]` when `head.number ≥ 256` (so exactly the entries
  `h−256 … h−1` exist); otherwise (corrupt state, or a repeated begin at the same height) seal nothing, so a sealed
  header's hash never changes (the environment's `parent_hash` is still `head`'s hash when
  `head.number + 1 == h`). The runner passes the root after the previous block, so header
  `h−1`'s state root is the state after block `h−1`; in the rollup (Phase 8, D4) the visible
  root is the pre-state root of the block's visible slot, so the root repeats across a slot's
  blocks and lags as far as the visible slot lags the true slot: about one slot normally, at
  worst the deferral window (`DEFERRED_SLOTS_COUNT` slots) before the forced catch-up. 2. **Block environment**, written
  every block: `number = h`; `parent_hash` the hash just written (zero if nothing was sealed);
  `timestamp = max(chain info time, head.timestamp)` (never backwards; unavailable: the head's);
  `base_fee` from the chain info through the ratio (unavailable: the head's); `gas_limit` from
  `fee_params` at `h` through the ratio (unavailable: **0**, so no EVM transaction fits: a corrupt
  input stops the EVM, not the chain); `gas_limit` is also **0** when the chain info's base fee
  or time, `config` or `forks` is unavailable, or the EVM base fee does not fit a `u64` (the other
  fields keep their fallbacks, so a zero gas limit marks a fallback environment; S6 must validate
  and charge against the native per-dimension price, D1-B, not only `block_env.base_fee`);
  `coinbase`, `max_code_size`, `creation_policy`, `precompiles` from `config` and `fork` from
  `forks` at `h` (either missing: the genesis defaults zero, 24,576, `Everyone`, no precompile and Prague); `prevrandao` the visible user root (the sequencer can predict it: not random, D13). A
  missing `head` makes the parent values 0.
- *End hook* at `h`: reads `block_env`; if it is missing or not block `h`'s, writes nothing;
  otherwise writes `head` as block `h`'s header (state root zero until the next begin hook; the
  transactions and receipts roots, bloom and gas used come from the block's pending set in the
  per-block cache, S4b: see "EVM block"; an empty block has the empty trie root twice, a zero
  bloom and gas used 0).

**`ChainInfo<S>`** (`selendra-modules-api`): `chain_id<A: StateReader<Kernel>>(&self, state: &mut
A) -> Option<u64>` (the chain's ID, which the EVM's genesis compares its own with),
`base_fee_per_gas<A: StateReader<Kernel>>(&self, state:
&mut A) -> Option<Price>` and `block_timestamp<A: StateReader<Kernel>>(&self, state: &mut A) ->
Option<u64>`, with supertraits
`ModuleInfo<Spec = S> + Clone + Default`. `selendra_chain_state::ChainStateModule`
implements it, with a
non-decreasing block time in seconds that stays within a bounded drift of real time (the EVM never
lets `TIMESTAMP` go backwards, so one far-future value pins it until real time catches up;
chain-state caps a claim at the current DA slot's time and floors the time at the visible slot's).
The kernel (`begin_rollup_block`) sets the values before any runtime begin hook. The implementer
is listed before the EVM (the runtime derive runs geneses and hooks in field order, and the layout
check refuses a holder listed before its dependency, `DependencyAfterHolder`), which matters for
genesis order and for a test implementer. The reads run from unmetered hooks: each is O(1) and must not panic. Kernel
state only, so it works from hooks and transactions. `selendra_evm::test_utils::TestChainInfo` (feature `test-utils`, discriminant
230, name `test_chain_info`) implements it over three Kernel items (`0` `base_fee`, `1`
`timestamp`, `2` `chain_id`), with genesis `{base_fee, timestamp, chain_id}` and the test-only calls `0` `Set { base_fee:
Option, timestamp: Option }` (each `null` leaves the value) and `1` `Clear` (deletes both: the
reads return `None`).

### EVM block: transactions and receipts (Phase 7 S4b)

Every `Execute` that runs (status success, revert or halt) is one transaction of the EVM block,
with a receipt and its logs. The header's `transactions_root`, `receipts_root`, `logs_bloom` and
`gas_used` are filled by the end hook. A validation failure (any `Err` of the call) is not in the
block. Not in S4b: accessory blocks, receipts and indexes (S9), fees (S6).

**The type byte** `SELENDRA_TX_TYPE = 0x53` (ASCII `S`). EIP-2718 types are `0x00..=0x7f`;
Ethereum uses `0x00` to `0x04` and grows upward, the known L2 types are `0x64`–`0x6a`
(Arbitrum), `0x71` (zkSync) and `0x7b`–`0x7e` (Celo, OP, Scroll deposits). `0x53` is fixed by the
first public network.

**The transaction leaf** (an unsigned EIP-2718 transaction):

`0x53 || rlp([chain_id, rollup_tx_hash, from, uniqueness_kind, uniqueness_value, gas_price,
gas_limit, to, value, input, access_list])`

- Integers are canonical RLP (big-endian, no leading zeros, zero is `0x80`): `chain_id`,
  `uniqueness_kind` (`0` nonce, `1` generation, `2` window: a generation-based `Execute` never
  looks like a nonce to Ethereum tooling), `uniqueness_value`, `gas_price` (the base
  fee; `GASPRICE` also holds the tip), `gas_limit` (the **effective** limit revm ran with) and `value` (wei = the SEL amount, D5). A
  context with no uniqueness data (built by hand) is kind `0`, value `0`.
- `rollup_tx_hash` is a 32-byte string: `AuthorizationData::tx_hash()`, the hash of the envelope as
  received, carried by `Context::tx_hash`. It makes every Ethereum hash unique. `from` is a
  20-byte string. `to` is a 20-byte string, or the empty string `0x80` for a creation. `input`
  is a byte string. `access_list` is EIP-2930's `[[address, [key, …]], …]` with 32-byte keys.
- `SelendraTransaction::encode_2718`, `encoded_len` and `hash` (keccak-256 of the leaf: the
  Ethereum transaction hash). There is no decoder yet (S9).

**The receipt leaf**: `0x53 || rlp([status, cumulative_gas_used, logs_bloom, logs])`, exactly
alloy's `ReceiptWithBloom<Receipt<Log>>` RLP behind the type byte. `status` is `1` for a success
and `0` for a revert or a halt. `cumulative_gas_used` is the block's running total of Ethereum gas
(`tx_gas_used()`, D1-B) including this transaction. `logs_bloom` is this receipt's own bloom.
`logs` are `[address, [topics], data]` in execution order; a reverted frame's logs are dropped, a
reverted or halted transaction has none.

**The header**: `transactions_root` and `receipts_root` are `ordered_trie_root_encoded` over the
leaves in order (the empty trie root if none), `logs_bloom` is the OR of the receipts' blooms and
`gas_used` the last cumulative gas, so `gas_used ≤ gas_limit`. They are in the header hash, so in
`BLOCKHASH`.

**Block gas (M3)**: a transaction whose effective gas limit exceeds the block's remaining EVM gas
(`gas_limit − cumulative`) is refused with `block_gas_exceeded {gas_limit, remaining}`, a
refusal that charges nothing (P7-41: it is not the sender's doing; the transaction is not in the
block, and the next block accepts it). The sequencer should leave such a transaction out (Phase
11). It is not capped: a capped transaction could run out of gas because the block
was full.

**The pending set** is in the per-block cache, never in state (not hashed, not proven, not in
the witness). Keys are `[15, 255]` (the module's id and item `255`, which no state item uses)
and:

| Key bytes after the prefix | Value | `CacheSize` |
|---|---|---|
| `[0]` | `PendingBlock { number: u64, count: u64, gas_used: u64, logs: u64, bloom: [u8; 256] }` | 288 |
| `[1] ++ index (u64 BE)` | `PendingTxEntry { tx_len: u64, receipt_len: u64 }` | 16 |
| `[2] ++ index (u64 BE) ++ chunk (u32 BE)` | `Vec<u8>` | `8 + len` |

A transaction's two leaves are stored as `tx_leaf ++ receipt_leaf`, cut in order into
`⌈L / CHUNK_BYTES⌉` chunks of `CHUNK_BYTES = 2^19` bytes but the last (one receipt can hold more
than 1 MiB of log data, above the size one cache put accepts). A `PendingBlock` whose `number` is
not the current height is empty. A transaction's puts are journaled with it, so a failed call or a
dropped transaction leaves no entry. The end hook reads them (`count` of them), joins the chunks,
splits at `tx_len`, and leaves out a transaction whose entry or chunk is missing or whose lengths
do not add up (unreachable). It writes nothing to the cache. Its work is bounded by the gas the
transactions paid: `count ≤ gas_limit / 21,000` (each transaction used at least 21,000 gas and the
cumulative is capped), and every byte it reads was put by a charged put (U7).

**The pending charge** is the cache's own: `put(k, s) = cache_put + cache_put_per_byte × (k + s)`
for a key of `k` bytes and a value of `s`. For leaves of total length `L` and `n = ⌈L /
CHUNK_BYTES⌉`: `pending_cost(L) = put(3, 288) + put(11, 16) + Σ chunks put(15, 8 + len) = (2 +
n)·cache_put + cache_put_per_byte·(318 + 23·n + L)` (checked; an overflow is the most gas;
`318 = 3 + 288 + 11 + 16`). The end hook's own work (about three copies and one keccak per leaf
byte) is prepaid only by `cache_put_per_byte`, which the real schedule sets at `[1, 1]` against
`hash_per_byte` `[10, 10]` (recorded for the Phase 12 calibration: P7-42).

**The reserve.** Before the run, with `g` the effective gas limit: `L_max(g) = T + 280 +
⌊g / 8⌋`, where `T` is the transaction leaf's length with `gas_limit = u64::MAX` and `280` is
`RECEIPT_BASE_BYTES` (type 1, list header ≤ 5, status 1, cumulative ≤ 9, bloom 259, logs list
header ≤ 5). *Lemma:* a log's RLP is at most `41 + 33·topics + data` bytes (list header ≤ 9,
address 21, topics header ≤ 2, data header ≤ 9) and `LOG` costs `375 + 375·topics + 8·data`;
`41 ≤ 375/8` and `33 ≤ 375/8`, so the logs' RLP is at most the gas spent on `LOG`s over 8, at
most `g / 8` (spent gas ≤ the gas limit; refunds make the gas used smaller, so the limit is
used). The reserve is `R(g) = executed_event_reserve + pending_cost(L_max(g))`. The effective gas
limit is the largest `g` in `[0, first]` with `g ≤ affordable(R(g))`, where `first =
min(gas_limit, block, tx cap, affordable(R(0)))` (a binary search of at most 64 steps,
`largest_fitting`: `R` grows with `g`, so the predicate is monotone and `g = 0` always fits; a
single second pass at `R(first)` could collapse to 0 when the reserve is dear: P7-36), so the
meter can pay `gas_used × ratio + pending_cost(L) +
event` after the run. An `Execute` pays this overhead on top of its EVM gas (native semantics); an
`Rlp` call absorbs it into its intrinsic gas and its logs' storage, and pays only what exceeds
them on top (S6, below). S8: the bank-balance precompile emits no log, so the lemma (the logs'
RLP is at most the `LOG` gas over 8) is unaffected; a later precompile that emits logs must keep
it.

### Precompiles (Phase 7 S8)

The EVM's precompile provider is Ethereum's set of the block's fork plus Selendra's own, each
Selendra one behind a switch.

**Ethereum's set** (revm 43's `EthPrecompiles`, no revm feature, the pure-Rust backends; gas
unchanged, M6): Prague `0x01` `ecrecover`, `0x02` SHA-256, `0x03` RIPEMD-160, `0x04` identity,
`0x05` modexp (EIP-2565), `0x06`-`0x08` BN254 add, mul, pairing, `0x09` Blake2f, `0x0a` KZG point
evaluation, `0x0b`-`0x11` BLS12-381 (EIP-2537: G1 add, G1 MSM, G2 add, G2 MSM, pairing, map to
G1, map to G2; the old scalar-multiplication precompiles are an MSM of one pair). Osaka adds
`0x100` P256VERIFY (EIP-7951, 6,900 gas; an invalid signature returns no output, succeeds and
costs the same) and changes modexp (EIP-7883's pricing, minimum 500; EIP-7823: each length at most
1,024 bytes, else a halt). Backends: k256 (`0x01`), sha2 (`0x02`, and KZG's hash) and p256
(`0x100`) are crates SP1 patches (Phase 9); ark-bn254, ark-bls12-381 (BLS and KZG),
aurora-engine-modexp, ripemd and revm's blake2 are not accelerated: their proving cost is unknown
and Phase 12 measures it (SP1 cycles per gas per precompile, then reprices or changes backends).
Until then the block gas limit stays at devnet values.

**Bank balance** (`SelendraPrecompile::BankBalance`, tag 0, address
`0x0000000000000000000000000000000000010000`, M1): read only.

| | |
|---|---|
| Input | exactly 52 bytes: `account` (20 bytes) ‖ `token_id` (32 bytes); any other length is a halt |
| Output | the account's bank balance in the token, a 32-byte big-endian word (zero for none) |
| Gas | a fixed `BANK_BALANCE_GAS` = 2,100 (M3: the cold `SLOAD`; the read is uncharged, so the EVM gas prices it); a `STATICCALL` to it costs 100 (warm address) + 2,100 |
| Halts | `gas_limit` < 2,100 (out of gas, nothing read); length ≠ 52; `token_id` = SEL (M2). A halt spends all the call's gas and returns no bytes, as for Ethereum's precompiles; the contract carries on with the call's failure flag |
| Database error | a failed state read sets revm's context error (`ContextError::Db`): the transaction fails as any failed read does (`RunError::Database`), it is never a halt (M5) |

SEL is refused because SEL balances move in revm's journal during a transaction and reach the bank
only at the commit (D5): a bank read of SEL would disagree with `BALANCE`. Non-SEL balances cannot
change during a run (no write path from the EVM, D11), so the bank's value is exact, except that
for a fee token other than SEL the fee enforcer reserves the maximum fee before the run and
refunds at settlement, so the payer's balance reads net of the reserved fee (deterministic, P7-60). The read is
one key, through the transaction's own accessor, after the gas, length and token checks. No logs,
no writes. Value sent to its address stays in `Vm(0x…010000)`, an account like any other.

**Warm precompile accounts (P7-59).** An enabled precompile's address (Selendra's and Ethereum's)
is warm (EIP-2929), so the first call to it in a transaction loads its account through
`EvmDb::basic` (two uncharged reads: the SEL balance and the EVM account record) for 100 gas, not
2,600. Bounded: once per address per transaction (revm caches the account), about 20 addresses.
Phase 12 prices it.

The provider's `run` never returns `Err` (that is `EVMError::Custom`, which aborts the whole
transaction); revm 43's precompiles produce no `PrecompileError::Fatal`.

**The switch.** `PrecompileSet` (the `precompiles` of `EvmConfig`, `EvmBlockEnv` and the genesis)
is a bit set: bit `i` is the `SelendraPrecompile` with tag `i` (every tag below 32; a new
precompile is a new bit, with no change of layout). borsh: a `u32`, little-endian (`[0,0,0,0]`
none, `[1,0,0,0]` `bank_balance`); **a set bit that names no precompile is a decode error**, so
each set has one encoding. JSON: an array of names in increasing tag order (`[]`,
`["bank_balance"]`); an unknown name, a duplicate, an element that is not a string and any other
order are refused. `SelendraPrecompile` borsh: its tag, one byte; JSON: the snake_case name, a
string only (the map form is refused). A disabled precompile is not a precompile: not warm, and a
call reaches an ordinary, empty account. The provider is built from the block environment's
snapshot, so `SetPrecompile` (call tag 8, the governance admin's) applies from the next block.
Every builder of an EVM over the state (Phase 13's RPC `eth_call` and `eth_estimateGas`) must build
the same provider.

### EVM `Rlp` call and block leaves (Phase 7 S5)

`RlpTransaction` (type, chain ID, nonce, gas limit, fees, `to`, value, data, access list, Ethereum
hash, signed bytes) is made only by the RLP authenticator. The call is **write-only** (M7): it
serializes (borsh: the signed bytes; JSON: their hex) and never decodes. It has no wire form and
only the authenticator builds it, so a native or an EIP-712 transaction cannot carry it. The call
requires `context.uniqueness() == Nonce(tx.nonce)` (else `EvmError::Inconsistent`), runs like
`Execute` (revm gets the transaction's own chain ID, the state's in the config, so a mismatch is
a validation failure), and its reserve bound uses the signed bytes' length. In the EVM block the
transaction leaf is the signed bytes themselves (an `Execute`'s is the `0x53` leaf), and the
receipt leaf has the transaction's type byte (none for a legacy transaction).

**The transaction cap (S11).** A signed gas limit above the block's per-transaction cap
`tx_gas_cap = min(max_tx_gas / ratio, 2^24)` is `EvmError::GasLimitAboveTxCap {gas_limit, cap}`, a
validation failure (the charge is `max(min(effective, 21,000) × ratio, the gas already used)`, the
top-up of S6): the call does not run and is not in the EVM
block. It is checked before the block's remaining gas, and in the call, not in the authenticator,
which reads no state (the cap comes from governance-scheduled fee parameters). The authenticator
already refuses above 2^24, so it applies only when `max_tx_gas` is below `2^24 × ratio`. In a
fallback environment the cap is `0`: every `Rlp` call is refused and no EVM gas is added (the
sender has still paid the authentication gas of R2 to R5, and the nonce is used once Phase 8 marks
the attempt). An `Execute`
above the cap is not refused: it runs with the cap.

Deviations from Ethereum, the same as `Execute`'s: the data is at most `MAX_CALL_DATA_BYTES`
(256 KiB), the access list at most `MAX_ACCESS_LIST_ADDRESSES` addresses of at most
`MAX_ACCESS_LIST_KEYS` keys each, the gas limit at most `MAX_EVM_TX_GAS`, the value at most
`u128::MAX` and the nonce at most `u64::MAX - 1`. A transaction beyond them is refused at R3.

### Fees for EVM transactions (Phase 7 S6)

**The conversions** (`selendra_evm::fees`, pure, no panic, no float): with `base` the EVM base
fee per gas (`evm_base_fee`, a `u64`):
- `priority_fee_bips(base, max_fee_per_gas, max_priority_fee_per_gas)`: `0` if `base == 0` (a zero
  price charges nothing: the tip is lost, which favours the payer) or `max_fee_per_gas < base`;
  else `t = min(max_priority_fee_per_gas, max_fee_per_gas − base)` and `⌊t × 10,000 / base⌋`,
  at most `u64::MAX` (if `t × 10,000` overflows a `u128` the result is `u64::MAX`: then
  `t × 10,000 > u128::MAX ≥ u64::MAX × base`). Rounds down: favours the payer;
- `tip_per_gas(base, bips) = ⌊base × bips / 10,000⌋` (fits: `u64 × u64 < u128`): only the per-gas
  floor of a bips tip, not what is paid;
- `effective_gas_price(base, max_fee_per_gas, max_priority_fee_per_gas) -> Option<u128>`:
  Ethereum's price, `None` if `max_fee_per_gas < base`, else `base + min(prio, max − base)` (at most
  `max_fee_per_gas`: it fits). It is `GASPRICE` and Phase 13's `effectiveGasPrice` and S9's receipts.
  **What is paid:** the payer pays at most `gas_used × effective_gas_price`; the SEL charged is the
  settlement's, whose tip is `⌊gas_value × bips / 10,000⌋` (`gas_value = gas_used × base`), at most
  `gas_used × min(prio, max − base)` and below it by less than `gas_used × base / 10,000 + 1` (the
  rounding is in the payer's favour). Known answers: base 7, max 100, priority 3 gives 4,285 bips,
  2 per gas (the floor) and an effective price of 10.

**`GASPRICE`** (`TxEnv.gas_price`, the type stays a fixed price, EIP-2930's form) is
`effective_gas_price(base, max_fee_per_gas, max_priority_fee_per_gas)` (Ethereum's, `base +
min(prio, max − base)`)
for an `Rlp` call (so it is at least `BASEFEE`, which revm checks) and, for an `Execute`, the base
fee plus the tip per gas of its transaction's `max_priority_fee_bips`, which the context carries
(Phase 8 S10). The `0x53` leaf's `gas_price` is the base fee. An `Rlp` call whose `max_fee_per_gas`
is below `base` is a validation failure, `EvmError::MaxFeePerGasBelowBaseFee` (unreachable after a
reservation: the fee enforcer refuses it first; this is defence in depth), charged
`min(effective, 21,000) × ratio` like the other validation failures.

**D1's promise for an `Rlp` call: the transaction pays its EVM gas, and its native overhead is
absorbed only into its intrinsic gas and its logs' storage.** `u(t)` is the meter's gas used so far
(everything charged to the call's meter since it was built: in Phase 8 the pre-execution gas, then
the pre-dispatch hooks), `u0` its value when the call starts, `R(g)` the reserve of S4b
(`executed_event_reserve + pending_cost(L_max(g))`), `I` revm's initial gas for the transaction
(`InitialAndFloorGas::initial_gas`, not the EIP-7623 floor), computed before the run by revm's own
validation function for the block's fork (a test pins that a gas limit of `I` passes revm's initial
gas check and `I − 1` fails it), and `L = m × (receipt_len − 280)⁺`
(`m = min(cache_put_per_byte, 8 × EVM_GAS_RATIO)`) the storage of
the logs in the receipt leaf (`0` where no receipt was built), all per dimension.
- **Success path:** after the commit, the pending puts and the event, the meter's total is topped
  up to `g_used × ratio + (u_end − (I × ratio + L))⁺` (`u_end` the gas used just before); the
  charge is that total less `u_end`, saturating at `0`. With an overhead at most `I × ratio + L` the
  transaction pays exactly `g_used × ratio`; above it, the EVM gas plus the overhead above.
  A transfer with 2,000 zero bytes (EVM gas 41,000 at the floor, `I` = 29,000, overhead about
  70,000) pays about 81,800, not about 70,000 (the earlier rule's `max(g × ratio, u_end)`: the EVM
  work above the overhead rode free); data plus a contract that burns gas pays that gas on top.
- **Lemma (why `L` may be absorbed).** `receipt_len − 280` is at most the logs' RLP, which is at
  most the `LOG` gas spent over 8 (S4b's lemma), so `L` is at most the `LOG` gas times the ratio,
  for every schedule (`m` is capped). Where `cache_put_per_byte[d] > 8 × EVM_GAS_RATIO[d]` the rest
  of the logs' storage is overhead the sender pays. Keeping it at most `8 × EVM_GAS_RATIO[d]` is a
  **Phase 12 calibration constraint** (a test pins it for the spec's schedule).
- **Every exit after the run is charged before it returns its error**, with the same formula and
  `L = 0` (a failure builds no receipt): a precompile's fatal error and missing code (`g` the
  effective limit), the creation check of step 9 and a non-poison error of the commit or the puts
  (`g` the gas used). A poisoned phase cannot be charged; its error is returned as it is. The
  validation failures before the run (`gas_limit_above_tx_cap`, `max_fee_per_gas_below_base_fee`, `gas_price_too_high`,
  `creator_not_allowed` before the run, `invalid_transaction` from revm) did no EVM work, so every
  native unit is already billed: they pay `max(min(effective, 21,000) × ratio, u_now)`.
  `block_gas_exceeded` still charges nothing. An `Execute` is unchanged (it charges before any
  write, and its overhead is on top). The `Rlp` order is safe because a refused charge poisons the
  phase, and a poisoned phase reverts every write of the call.
- **The effective gas limit** is `largest_fitting(upper, fits)` with `upper = min(gas_limit,
  block, tx cap)` and the worst-case total of limit `g`, `W(g) = g × ratio + (u0 + R(g) − I × ratio
  − m × ⌊g / 8⌋)⁺`: `fits(g)` iff `(W(g) − u0)⁺` fits the meter's remaining gas in
  each dimension and its value at the price fits the remaining funds. `fits` is monotone:
  `R(g) − m × ⌊g / 8⌋` only grows (the chunk count does), and it bounds the actual
  `pending + event − L`, so every success and failure path's total is at most `W(effective)`.
- **Lemma.** If `u0 + R(0) ≤ I × ratio` (ignoring the chunk step) the effective limit is the signed
  `gl`: the worst case is `gl × ratio`, and the meter built on the signed gas limit has exactly that
  left (its funds are `gl × max_fee_per_gas ≥ gl × base`). A plain 21,000-gas transfer's overhead is
  about 7,000 against `I` = 21,000. Otherwise the effective limit is below `gl` (the EVM runs with
  less gas than signed). Phase 12 calibrates the schedule so that `overhead ≤ intrinsic × ratio`
  holds. Data-heavy transactions at the EIP-7623 floor pay the floor plus their overhead above `I`:
  conservative, and a Phase 12 item.
- **The tip** needs no reserve: the settlement takes `⌊bips × gas_value / 10,000⌋`, capped by the
  funds left, which are at least `g × (max_fee_per_gas − base) ≥ g × tip_per_gas`.

**Who pays.** An Ethereum transaction is always paid by its sender (`fee_token` and
`fee_sponsorship` are `None`, D7: no automatic sponsorship matching). A sponsorship pays for an
`Execute` only when the transaction names it, and lists the call's target: `CallMessage::call_target`
is `CallTarget::Contract(to)` for a call to an address (an `Execute` with `to`, an `Rlp` call with a
recipient: a plain transfer included) and `CallTarget::Module(15)` for a creation or an
administration call. **`Module(15)` is any EVM work, not a limit:** it covers creations and
administration calls directly and, through a creation's init code (which can `CALL` any contract),
any contract's code (`Execute { to: None }` named with that sponsorship); a direct call to a
contract needs `Contract(to)`. To limit a sponsorship to contracts, list only `Contract(..)` targets.

**Test runner.** `TestRunner::call_with_fees_after_pre_exec` charges a pre-execution gas to the
call's meter before the pre-dispatch hook, as the STF will; `call_with_fees` is it with zero.

### EVM block records (Phase 7 S9)

Every EVM block is recorded natively in **accessory state** (node storage: never in the state
root, never in the zk guest), for the read functions Phase 13's JSON-RPC will call. The records'
decoders are total and their encodings canonical, but they are not consensus data. All are borsh
(integers little-endian, no JSON); each has a known answer and a round-trip test, and is in the
`evm_types` fuzz target.

**Accessory items** of the EVM module (prefix `(15, item)`, ids never reused; the cache item 255
and the user items 0-9 stay):

| item | field | key | value |
|---|---|---|---|
| 10 | `unsealed_block` | | `EvmBlockRecord` |
| 11 | `blocks` | block number (`u64`) | `EvmBlockRecord` |
| 12 | `block_numbers` | block hash (32 bytes) | block number (`u64`) |
| 13 | `block_range` | | `BlockRange` |
| 14 | `transactions` | `TxPosition` | `EvmTxRecord` |
| 15 | `tx_chunks` | `ChunkPosition` | `Vec<u8>` (`u32` length, then at most `CHUNK_BYTES` = 2^19 bytes) |
| 16 | `tx_positions` | transaction hash (32 bytes) | `TxPosition` |

**Keys and records**:
- `TxPosition { block: u64, index: u64 }`: 16 bytes. `ChunkPosition { block: u64, index: u64,
  chunk: u32 }`: 20 bytes. `BlockRange { first: u64, last: u64 }`: 16 bytes; the decoder refuses
  `first > last`.
- `EvmBlockRecord { header: EvmHeader, tx_count: u64 }`: the header's own encoding, then the
  count. Its hash is `header.hash()`, not stored.
- `EvmTxRecord { hash, from, contract_address: Option<address>, gas_used: u64,
  effective_gas_price: u128, log_index_start: u64, tx_len: u64, receipt_len: u64 }`. `hash` is
  keccak-256 of the transaction leaf (for an `Rlp` call the authenticator's hash); `from` the
  signer's address for an `Rlp` call (recovered natively, M4) and the Selendra transaction's
  `from` for an `Execute`; `contract_address` is `from.create(nonce)` for a creation (`to` empty),
  whatever its status, else `None`; `gas_used` is the receipt's cumulative gas less the previous
  one's; `effective_gas_price` is `effective_gas_price(base, max_fee_per_gas,
  max_priority_fee_per_gas)` for an `Rlp` call (the base fee if the formula gives `None`) and the
  call's `GASPRICE` (base fee plus tip, not the leaf's `gas_price`) for an `Execute` (M6: the SEL the settlement charged is not
  recorded); `log_index_start` is the block-wide index of the transaction's first log; `tx_len`
  and `receipt_len` are the lengths of the two leaves.
- The chunks are the pending set's own: `tx_leaf ++ receipt_leaf` cut into pieces of at most
  `CHUNK_BYTES`, numbered from 0 (a receipt can exceed `MAX_STATE_VALUE_SIZE`).

**Who writes what** (M1-M3). The **end hook**, natively, writes each transaction's record, its
chunks and its hash index entry, then the **unsealed** block (the header, state root zero). The
**finalize hook** seals it (the header's state root is the user root of the root it is given, as
the begin hook seals `head`, so the sealed hash is `BLOCKHASH`'s, M2; the Phase 8 STF must pass it
the root the next begin hook gets), writes the block record, the hash index entry and the range,
deletes the unsealed block and prunes. Block 0 is recorded by block 1's begin hook, natively, when it seals `head`: the sealed header with `tx_count` 0, its hash index entry and the range `{0, 0}`, written from the values in hand through an Accessory writer (M12); genesis writes no record, so its gas is the same in every build. Nothing is
written inside a call. The native code reads no User or Kernel state and puts nothing in the
cache: its only state access is an Accessory writer.

**Pruning** (M7). The range is the last `BLOCK_RECORDS_KEPT` = 10,000 sealed blocks: each
finalize removes blocks from the front while `first + kept <= last`, at most
`MAX_PRUNED_PER_FINALIZE` = 16. A pruned block's record, hash entry, transactions, chunks and
transaction hash entries go; an index entry goes only if it still points at what is pruned; a
missing piece is skipped.

**Read limits** (M8-M10; the read functions are `Evm` methods over Accessory state, native only).
`logs` refuses (an error, never a truncation) a range of more than `MAX_LOG_BLOCK_RANGE` = 10,000
blocks, more than 1,000 addresses or 1,000 topics per position, more than `MAX_LOG_RESULTS` =
10,000 matching logs, and more than `MAX_LOG_RESULT_BYTES` = 32 MiB of matching logs (a log counts
`20 + 32 × topics + data` bytes: `TooManyResultBytes`). It reads as little as it can: a block whose
header bloom is all zero has no logs and is skipped for every filter (a wildcard included); a
transaction whose log count is zero (the next record's `log_index_start` equals its own; the last
transaction of a block is always read) is skipped; and a transaction's logs come from the receipt's
chunks only, starting at chunk `⌊tx_len / CHUNK_BYTES⌋`, `tx_len mod CHUNK_BYTES` bytes in.
`transaction_at` (and `transaction_by_hash` through it) returns `None` for an index at or past the
block record's `tx_count`; a finalize that replaces a block's record with one of fewer transactions
(a re-run of the height) prunes the old run's transactions past the new count.
`fee_history` is capped at `MAX_FEE_HISTORY_BLOCKS` = 1,024 blocks and 100 percentiles.

**The Selendra transaction's decoder** (`OwnedSelendraTransaction::decode`) is exact: the type
byte `0x53`, canonical RLP of the eleven fields (the uniqueness kind `0`, `1` or `2`; `from` and
the rollup hash of 20 and 32 bytes; `to` empty or 20 bytes; at most `MAX_CALL_DATA_BYTES` of
input, `MAX_ACCESS_LIST_ADDRESSES` entries of at most `MAX_ACCESS_LIST_KEYS` 32-byte keys),
nothing after the list, and the bytes must be the encoding of what they decode to:
`decode(encode(t)) == t`. A receipt leaf decodes as `[type byte] ++ ReceiptWithBloom<Receipt<Log>>`
RLP (no type byte for a legacy transaction's); the type `0x53` is unknown to alloy's envelope.

**Test runner.** With the `native` feature `TestRunner` runs the runtime's finalize hook after
genesis and after each block's end hook, with the root the next begin hook gets;
`TestRunner::query_accessory` reads accessory state.

## Checking

- `make test` (`cargo test --workspace --all-features`) — unit tests, including known-answer
  vectors and rejection tests; `make guest` runs the guest configuration's. Not a bare
  `cargo test`: building the workspace without features trips the `__if_native!` guards
  (`selendra-interface`'s self dev-dependency turns on its `native`, the other crates' `native`
  stays off) and leaves out the `arbitrary` strategies the tests use. Test one crate with
  `cargo test -p <crate>` and the features `make test`/`make guest` give it.
- `make doctest-codes` — the doctests on nightly rustdoc, which (unlike stable) checks the
  error code each `compile_fail` doctest pins, so a type-level rule (`ConsensusType`, sealed
  traits, private constructors) is proven by the error it is meant to cause.
- The derives: their compile errors by exact-message unit tests in `selendra-macros` (a
  derive's error has no error code, so no `compile_fail` doctest can pin it); what they
  generate by `selendra-modules-api`'s integration tests (`tests/derives/`: layouts, ids,
  dependencies, event names, consensus types, runtime call and event encodings, dispatch,
  genesis, hooks), in the guest configuration too; the layout check by unit tests on
  `check_layout` and `compile_fail,E0080` doctests (`DispatchCall`'s derive).
- `cd fuzz && cargo +nightly fuzz run <target>` — targets `addresses`, `authenticator`, `evm_types`, `keys`, `mock_adapters`, `modules_api_types`, `phase6_runtime_call`, `runtime_codec`, `safe_types`, `state_keys`, `state_witness`, `transactions`, `tx_decoding`
  (no panics + canonical round-trip). Add a target for every new decoder.
