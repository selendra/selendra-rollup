//! [`StfStorage`]: what the state transition function needs of a spec's storage.

#[cfg(not(feature = "native"))]
use selendra_state::Storage;

#[cfg(feature = "native")]
use selendra_state::NativeStorage;

/// The storage the state transition function runs on. With the `native` feature it is a
/// [`NativeStorage`](selendra_state::NativeStorage), whose accessory state the finalize hooks
/// read; in the zk guest it is any [`Storage`](selendra_state::Storage). Implemented for every
/// such storage.
///
/// A native replay of a witness (one given with hints) skips the finalize hooks, as the guest
/// does (P8-54): they write only Accessory state, which is outside the state root. So a replay
/// reads no native state, even though the storage must still be a `NativeStorage` to build.
#[cfg(feature = "native")]
pub trait StfStorage: NativeStorage {}

#[cfg(feature = "native")]
impl<T: NativeStorage> StfStorage for T {}

/// The storage the state transition function runs on. With the `native` feature it is a
/// `NativeStorage`, whose accessory state the finalize hooks read; in the zk guest it is any
/// [`Storage`](selendra_state::Storage). Implemented for every such storage.
#[cfg(not(feature = "native"))]
pub trait StfStorage: Storage {}

#[cfg(not(feature = "native"))]
impl<T: Storage> StfStorage for T {}
