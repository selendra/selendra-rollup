//! Slots of mixed blobs on a test genesis built from the devnet's, for the replay tests (also
//! `selendra-db`'s, over the NOMT storages).

use selendra_bank::{Bank, Coins, GAS_TOKEN_ID};
use selendra_blob_storage::PreferredBatchData;
use selendra_interface::stf::FullyBakedTx;
use selendra_mock_da::{MockAddress, MockBlob};
use selendra_modules_api::{Amount, EncodeCall, Spec};
use selendra_runtime::SelendraRuntimeGenesisConfig;
use selendra_sequencer_registry::{CallMessage as RegistryCall, SequencerRegistry};

use super::*;

/// The SEL each account a [`Workload`] signs with holds at genesis.
pub const ACCOUNT_FUNDS: u128 = 2_000 * SEL;
/// The seed byte of the first account a forced registration is signed by.
const REGISTRANT: u8 = 40;
/// The most forced registrations one [`Workload`] makes.
const REGISTRANTS: u8 = 8;

/// Adds [`ACCOUNT_FUNDS`] of SEL to every account a [`Workload`] signs with.
pub fn fund<S2: Spec<Address = Address_>>(config: &mut SelendraRuntimeGenesisConfig<S2>) {
    let accounts = [user(7).address(), eth_sender()]
        .into_iter()
        .chain((0..REGISTRANTS).map(|i| user(REGISTRANT + i).address()));
    for account in accounts {
        config
            .bank
            .gas_token_balances
            .push((account, Amount::new(ACCOUNT_FUNDS)));
    }
}

/// What a slot holds.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// The preferred sequencer's batch of a native SEL transfer.
    Transfer,
    /// The preferred sequencer's batch of an Ethereum transfer.
    EthTransfer,
    /// The preferred sequencer's batch of a transaction signed for another schema.
    BadSignature,
    /// A new sequencer's forced registration, with an empty preferred batch.
    ForcedRegister,
    /// An unregistered sender's blob that does not decode.
    Garbage,
    /// No blobs.
    Empty,
}

pub fn transfer(to: Address_, value: u128) -> Call {
    <Rt as EncodeCall<Bank<S>>>::to_decodable(selendra_bank::CallMessage::Transfer {
        to,
        coins: Coins {
            amount: Amount::new(value),
            token_id: GAS_TOKEN_ID,
        },
    })
}

/// A blob of the DA address of 32 `sender` bytes, read in full ahead, as a node reads it.
pub fn blob(id: u8, index: u8, sender: u8, data: Vec<u8>) -> MockBlob {
    let mut hash = [id; 32];
    hash[0] = index;
    let mut blob = MockBlob::new(data, MockAddress::new([sender; 32]), hash);
    blob.advance_all();
    blob
}

/// The preferred sequencer's (`da(0)`) batch number `sequence_number`, advancing the visible
/// slot up to the true one: a lag left by a slot without a batch is caught up, so a forced
/// registration runs in its own slot (P8-101).
pub fn preferred_blob(id: u8, sequence_number: u64, txs: Vec<FullyBakedTx>) -> MockBlob {
    let data = PreferredBatchData {
        sequence_number,
        visible_slots_to_advance: u8::MAX,
        timestamp: 0,
        txs,
    };
    blob(id, 0, 0, borsh::to_vec(&data).unwrap())
}

/// The blobs of one slot after another, with the nonces and sequence numbers they need.
#[derive(Default)]
pub struct Workload {
    slots: u8,
    sequence_number: u64,
    nonce: u64,
    eth_nonce: u64,
    registrations: u8,
}

impl Workload {
    pub fn blobs(&mut self, kind: Kind) -> Vec<MockBlob> {
        self.slots += 1;
        let id = self.slots;
        let recipient = user(8).address();
        let txs = match kind {
            Kind::Transfer => {
                let tx = user(7).tx_at(transfer(recipient, SEL), details(), self.nonce);
                self.nonce += 1;
                vec![tx]
            }
            Kind::EthTransfer => {
                let tx = eth_transfer_at(self.eth_nonce, [0x22; 20], SEL);
                self.eth_nonce += 1;
                vec![tx]
            }
            Kind::BadSignature => {
                vec![user(7).tx_for(transfer(recipient, SEL), details(), &[0; 32])]
            }
            Kind::ForcedRegister | Kind::Empty => Vec::new(),
            Kind::Garbage => return vec![blob(id, 1, 99, vec![0xff; 40])],
        };
        if matches!(kind, Kind::Empty) {
            return Vec::new();
        }
        let mut blobs = vec![preferred_blob(id, self.sequence_number, txs)];
        self.sequence_number += 1;
        if matches!(kind, Kind::ForcedRegister) {
            assert!(self.registrations < REGISTRANTS);
            let sender = 100 + self.registrations;
            let call =
                <Rt as EncodeCall<SequencerRegistry<S>>>::to_decodable(RegistryCall::Register {
                    da_address: MockAddress::new([sender; 32]),
                    amount: Amount::new(1_000 * SEL),
                });
            let tx = user(REGISTRANT + self.registrations).tx(call);
            self.registrations += 1;
            blobs.push(blob(id, 1, sender, borsh::to_vec(&tx).unwrap()));
        }
        blobs
    }
}
