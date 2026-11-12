//! Tests of KeptexSyncRegistry.
//!
//! Every signed payload is rebuilt off-chain here, from the specification,
//! with `sha2` and `ed25519-dalek`, so that the tests check the contract
//! against LEDGER-SYNC v1 rather than against its own helpers.

extern crate std;

use std::{format, println, string::String, vec, vec::Vec as StdVec};

use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use soroban_sdk::{
    testutils::{
        storage::{Instance as _, Persistent as _},
        Address as _, EnvTestConfig, Events as _, Ledger as _,
    },
    xdr::{self, FromXdr, ScErrorCode, ScErrorType, ToXdr},
    Address, Bytes, BytesN, Env, Event as _, IntoVal, Symbol, TryFromVal, Val,
};

use crate::{
    Error, KeptexSyncRegistry, KeptexSyncRegistryClient, Record, Stats, SyncPublished, SyncRemoved,
    ENVELOPE_BLOCK, ENVELOPE_MAX_BLOCKS, ENVELOPE_OVERHEAD, INSTANCE_TTL_EXTEND_TO,
    MAX_ENVELOPE_LEN, PUBLISH_TAG, RECORD_TTL_EXTEND_TO, REMOVE_TAG, RETURN_DELAY_SECONDS,
};

// ---------------------------------------------------------------------------
// Off-chain reference implementation of LEDGER-SYNC v1, sections 2 to 4 and
// the section 6 envelope shape.
// ---------------------------------------------------------------------------

const SCV_ADDRESS: [u8; 4] = [0, 0, 0, 0x12];
const SC_ADDRESS_TYPE_CONTRACT: [u8; 4] = [0, 0, 0, 0x01];

/// Section 3: `ScVal::Address(Contract(id))` in XDR, 40 bytes.
fn contract_scval(contract_id: &[u8; 32]) -> StdVec<u8> {
    let mut out = StdVec::with_capacity(40);
    out.extend_from_slice(&SCV_ADDRESS);
    out.extend_from_slice(&SC_ADDRESS_TYPE_CONTRACT);
    out.extend_from_slice(contract_id);
    out
}

/// Section 4, publish payload.
fn publish_payload_ref(
    contract_id: &[u8; 32],
    identity: &[u8; 32],
    seq: u64,
    envelope: &[u8],
) -> StdVec<u8> {
    let mut out = StdVec::new();
    out.extend_from_slice(b"keptex.sync.publish.v1");
    out.extend_from_slice(&contract_scval(contract_id));
    out.extend_from_slice(identity);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&Sha256::digest(envelope));
    out
}

/// Section 4, remove payload.
fn remove_payload_ref(contract_id: &[u8; 32], identity: &[u8; 32], seq: u64) -> StdVec<u8> {
    let mut out = StdVec::new();
    out.extend_from_slice(b"keptex.sync.remove.v1");
    out.extend_from_slice(&contract_scval(contract_id));
    out.extend_from_slice(identity);
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

/// Section 2: `seed = HMAC-SHA-256(key = userKey, data = "com.keptex.ledger.v1")`.
fn ledger_seed(user_key: &[u8; 64]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(user_key).expect("any key length");
    mac.update(b"com.keptex.ledger.v1");
    mac.finalize().into_bytes().into()
}

/// An opaque envelope in the section 6 shape: version byte `0x01`, then
/// `32 + 1024 * blocks` bytes of `fill` (the contract never decrypts it).
fn sealed(blocks: u32, fill: u8) -> StdVec<u8> {
    let mut out = vec![fill; (ENVELOPE_OVERHEAD + ENVELOPE_BLOCK * blocks) as usize];
    out[0] = 0x01;
    out
}

/// Section 6 format predicate, written independently of the contract.
fn well_formed(envelope: &[u8]) -> bool {
    let len = envelope.len();
    (33 + 1024..=33 + 1024 * 15).contains(&len)
        && (len - 33).is_multiple_of(1024)
        && envelope[0] == 0x01
}

/// A test Ledger Identity.
struct Identity {
    key: SigningKey,
}

impl Identity {
    fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
        }
    }

    fn numbered(n: u8) -> Self {
        Self::from_seed([n; 32])
    }

    fn public(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    fn id(&self, env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &self.public())
    }

    fn sign(&self, payload: &[u8]) -> [u8; 64] {
        self.key.sign(payload).to_bytes()
    }

    fn sign_publish(&self, contract_id: &[u8; 32], seq: u64, envelope: &[u8]) -> [u8; 64] {
        self.sign(&publish_payload_ref(
            contract_id,
            &self.public(),
            seq,
            envelope,
        ))
    }

    fn sign_remove(&self, contract_id: &[u8; 32], seq: u64) -> [u8; 64] {
        self.sign(&remove_payload_ref(contract_id, &self.public(), seq))
    }
}

// ---------------------------------------------------------------------------
// Test harness.
// ---------------------------------------------------------------------------

const TIMESTAMP: u64 = 1_794_000_000;

fn new_env() -> Env {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.ledger().set_timestamp(TIMESTAMP);
    env.ledger().set_sequence_number(1_000);
    env
}

/// Builds the address of a contract from its 32-byte id by decoding the
/// section 3 XDR, and cross-checks it against the strkey form.
fn address_from_id(env: &Env, contract_id: &[u8; 32]) -> Address {
    let from_xdr =
        Address::from_xdr(env, &Bytes::from_slice(env, &contract_scval(contract_id))).unwrap();
    let strkey = stellar_strkey::Contract(*contract_id).to_string();
    assert_eq!(from_xdr, Address::from_str(env, &strkey));
    from_xdr
}

fn register(env: &Env, contract_id: &[u8; 32]) -> Address {
    let address = address_from_id(env, contract_id);
    env.register_at(&address, KeptexSyncRegistry, ())
}

const CONTRACT_A: [u8; 32] = [0xa1; 32];
const CONTRACT_B: [u8; 32] = [0xb2; 32];

fn bytes(env: &Env, data: &[u8]) -> Bytes {
    Bytes::from_slice(env, data)
}

fn sig(env: &Env, signature: &[u8; 64]) -> BytesN<64> {
    BytesN::from_array(env, signature)
}

/// Why a call was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Refusal {
    /// `ed25519_verify` made the host abort the invocation with
    /// `Error(Crypto, InvalidInput)`: "failed ED25519 verification", or
    /// "invalid ed25519 public key" when `identity` is not a curve point.
    Signature,
    /// The contract returned one of its typed errors.
    Contract(Error),
    /// Anything else (never expected).
    Other(soroban_sdk::Error),
}

/// True if the diagnostic events of the last top-level invocation contain a
/// host `Error(Crypto, InvalidInput)`, the only crypto error the contract can
/// raise (`ed25519_verify`).
fn last_call_failed_ed25519(env: &Env) -> bool {
    let crypto = xdr::ScVal::Error(xdr::ScError::Crypto(ScErrorCode::InvalidInput));
    let error_topic = symbol("error");
    let fn_call = symbol("fn_call");
    let events = env.host().get_diagnostic_events().unwrap().0;
    let bodies: StdVec<&xdr::ContractEventV0> = events
        .iter()
        .map(|e| match &e.event.body {
            xdr::ContractEventBody::V0(body) => body,
        })
        .collect();
    let start = bodies
        .iter()
        .rposition(|body| body.topics.first() == Some(&fn_call))
        .unwrap_or(0);
    bodies[start..].iter().any(|body| {
        body.topics.len() == 2 && body.topics[0] == error_topic && body.topics[1] == crypto
    })
}

fn classify(env: &Env, error: soroban_sdk::Error) -> Refusal {
    if error.is_type(ScErrorType::Contract) {
        return match Error::try_from(error) {
            Ok(typed) => Refusal::Contract(typed),
            Err(_) => Refusal::Other(error),
        };
    }
    let crypto =
        soroban_sdk::Error::from_type_and_code(ScErrorType::Crypto, ScErrorCode::InvalidInput);
    // A Wasm contract surfaces the host error itself; a natively registered
    // test contract surfaces it as a panic, recorded in the diagnostic events.
    if error == crypto || last_call_failed_ed25519(env) {
        Refusal::Signature
    } else {
        Refusal::Other(error)
    }
}

fn invoke(
    env: &Env,
    contract: &Address,
    function: &str,
    args: soroban_sdk::Vec<Val>,
) -> Result<(), Refusal> {
    match env.try_invoke_contract::<(), soroban_sdk::Error>(
        contract,
        &Symbol::new(env, function),
        args,
    ) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(conversion)) => panic!("unexpected return value: {conversion:?}"),
        Err(Ok(error)) => Err(classify(env, error)),
        Err(Err(invoke)) => panic!("unexpected invoke error: {invoke:?}"),
    }
}

/// Calls `publish` with arbitrary arguments and classifies a refusal, so that
/// a signature failure can be told apart from a typed contract error.
fn raw_publish(
    env: &Env,
    contract: &Address,
    identity: &BytesN<32>,
    seq: u64,
    envelope: &Bytes,
    signature: &BytesN<64>,
) -> Result<(), Refusal> {
    let args: soroban_sdk::Vec<Val> = soroban_sdk::vec![
        env,
        identity.into_val(env),
        seq.into_val(env),
        envelope.into_val(env),
        signature.into_val(env),
    ];
    invoke(env, contract, "publish", args)
}

fn raw_remove(
    env: &Env,
    contract: &Address,
    identity: &BytesN<32>,
    seq: u64,
    signature: &BytesN<64>,
) -> Result<(), Refusal> {
    let args: soroban_sdk::Vec<Val> = soroban_sdk::vec![
        env,
        identity.into_val(env),
        seq.into_val(env),
        signature.into_val(env),
    ];
    invoke(env, contract, "remove", args)
}

/// Signs and submits a publish, returning the classified outcome.
fn try_signed_publish(
    env: &Env,
    contract: &Address,
    contract_id: &[u8; 32],
    who: &Identity,
    seq: u64,
    envelope: &[u8],
) -> Result<(), Refusal> {
    let signature = who.sign_publish(contract_id, seq, envelope);
    raw_publish(
        env,
        contract,
        &who.id(env),
        seq,
        &bytes(env, envelope),
        &sig(env, &signature),
    )
}

fn try_signed_remove(
    env: &Env,
    contract: &Address,
    contract_id: &[u8; 32],
    who: &Identity,
    seq: u64,
) -> Result<(), Refusal> {
    let signature = who.sign_remove(contract_id, seq);
    raw_remove(env, contract, &who.id(env), seq, &sig(env, &signature))
}

/// Publishes a valid signed envelope and asserts success.
fn publish_ok(
    env: &Env,
    contract: &Address,
    contract_id: &[u8; 32],
    who: &Identity,
    seq: u64,
    envelope: &[u8],
) {
    let signature = who.sign_publish(contract_id, seq, envelope);
    KeptexSyncRegistryClient::new(env, contract).publish(
        &who.id(env),
        &seq,
        &bytes(env, envelope),
        &sig(env, &signature),
    );
}

fn remove_ok(env: &Env, contract: &Address, contract_id: &[u8; 32], who: &Identity, seq: u64) {
    let signature = who.sign_remove(contract_id, seq);
    KeptexSyncRegistryClient::new(env, contract).remove(&who.id(env), &seq, &sig(env, &signature));
}

/// The record of an identity whose first write and last write both happened
/// at [`TIMESTAMP`].
fn record(env: &Env, seq: u64, envelope: &[u8]) -> Record {
    Record {
        created_at: TIMESTAMP,
        envelope: bytes(env, envelope),
        returned: false,
        seq,
        updated_at: TIMESTAMP,
    }
}

fn stats(total_identities: u64, total_publishes: u64, total_returning: u64) -> Stats {
    Stats {
        total_identities,
        total_publishes,
        total_returning,
    }
}

fn symbol(name: &str) -> xdr::ScVal {
    xdr::ScVal::Symbol(xdr::ScSymbol(name.try_into().unwrap()))
}

// ---------------------------------------------------------------------------
// Address encoding (LEDGER-SYNC section 3) and payload layout (section 4).
// ---------------------------------------------------------------------------

#[test]
fn contract_address_to_xdr_is_the_40_byte_scval() {
    let env = new_env();

    // Fixed id, as in the shared vectors.
    let fixed = [0x11u8; 32];
    let address = register(&env, &fixed);
    let encoded = address.clone().to_xdr(&env);
    assert_eq!(encoded.len(), 40);
    assert_eq!(encoded.slice(0..4), bytes(&env, &SCV_ADDRESS));
    assert_eq!(encoded.slice(4..8), bytes(&env, &SC_ADDRESS_TYPE_CONTRACT));
    assert_eq!(encoded.slice(8..40), bytes(&env, &fixed));

    // Inside the contract, `current_contract_address()` encodes the same way.
    let inside = env.as_contract(&address, || env.current_contract_address().to_xdr(&env));
    assert_eq!(inside, encoded);

    // Any generated contract address has the same 40-byte shape.
    let generated = Address::generate(&env);
    let encoded = generated.to_xdr(&env);
    assert_eq!(encoded.len(), 40);
    assert_eq!(
        encoded.slice(0..8),
        bytes(&env, &[0, 0, 0, 0x12, 0, 0, 0, 0x01])
    );
}

#[test]
fn on_chain_payloads_match_the_reference_layout() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(7);
    let envelope = sealed(1, 0x5a);
    let identity = who.id(&env);

    let (publish, remove) = env.as_contract(&contract, || {
        let digest: BytesN<32> = env.crypto().sha256(&bytes(&env, &envelope)).into();
        (
            crate::publish_payload(&env, &identity, 42, &digest),
            crate::remove_payload(&env, &identity, 43),
        )
    });
    assert_eq!(
        publish,
        bytes(
            &env,
            &publish_payload_ref(&CONTRACT_A, &who.public(), 42, &envelope)
        )
    );
    assert_eq!(
        remove,
        bytes(&env, &remove_payload_ref(&CONTRACT_A, &who.public(), 43))
    );
    assert_eq!(PUBLISH_TAG, b"keptex.sync.publish.v1");
    assert_eq!(REMOVE_TAG, b"keptex.sync.remove.v1");
}

// ---------------------------------------------------------------------------
// Nominal paths.
// ---------------------------------------------------------------------------

#[test]
fn absent_entry_reads_as_none_and_stats_start_at_zero() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    assert_eq!(client.get(&who.id(&env)), None);
    assert_eq!(client.last_seq(&who.id(&env)), 0);
    assert_eq!(client.stats(), Stats::default());

    // Removing an entry that does not exist is refused, before any signature
    // check and without creating a tombstone.
    assert_eq!(
        try_signed_remove(&env, &contract, &CONTRACT_A, &who, 1),
        Err(Refusal::Contract(Error::NotFound))
    );
    assert_eq!(client.get(&who.id(&env)), None);
    assert_eq!(client.last_seq(&who.id(&env)), 0);
    assert_eq!(client.stats(), Stats::default());
    env.as_contract(&contract, || {
        assert!(env.storage().persistent().all().is_empty())
    });
}

#[test]
fn publish_then_get() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);
    let envelope = sealed(2, 0x11);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &envelope);

    assert_eq!(client.get(&who.id(&env)), Some(record(&env, 1, &envelope)));
    assert_eq!(client.last_seq(&who.id(&env)), 1);
    assert_eq!(client.stats(), stats(1, 1, 0));
}

#[test]
fn successive_publishes_replace_the_envelope_and_keep_created_at() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x01));
    env.ledger().set_timestamp(TIMESTAMP + 60);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 2, &sealed(3, 0x02));
    env.ledger().set_timestamp(TIMESTAMP + 120);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 3, &sealed(2, 0x03));

    assert_eq!(
        client.get(&who.id(&env)),
        Some(Record {
            created_at: TIMESTAMP,
            envelope: bytes(&env, &sealed(2, 0x03)),
            returned: false,
            seq: 3,
            updated_at: TIMESTAMP + 120,
        })
    );
    assert_eq!(client.stats(), stats(1, 3, 0));
}

#[test]
fn remove_leaves_a_tombstone_and_publish_resumes_above_it() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0xa1));
    env.ledger().set_timestamp(TIMESTAMP + 30);
    remove_ok(&env, &contract, &CONTRACT_A, &who, 2);

    // The envelope is gone for `get`; the sequence survives for `last_seq`.
    assert_eq!(client.get(&who.id(&env)), None);
    assert_eq!(client.last_seq(&who.id(&env)), 2);
    // Raw ledger view of the tombstone, as `getLedgerEntries` returns it.
    let raw: Record = env.as_contract(&contract, || {
        env.storage().persistent().get(&who.id(&env)).unwrap()
    });
    assert_eq!(
        raw,
        Record {
            created_at: TIMESTAMP,
            envelope: Bytes::new(&env),
            returned: false,
            seq: 2,
            updated_at: TIMESTAMP + 30,
        }
    );
    // A removal is not a publish.
    assert_eq!(client.stats(), stats(1, 1, 0));

    // A second removal has nothing to remove.
    assert_eq!(
        try_signed_remove(&env, &contract, &CONTRACT_A, &who, 3),
        Err(Refusal::Contract(Error::NotFound))
    );

    // Publishing again continues at the next sequence, and the identity is
    // not counted twice.
    publish_ok(&env, &contract, &CONTRACT_A, &who, 3, &sealed(1, 0xa3));
    let entry = client.get(&who.id(&env)).unwrap();
    assert_eq!(entry.envelope, bytes(&env, &sealed(1, 0xa3)));
    assert_eq!(entry.created_at, TIMESTAMP);
    assert_eq!(client.last_seq(&who.id(&env)), 3);
    assert_eq!(client.stats(), stats(1, 2, 0));
}

#[test]
fn anyone_may_submit_a_valid_signed_call() {
    // No `require_auth` anywhere: the signature is the only authority, so the
    // call succeeds with no authorisation mocked at all.
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(3);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x33));
    assert!(env.auths().is_empty());
}

// ---------------------------------------------------------------------------
// Sequence rule: exactly last + 1.
// ---------------------------------------------------------------------------

#[test]
fn first_write_must_use_sequence_one() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);
    let envelope = sealed(1, 0x42);

    for seq in [2u64, 3, 1_000, u64::MAX - 1, u64::MAX] {
        assert_eq!(
            try_signed_publish(&env, &contract, &CONTRACT_A, &who, seq, &envelope),
            Err(Refusal::Contract(Error::SequenceMismatch)),
            "first publish at seq {seq}"
        );
    }
    assert_eq!(
        try_signed_publish(&env, &contract, &CONTRACT_A, &who, 0, &envelope),
        Err(Refusal::Contract(Error::SequenceZero))
    );
    assert_eq!(client.last_seq(&who.id(&env)), 0);
    assert_eq!(client.stats(), Stats::default());

    assert_eq!(
        try_signed_publish(&env, &contract, &CONTRACT_A, &who, 1, &envelope),
        Ok(())
    );
    assert_eq!(client.last_seq(&who.id(&env)), 1);
}

#[test]
fn sequence_jumps_are_refused() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x01));
    publish_ok(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x02));

    for seq in [4u64, 3 + (1 << 32), u64::MAX] {
        assert_eq!(
            try_signed_publish(&env, &contract, &CONTRACT_A, &who, seq, &sealed(1, 0x09)),
            Err(Refusal::Contract(Error::SequenceMismatch)),
            "publish jump to {seq}"
        );
        assert_eq!(
            try_signed_remove(&env, &contract, &CONTRACT_A, &who, seq),
            Err(Refusal::Contract(Error::SequenceMismatch)),
            "remove jump to {seq}"
        );
    }
    // Stale or repeated sequences too.
    for seq in [2u64, 1] {
        assert_eq!(
            try_signed_publish(&env, &contract, &CONTRACT_A, &who, seq, &sealed(1, 0x09)),
            Err(Refusal::Contract(Error::SequenceMismatch)),
            "publish seq {seq}"
        );
        assert_eq!(
            try_signed_remove(&env, &contract, &CONTRACT_A, &who, seq),
            Err(Refusal::Contract(Error::SequenceMismatch)),
            "remove seq {seq}"
        );
    }
    assert_eq!(
        client.get(&who.id(&env)),
        Some(record(&env, 2, &sealed(1, 0x02)))
    );
}

#[test]
fn inflated_sequence_from_a_lying_read_cannot_freeze_an_identity() {
    // Audit F1 regression: a client fooled into signing `u64::MAX` (or any
    // inflated value) gets a refusal, and the identity stays usable.
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    for seq in [u64::MAX, u64::MAX - 1, 1 << 40] {
        assert_eq!(
            try_signed_publish(&env, &contract, &CONTRACT_A, &who, seq, &sealed(1, 0x66)),
            Err(Refusal::Contract(Error::SequenceMismatch))
        );
    }
    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x01));
    for seq in [u64::MAX, u64::MAX - 1] {
        assert_eq!(
            try_signed_publish(&env, &contract, &CONTRACT_A, &who, seq, &sealed(1, 0x66)),
            Err(Refusal::Contract(Error::SequenceMismatch))
        );
        assert_eq!(
            try_signed_remove(&env, &contract, &CONTRACT_A, &who, seq),
            Err(Refusal::Contract(Error::SequenceMismatch))
        );
    }
    publish_ok(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x02));
    remove_ok(&env, &contract, &CONTRACT_A, &who, 3);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 4, &sealed(1, 0x04));
    assert_eq!(client.last_seq(&who.id(&env)), 4);
}

#[test]
fn remove_follows_the_same_rule() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x01));

    for seq in [1u64, 3] {
        assert_eq!(
            try_signed_remove(&env, &contract, &CONTRACT_A, &who, seq),
            Err(Refusal::Contract(Error::SequenceMismatch)),
            "remove seq {seq}"
        );
    }
    assert_eq!(
        try_signed_remove(&env, &contract, &CONTRACT_A, &who, 0),
        Err(Refusal::Contract(Error::SequenceZero))
    );
    assert_eq!(
        try_signed_remove(&env, &contract, &CONTRACT_A, &who, 2),
        Ok(())
    );
    // After the removal, the next publish is at 3, not 2.
    assert_eq!(
        try_signed_publish(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x02)),
        Err(Refusal::Contract(Error::SequenceMismatch))
    );
    assert_eq!(
        try_signed_publish(&env, &contract, &CONTRACT_A, &who, 3, &sealed(1, 0x03)),
        Ok(())
    );
    assert_eq!(client.last_seq(&who.id(&env)), 3);
}

#[test]
fn withheld_signed_call_is_refused_after_honest_writes() {
    // A signed call held back by a relayer or an RPC and submitted later only
    // lands if nothing was written in between.
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x01));
    let withheld_envelope = sealed(1, 0xee);
    let withheld = who.sign_publish(&CONTRACT_A, 2, &withheld_envelope);
    let withheld_remove = who.sign_remove(&CONTRACT_A, 2);

    // The device, seeing no confirmation, writes again from a fresh read.
    publish_ok(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x02));
    publish_ok(&env, &contract, &CONTRACT_A, &who, 3, &sealed(1, 0x03));

    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &who.id(&env),
            2,
            &bytes(&env, &withheld_envelope),
            &sig(&env, &withheld)
        ),
        Err(Refusal::Contract(Error::SequenceMismatch))
    );
    assert_eq!(
        raw_remove(
            &env,
            &contract,
            &who.id(&env),
            2,
            &sig(&env, &withheld_remove)
        ),
        Err(Refusal::Contract(Error::SequenceMismatch))
    );
    assert_eq!(
        client.get(&who.id(&env)),
        Some(record(&env, 3, &sealed(1, 0x03)))
    );
}

#[test]
fn last_seq_follows_every_accepted_write_and_ignores_refusals() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);
    let other = Identity::numbered(2);

    assert_eq!(client.last_seq(&who.id(&env)), 0);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x01));
    assert_eq!(client.last_seq(&who.id(&env)), 1);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x02));
    assert_eq!(client.last_seq(&who.id(&env)), 2);

    // Refused calls leave it untouched: wrong sequence, bad signature, bad
    // format.
    assert_eq!(
        try_signed_publish(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x09)),
        Err(Refusal::Contract(Error::SequenceMismatch))
    );
    let mut forged = who.sign_publish(&CONTRACT_A, 3, &sealed(1, 0x03));
    forged[0] ^= 1;
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &who.id(&env),
            3,
            &bytes(&env, &sealed(1, 0x03)),
            &sig(&env, &forged)
        ),
        Err(Refusal::Signature)
    );
    assert_eq!(
        try_signed_publish(&env, &contract, &CONTRACT_A, &who, 3, b"not an envelope"),
        Err(Refusal::Contract(Error::EnvelopeMalformed))
    );
    assert_eq!(client.last_seq(&who.id(&env)), 2);

    remove_ok(&env, &contract, &CONTRACT_A, &who, 3);
    assert_eq!(client.last_seq(&who.id(&env)), 3);

    // Identities are independent.
    assert_eq!(client.last_seq(&other.id(&env)), 0);
}

#[test]
fn new_device_continues_after_a_removal_with_last_seq_plus_one() {
    // LEDGER-SYNC section 7: a device that never saw the removal reads
    // `last_seq` and publishes at `last_seq + 1`.
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0xaa));
    remove_ok(&env, &contract, &CONTRACT_A, &who, 2);

    // Device B, guessing from `get` alone, would start again at 1.
    assert_eq!(client.get(&who.id(&env)), None);
    assert_eq!(
        try_signed_publish(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0xbb)),
        Err(Refusal::Contract(Error::SequenceMismatch))
    );

    let next = client.last_seq(&who.id(&env)) + 1;
    publish_ok(&env, &contract, &CONTRACT_A, &who, next, &sealed(1, 0xbb));
    assert_eq!(
        client.get(&who.id(&env)),
        Some(record(&env, 3, &sealed(1, 0xbb)))
    );
}

#[test]
fn archived_entry_is_restored_never_reset() {
    // Once a record's TTL runs out the entry is archived, not deleted. The
    // host's recording mode, used by these tests and by RPC simulation,
    // restores an archived persistent entry on access with the network's
    // minimum persistent TTL, as a transaction does on chain (CAP-66). The
    // tombstone sequence therefore survives archival: `last_seq` never falls
    // back to 0 and an old signed publish stays refused.
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    let old_envelope = sealed(1, 0x01);
    let old = who.sign_publish(&CONTRACT_A, 1, &old_envelope);
    client.publish(
        &who.id(&env),
        &1,
        &bytes(&env, &old_envelope),
        &sig(&env, &old),
    );
    remove_ok(&env, &contract, &CONTRACT_A, &who, 2);
    let live_until = env.as_contract(&contract, || {
        env.ledger().sequence() + env.storage().persistent().get_ttl(&who.id(&env))
    });

    // Past the record's TTL; the instance is kept alive separately.
    env.ledger().set_sequence_number(live_until + 10);
    env.as_contract(&contract, || {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_EXTEND_TO, INSTANCE_TTL_EXTEND_TO)
    });

    assert_eq!(client.last_seq(&who.id(&env)), 2);
    assert_eq!(client.get(&who.id(&env)), None);
    assert_eq!(
        client.try_publish(
            &who.id(&env),
            &1,
            &bytes(&env, &old_envelope),
            &sig(&env, &old)
        ),
        Err(Ok(Error::SequenceMismatch))
    );

    // The next write continues above the tombstone and extends the entry
    // back to the full TTL.
    publish_ok(&env, &contract, &CONTRACT_A, &who, 3, &sealed(1, 0x03));
    assert_eq!(client.last_seq(&who.id(&env)), 3);
    env.as_contract(&contract, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&who.id(&env)),
            RECORD_TTL_EXTEND_TO
        );
    });
}

// ---------------------------------------------------------------------------
// Envelope format (section 6, enforced by section 5).
// ---------------------------------------------------------------------------

#[test]
fn envelope_format_bounds() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    let with_len = |len: usize| {
        let mut envelope = vec![0x77u8; len];
        if let Some(first) = envelope.first_mut() {
            *first = 0x01;
        }
        envelope
    };
    let malformed = Err(Refusal::Contract(Error::EnvelopeMalformed));
    let cases: StdVec<(usize, Result<(), Refusal>)> = vec![
        (0, Err(Refusal::Contract(Error::EnvelopeEmpty))),
        (1, malformed.clone()),
        (33, malformed.clone()),
        (1_056, malformed.clone()),
        (1_058, malformed.clone()),
        (2_080, malformed.clone()),
        (2_082, malformed.clone()),
        (15_392, malformed.clone()),
        (15_394, malformed.clone()),
        (16_384, malformed.clone()),
        (
            33 + 1_024 * 16,
            Err(Refusal::Contract(Error::EnvelopeTooLarge)),
        ),
        (16_385, Err(Refusal::Contract(Error::EnvelopeTooLarge))),
        (
            33 + 1_024 * 17,
            Err(Refusal::Contract(Error::EnvelopeTooLarge)),
        ),
    ];
    for (len, expected) in cases {
        assert_eq!(
            try_signed_publish(&env, &contract, &CONTRACT_A, &who, 1, &with_len(len)),
            expected,
            "length {len}"
        );
    }

    // Wrong version byte at a valid length.
    for version in [0x00u8, 0x02, 0xff] {
        let mut envelope = sealed(1, 0x77);
        envelope[0] = version;
        assert_eq!(
            try_signed_publish(&env, &contract, &CONTRACT_A, &who, 1, &envelope),
            malformed,
            "version {version:#04x}"
        );
    }
    assert_eq!(client.stats(), Stats::default());

    // Every k from 1 to 15 is accepted: 1 057 to 15 393 bytes.
    for (index, blocks) in (1..=ENVELOPE_MAX_BLOCKS).enumerate() {
        let envelope = sealed(blocks, blocks as u8);
        assert_eq!(envelope.len(), 33 + 1_024 * blocks as usize);
        assert_eq!(
            try_signed_publish(
                &env,
                &contract,
                &CONTRACT_A,
                &who,
                index as u64 + 1,
                &envelope
            ),
            Ok(()),
            "k = {blocks}"
        );
    }
    assert_eq!(client.get(&who.id(&env)).unwrap().envelope.len(), 15_393);
    const { assert!(15_393 <= MAX_ENVELOPE_LEN) };
}

#[test]
fn format_check_runs_before_the_signature() {
    // A malformed envelope with a forged signature reports the format error.
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &who.id(&env),
            1,
            &bytes(&env, b"short"),
            &sig(&env, &[0; 64])
        ),
        Err(Refusal::Contract(Error::EnvelopeMalformed))
    );
    // A stale sequence with a forged signature reports the sequence error.
    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x01));
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &who.id(&env),
            1,
            &bytes(&env, &sealed(1, 0x02)),
            &sig(&env, &[0; 64])
        ),
        Err(Refusal::Contract(Error::SequenceMismatch))
    );
}

// ---------------------------------------------------------------------------
// Counters, returning identities and events.
// ---------------------------------------------------------------------------

#[test]
fn stats_count_identities_once_and_every_publish() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let alice = Identity::numbered(1);
    let bob = Identity::numbered(2);
    let carol = Identity::numbered(3);

    publish_ok(&env, &contract, &CONTRACT_A, &alice, 1, &sealed(1, 0xa1));
    publish_ok(&env, &contract, &CONTRACT_A, &alice, 2, &sealed(1, 0xa2));
    publish_ok(&env, &contract, &CONTRACT_A, &bob, 1, &sealed(1, 0xb1));
    remove_ok(&env, &contract, &CONTRACT_A, &alice, 3);
    publish_ok(&env, &contract, &CONTRACT_A, &alice, 4, &sealed(1, 0xa4));

    // A refused publish changes nothing.
    let bad = carol.sign_publish(&CONTRACT_A, 1, &sealed(1, 0xcc));
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &carol.id(&env),
            1,
            &bytes(&env, &sealed(1, 0xc1)),
            &sig(&env, &bad)
        ),
        Err(Refusal::Signature)
    );

    assert_eq!(client.stats(), stats(2, 4, 0));
}

#[test]
fn returning_is_counted_once_a_day_after_creation() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x01));

    // One second short of a day: not yet returning.
    env.ledger()
        .set_timestamp(TIMESTAMP + RETURN_DELAY_SECONDS - 1);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x02));
    assert!(!client.get(&who.id(&env)).unwrap().returned);
    assert_eq!(client.stats(), stats(1, 2, 0));

    // Exactly a day after `created_at`: returning, counted once.
    env.ledger().set_timestamp(TIMESTAMP + RETURN_DELAY_SECONDS);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 3, &sealed(1, 0x03));
    let entry = client.get(&who.id(&env)).unwrap();
    assert!(entry.returned);
    assert_eq!(entry.created_at, TIMESTAMP);
    assert_eq!(client.stats(), stats(1, 3, 1));

    // Later publishes, a removal and a publish after it change nothing more.
    env.ledger()
        .set_timestamp(TIMESTAMP + 10 * RETURN_DELAY_SECONDS);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 4, &sealed(1, 0x04));
    remove_ok(&env, &contract, &CONTRACT_A, &who, 5);
    let tombstone: Record = env.as_contract(&contract, || {
        env.storage().persistent().get(&who.id(&env)).unwrap()
    });
    assert!(tombstone.returned);
    assert_eq!(tombstone.created_at, TIMESTAMP);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 6, &sealed(1, 0x06));
    assert_eq!(client.stats(), stats(1, 5, 1));
}

#[test]
fn returning_needs_a_publish_and_counts_each_identity_once() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let alice = Identity::numbered(1);
    let bob = Identity::numbered(2);
    let carol = Identity::numbered(3);

    publish_ok(&env, &contract, &CONTRACT_A, &alice, 1, &sealed(1, 0xa1));
    publish_ok(&env, &contract, &CONTRACT_A, &bob, 1, &sealed(1, 0xb1));
    // Carol is created half a day later.
    env.ledger()
        .set_timestamp(TIMESTAMP + RETURN_DELAY_SECONDS / 2);
    publish_ok(&env, &contract, &CONTRACT_A, &carol, 1, &sealed(1, 0xc1));

    // A day after Alice and Bob: Alice publishes, Bob only removes, Carol
    // publishes but is only half a day old.
    env.ledger().set_timestamp(TIMESTAMP + RETURN_DELAY_SECONDS);
    publish_ok(&env, &contract, &CONTRACT_A, &alice, 2, &sealed(1, 0xa2));
    remove_ok(&env, &contract, &CONTRACT_A, &bob, 2);
    publish_ok(&env, &contract, &CONTRACT_A, &carol, 2, &sealed(1, 0xc2));
    assert_eq!(client.stats(), stats(3, 5, 1));

    // Bob publishes again after his removal: he returns. Carol returns once
    // her own day has passed. Alice is not counted twice.
    env.ledger()
        .set_timestamp(TIMESTAMP + RETURN_DELAY_SECONDS + RETURN_DELAY_SECONDS / 2);
    publish_ok(&env, &contract, &CONTRACT_A, &bob, 3, &sealed(1, 0xb3));
    publish_ok(&env, &contract, &CONTRACT_A, &carol, 3, &sealed(1, 0xc3));
    publish_ok(&env, &contract, &CONTRACT_A, &alice, 3, &sealed(1, 0xa3));
    assert_eq!(client.stats(), stats(3, 8, 3));
}

#[test]
fn publish_emits_sync_published_with_envelope_length() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(2, 0x50));

    let expected = SyncPublished {
        identity: who.id(&env),
        seq: 1,
        envelope_len: 2_081,
    };
    assert_eq!(env.events().all(), [expected.to_xdr(&env, &contract)]);

    // Explicit wire shape, for indexers.
    let events = env.events().all();
    let event = &events.events()[0];
    let xdr::ContractEventBody::V0(body) = &event.body;
    assert_eq!(body.topics.len(), 2);
    assert_eq!(body.topics[0], symbol("sync_published"));
    assert_eq!(
        body.topics[1],
        xdr::ScVal::Bytes(xdr::ScBytes(who.public().to_vec().try_into().unwrap()))
    );
    let xdr::ScVal::Map(Some(map)) = &body.data else {
        panic!("event data is not a map: {:?}", body.data);
    };
    assert_eq!(map.len(), 2);
    assert_eq!(map[0].key, symbol("envelope_len"));
    assert_eq!(map[0].val, xdr::ScVal::U32(2_081));
    assert_eq!(map[1].key, symbol("seq"));
    assert_eq!(map[1].val, xdr::ScVal::U64(1));
}

#[test]
fn remove_emits_sync_removed() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x51));
    remove_ok(&env, &contract, &CONTRACT_A, &who, 2);

    let expected = SyncRemoved {
        identity: who.id(&env),
        seq: 2,
    };
    assert_eq!(env.events().all(), [expected.to_xdr(&env, &contract)]);
    let events = env.events().all();
    let xdr::ContractEventBody::V0(body) = &events.events()[0].body;
    assert_eq!(body.topics[0], symbol("sync_removed"));
    let xdr::ScVal::Map(Some(map)) = &body.data else {
        panic!("event data is not a map: {:?}", body.data);
    };
    assert_eq!(map.len(), 1);
    assert_eq!(map[0].key, symbol("seq"));
    assert_eq!(map[0].val, xdr::ScVal::U64(2));
}

#[test]
fn refused_calls_emit_no_event() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);

    assert_eq!(
        try_signed_publish(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x52)),
        Err(Refusal::Contract(Error::SequenceMismatch))
    );
    assert!(env.events().all().events().is_empty());
}

// ---------------------------------------------------------------------------
// Storage layout and TTL.
// ---------------------------------------------------------------------------

#[test]
fn storage_layout_is_the_documented_one() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x53));

    env.as_contract(&contract, || {
        // Persistent key: the raw 32-byte identity, `ScVal::Bytes`.
        let all = env.storage().persistent().all();
        assert_eq!(all.len(), 1);
        let (key, value) = all.iter().next().unwrap();
        let key_xdr = xdr::ScVal::try_from_val(&env, &key).unwrap();
        assert_eq!(
            key_xdr,
            xdr::ScVal::Bytes(xdr::ScBytes(who.public().to_vec().try_into().unwrap()))
        );
        // Value: `ScMap { created_at, envelope, returned, seq, updated_at }`.
        let value_xdr = xdr::ScVal::try_from_val(&env, &value).unwrap();
        let xdr::ScVal::Map(Some(map)) = value_xdr else {
            panic!("record is not a map");
        };
        let keys: StdVec<String> = map
            .iter()
            .map(|entry| match &entry.key {
                xdr::ScVal::Symbol(symbol) => symbol.to_utf8_string_lossy(),
                other => panic!("unexpected key {other:?}"),
            })
            .collect();
        assert_eq!(
            keys,
            ["created_at", "envelope", "returned", "seq", "updated_at"]
        );
        assert_eq!(map[0].val, xdr::ScVal::U64(TIMESTAMP));
        assert_eq!(map[2].val, xdr::ScVal::Bool(false));

        // Instance key `stats`, with the three counters.
        let instance = env.storage().instance().all();
        assert_eq!(instance.len(), 1);
        let (key, value) = instance.iter().next().unwrap();
        assert_eq!(
            xdr::ScVal::try_from_val(&env, &key).unwrap(),
            symbol("stats")
        );
        let xdr::ScVal::Map(Some(map)) = xdr::ScVal::try_from_val(&env, &value).unwrap() else {
            panic!("stats is not a map");
        };
        let keys: StdVec<xdr::ScVal> = map.iter().map(|entry| entry.key.clone()).collect();
        assert_eq!(
            keys,
            [
                symbol("total_identities"),
                symbol("total_publishes"),
                symbol("total_returning")
            ]
        );
    });
}

#[test]
fn writes_extend_record_and_instance_ttl() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x54));
    env.as_contract(&contract, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&who.id(&env)),
            RECORD_TTL_EXTEND_TO
        );
        assert_eq!(env.storage().instance().get_ttl(), INSTANCE_TTL_EXTEND_TO);
    });

    // Two days later, a remove extends the tombstone back to the full TTL.
    env.ledger()
        .set_sequence_number(1_000 + 2 * crate::LEDGERS_PER_DAY);
    remove_ok(&env, &contract, &CONTRACT_A, &who, 2);
    env.as_contract(&contract, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&who.id(&env)),
            RECORD_TTL_EXTEND_TO
        );
        assert_eq!(env.storage().instance().get_ttl(), INSTANCE_TTL_EXTEND_TO);
    });
}

#[test]
fn network_minimum_ttl_dominates_the_first_months() {
    // Audit F3: with Mainnet's `min_persistent_ttl` of 120 days, a new entry
    // starts at 120 days and the 30-day extension has no effect until the
    // remaining TTL falls under the threshold.
    let env = new_env();
    let min_ttl = 120 * crate::LEDGERS_PER_DAY;
    env.ledger().set_min_persistent_entry_ttl(min_ttl);
    env.ledger().set_max_entry_ttl(180 * crate::LEDGERS_PER_DAY);
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x55));
    env.as_contract(&contract, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&who.id(&env)),
            min_ttl - 1
        );
    });

    // 90 days later the remaining TTL is still above 29 days: no extension.
    env.ledger()
        .set_sequence_number(1_000 + 90 * crate::LEDGERS_PER_DAY);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 2, &sealed(1, 0x56));
    env.as_contract(&contract, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&who.id(&env)),
            min_ttl - 1 - 90 * crate::LEDGERS_PER_DAY
        );
    });

    // Past that point the write extends it to 30 days.
    env.ledger()
        .set_sequence_number(1_000 + 92 * crate::LEDGERS_PER_DAY);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 3, &sealed(1, 0x57));
    env.as_contract(&contract, || {
        assert_eq!(
            env.storage().persistent().get_ttl(&who.id(&env)),
            RECORD_TTL_EXTEND_TO
        );
    });
}

#[test]
fn ttl_is_clamped_to_the_network_maximum() {
    let env = new_env();
    env.ledger().set_max_entry_ttl(100_000);
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);

    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x58));
    env.as_contract(&contract, || {
        // `max_ttl()` counts the ledgers after the current one.
        let expected = env.storage().max_ttl();
        assert!(expected < RECORD_TTL_EXTEND_TO);
        assert_eq!(env.storage().persistent().get_ttl(&who.id(&env)), expected);
    });
}

// ---------------------------------------------------------------------------
// Refusals on the signature.
// ---------------------------------------------------------------------------

#[test]
fn invalid_signature_is_refused() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);
    let envelope = sealed(1, 0x60);

    let mut signature = who.sign_publish(&CONTRACT_A, 1, &envelope);
    signature[10] ^= 0x01;
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &who.id(&env),
            1,
            &bytes(&env, &envelope),
            &sig(&env, &signature)
        ),
        Err(Refusal::Signature)
    );
    // All-zero signature.
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &who.id(&env),
            1,
            &bytes(&env, &envelope),
            &sig(&env, &[0; 64])
        ),
        Err(Refusal::Signature)
    );
    assert_eq!(client.get(&who.id(&env)), None);
    assert_eq!(client.stats(), Stats::default());
}

#[test]
fn signature_by_another_identity_is_refused() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let victim = Identity::numbered(1);
    let attacker = Identity::numbered(2);
    let envelope = sealed(1, 0x61);

    // The attacker signs the victim's payload with their own key.
    let payload = publish_payload_ref(&CONTRACT_A, &victim.public(), 1, &envelope);
    let forged = attacker.sign(&payload);
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &victim.id(&env),
            1,
            &bytes(&env, &envelope),
            &sig(&env, &forged)
        ),
        Err(Refusal::Signature)
    );

    // A signature valid for the attacker's own identity does not transfer.
    let own = attacker.sign_publish(&CONTRACT_A, 1, &envelope);
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &victim.id(&env),
            1,
            &bytes(&env, &envelope),
            &sig(&env, &own)
        ),
        Err(Refusal::Signature)
    );
    assert_eq!(client.get(&victim.id(&env)), None);

    // Same for remove, once the victim has published.
    publish_ok(&env, &contract, &CONTRACT_A, &victim, 1, &envelope);
    let payload = remove_payload_ref(&CONTRACT_A, &victim.public(), 2);
    let forged = attacker.sign(&payload);
    assert_eq!(
        raw_remove(&env, &contract, &victim.id(&env), 2, &sig(&env, &forged)),
        Err(Refusal::Signature)
    );
    assert_eq!(
        client.get(&victim.id(&env)),
        Some(record(&env, 1, &envelope))
    );
}

#[test]
fn small_order_identity_is_refused() {
    // The identity point (encoded as 1 followed by zeros) is a small-order
    // public key; the host verifies with `verify_strict`, which rejects it
    // even for a signature that the lenient equation would accept.
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let mut weak = [0u8; 32];
    weak[0] = 1;
    let mut signature = [0u8; 64];
    signature[0] = 1; // R = identity point, S = 0
    let envelope = sealed(1, 0x62);

    // The lenient (non-strict) equation accepts this signature for any
    // message, which is exactly what `verify_strict` exists to prevent.
    let lenient_key = ed25519_dalek::VerifyingKey::from_bytes(&weak).unwrap();
    let forged = ed25519_dalek::Signature::from_bytes(&signature);
    let payload = publish_payload_ref(&CONTRACT_A, &weak, 1, &envelope);
    assert!(ed25519_dalek::Verifier::verify(&lenient_key, &payload, &forged).is_ok());
    assert!(lenient_key.verify_strict(&payload, &forged).is_err());

    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &BytesN::from_array(&env, &weak),
            1,
            &bytes(&env, &envelope),
            &sig(&env, &signature)
        ),
        Err(Refusal::Signature)
    );
}

#[test]
fn tampered_envelope_is_refused() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let who = Identity::numbered(1);
    let signature = who.sign_publish(&CONTRACT_A, 1, &sealed(1, 0x63));
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &who.id(&env),
            1,
            &bytes(&env, &sealed(1, 0x64)),
            &sig(&env, &signature)
        ),
        Err(Refusal::Signature)
    );
}

#[test]
fn publish_signature_cannot_be_replayed_as_remove_and_conversely() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);
    publish_ok(&env, &contract, &CONTRACT_A, &who, 1, &sealed(1, 0x65));

    // A publish signature at seq 2, submitted to remove at seq 2.
    let next = sealed(1, 0x66);
    let publish_sig = who.sign_publish(&CONTRACT_A, 2, &next);
    assert_eq!(
        raw_remove(&env, &contract, &who.id(&env), 2, &sig(&env, &publish_sig)),
        Err(Refusal::Signature)
    );

    // A remove signature at seq 2, submitted to publish at seq 2, whatever
    // the envelope.
    let remove_sig = who.sign_remove(&CONTRACT_A, 2);
    for (envelope, expected) in [
        (next.clone(), Refusal::Signature),
        (sealed(3, 0x00), Refusal::Signature),
        (StdVec::new(), Refusal::Contract(Error::EnvelopeEmpty)),
    ] {
        assert_eq!(
            raw_publish(
                &env,
                &contract,
                &who.id(&env),
                2,
                &bytes(&env, &envelope),
                &sig(&env, &remove_sig)
            ),
            Err(expected)
        );
    }
    assert_eq!(
        client.get(&who.id(&env)),
        Some(record(&env, 1, &sealed(1, 0x65)))
    );

    // Both genuine signatures still work in their own role.
    client.publish(
        &who.id(&env),
        &2,
        &bytes(&env, &next),
        &sig(&env, &publish_sig),
    );
    let remove_sig = who.sign_remove(&CONTRACT_A, 3);
    client.remove(&who.id(&env), &3, &sig(&env, &remove_sig));
}

#[test]
fn signature_for_another_contract_is_refused() {
    let env = new_env();
    let contract_a = register(&env, &CONTRACT_A);
    let contract_b = register(&env, &CONTRACT_B);
    let who = Identity::numbered(1);
    let envelope = sealed(1, 0x67);

    let for_a = who.sign_publish(&CONTRACT_A, 1, &envelope);
    assert_eq!(
        raw_publish(
            &env,
            &contract_b,
            &who.id(&env),
            1,
            &bytes(&env, &envelope),
            &sig(&env, &for_a)
        ),
        Err(Refusal::Signature)
    );
    assert_eq!(
        raw_publish(
            &env,
            &contract_a,
            &who.id(&env),
            1,
            &bytes(&env, &envelope),
            &sig(&env, &for_a)
        ),
        Ok(())
    );

    let remove_for_a = who.sign_remove(&CONTRACT_A, 2);
    publish_ok(&env, &contract_b, &CONTRACT_B, &who, 1, &envelope);
    assert_eq!(
        raw_remove(
            &env,
            &contract_b,
            &who.id(&env),
            2,
            &sig(&env, &remove_for_a)
        ),
        Err(Refusal::Signature)
    );
    assert_eq!(
        raw_remove(
            &env,
            &contract_a,
            &who.id(&env),
            2,
            &sig(&env, &remove_for_a)
        ),
        Ok(())
    );
}

#[test]
fn old_publish_cannot_be_replayed_after_remove() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);

    let first_envelope = sealed(1, 0x68);
    let second_envelope = sealed(1, 0x69);
    let first = who.sign_publish(&CONTRACT_A, 1, &first_envelope);
    let second = who.sign_publish(&CONTRACT_A, 2, &second_envelope);
    client.publish(
        &who.id(&env),
        &1,
        &bytes(&env, &first_envelope),
        &sig(&env, &first),
    );
    client.publish(
        &who.id(&env),
        &2,
        &bytes(&env, &second_envelope),
        &sig(&env, &second),
    );
    remove_ok(&env, &contract, &CONTRACT_A, &who, 3);

    for (seq, envelope, signature) in [
        (1u64, &first_envelope, first),
        (2, &second_envelope, second),
    ] {
        assert_eq!(
            client.try_publish(
                &who.id(&env),
                &seq,
                &bytes(&env, envelope),
                &sig(&env, &signature)
            ),
            Err(Ok(Error::SequenceMismatch))
        );
    }
    assert_eq!(client.get(&who.id(&env)), None);
    assert_eq!(client.last_seq(&who.id(&env)), 3);
    assert_eq!(client.stats().total_publishes, 2);
}

#[test]
fn identical_publish_cannot_be_replayed() {
    let env = new_env();
    let contract = register(&env, &CONTRACT_A);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let who = Identity::numbered(1);
    let envelope = sealed(1, 0x6a);
    let signature = who.sign_publish(&CONTRACT_A, 1, &envelope);

    client.publish(
        &who.id(&env),
        &1,
        &bytes(&env, &envelope),
        &sig(&env, &signature),
    );
    assert_eq!(
        client.try_publish(
            &who.id(&env),
            &1,
            &bytes(&env, &envelope),
            &sig(&env, &signature)
        ),
        Err(Ok(Error::SequenceMismatch))
    );
    assert_eq!(client.stats().total_publishes, 1);
}

// ---------------------------------------------------------------------------
// Randomised tests on altered signed payloads and on the format rule.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Alteration {
    FlipSignatureBit(usize),
    FlipEnvelopeBit(usize),
    FlipIdentityBit(usize),
    ChangeSequence(u64),
    UseRemoveSignature,
    OtherContract,
}

fn alteration() -> impl Strategy<Value = Alteration> {
    prop_oneof![
        (0usize..512).prop_map(Alteration::FlipSignatureBit),
        any::<usize>().prop_map(Alteration::FlipEnvelopeBit),
        (0usize..256).prop_map(Alteration::FlipIdentityBit),
        (1u64..u64::MAX).prop_map(Alteration::ChangeSequence),
        Just(Alteration::UseRemoveSignature),
        Just(Alteration::OtherContract),
    ]
}

fn envelope_strategy() -> impl Strategy<Value = StdVec<u8>> {
    (1u32..=ENVELOPE_MAX_BLOCKS).prop_flat_map(|blocks| {
        proptest::collection::vec(any::<u8>(), (33 + 1_024 * blocks) as usize).prop_map(
            |mut envelope| {
                envelope[0] = 0x01;
                envelope
            },
        )
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    /// Any alteration of a validly signed publish is refused and leaves the
    /// state untouched, while the genuine call is then accepted.
    #[test]
    fn altered_publish_is_always_refused(
        seed in any::<[u8; 32]>(),
        contract_id in any::<[u8; 32]>(),
        envelope in envelope_strategy(),
        prior_writes in 0u64..3,
        change in alteration(),
    ) {
        let env = new_env();
        let contract = register(&env, &contract_id);
        let client = KeptexSyncRegistryClient::new(&env, &contract);
        let who = Identity::from_seed(seed);
        for seq in 1..=prior_writes {
            publish_ok(&env, &contract, &contract_id, &who, seq, &sealed(1, seq as u8));
        }
        let seq = prior_writes + 1;
        let before = (client.get(&who.id(&env)), client.last_seq(&who.id(&env)), client.stats());
        let genuine = who.sign_publish(&contract_id, seq, &envelope);

        let mut identity = who.public();
        let mut call_seq = seq;
        let mut call_envelope = envelope.clone();
        let mut signature = genuine;
        let mut target = contract.clone();
        match change {
            Alteration::FlipSignatureBit(bit) => signature[bit / 8] ^= 1 << (bit % 8),
            Alteration::FlipEnvelopeBit(bit) => {
                let bit = bit % (call_envelope.len() * 8);
                call_envelope[bit / 8] ^= 1 << (bit % 8);
            }
            Alteration::FlipIdentityBit(bit) => identity[bit / 8] ^= 1 << (bit % 8),
            Alteration::ChangeSequence(delta) => call_seq = seq.wrapping_add(delta),
            Alteration::UseRemoveSignature => signature = who.sign_remove(&contract_id, seq),
            Alteration::OtherContract => {
                let mut other = contract_id;
                other[0] ^= 0xff;
                target = register(&env, &other);
            }
        }

        let result = raw_publish(
            &env,
            &target,
            &BytesN::from_array(&env, &identity),
            call_seq,
            &bytes(&env, &call_envelope),
            &sig(&env, &signature),
        );
        let accepted_refusals = [
            Err(Refusal::Signature),
            Err(Refusal::Contract(Error::SequenceZero)),
            Err(Refusal::Contract(Error::SequenceMismatch)),
            Err(Refusal::Contract(Error::EnvelopeMalformed)),
        ];
        prop_assert!(accepted_refusals.contains(&result), "{:?} for {:?}", result, change);
        let after = (client.get(&who.id(&env)), client.last_seq(&who.id(&env)), client.stats());
        prop_assert_eq!(&after, &before);

        client.publish(&who.id(&env), &seq, &bytes(&env, &envelope), &sig(&env, &genuine));
        prop_assert_eq!(client.get(&who.id(&env)).unwrap().envelope, bytes(&env, &envelope));
        prop_assert_eq!(client.last_seq(&who.id(&env)), seq);
    }

    /// Any alteration of a validly signed remove is refused and leaves the
    /// record untouched.
    #[test]
    fn altered_remove_is_always_refused(
        seed in any::<[u8; 32]>(),
        contract_id in any::<[u8; 32]>(),
        bit in 0usize..512,
        use_publish_signature in any::<bool>(),
    ) {
        let env = new_env();
        let contract = register(&env, &contract_id);
        let client = KeptexSyncRegistryClient::new(&env, &contract);
        let who = Identity::from_seed(seed);
        let present = sealed(1, 0x70);
        publish_ok(&env, &contract, &contract_id, &who, 1, &present);

        let mut signature = if use_publish_signature {
            who.sign_publish(&contract_id, 2, &present)
        } else {
            who.sign_remove(&contract_id, 2)
        };
        if !use_publish_signature {
            signature[bit / 8] ^= 1 << (bit % 8);
        }
        prop_assert_eq!(
            raw_remove(&env, &contract, &who.id(&env), 2, &sig(&env, &signature)),
            Err(Refusal::Signature)
        );
        prop_assert_eq!(client.get(&who.id(&env)), Some(record(&env, 1, &present)));
        prop_assert_eq!(client.last_seq(&who.id(&env)), 1);
    }

    /// An envelope of any length and first byte is accepted if and only if it
    /// has the section 6 shape, and is then stored verbatim.
    #[test]
    fn format_rule_matches_the_specification(
        seed in any::<[u8; 32]>(),
        len in prop_oneof![
            0usize..=16_500,
            (1u32..=16).prop_map(|k| (33 + 1_024 * k) as usize),
        ],
        first in prop_oneof![Just(0x01u8), any::<u8>()],
        fill in any::<u8>(),
    ) {
        let env = new_env();
        let contract = register(&env, &CONTRACT_A);
        let client = KeptexSyncRegistryClient::new(&env, &contract);
        let who = Identity::from_seed(seed);
        let mut envelope = vec![fill; len];
        if let Some(byte) = envelope.first_mut() {
            *byte = first;
        }
        let result = try_signed_publish(&env, &contract, &CONTRACT_A, &who, 1, &envelope);
        if well_formed(&envelope) {
            prop_assert_eq!(result, Ok(()));
            prop_assert_eq!(client.get(&who.id(&env)), Some(record(&env, 1, &envelope)));
        } else {
            let expected = if len == 0 {
                Error::EnvelopeEmpty
            } else if len > MAX_ENVELOPE_LEN as usize {
                Error::EnvelopeTooLarge
            } else {
                Error::EnvelopeMalformed
            };
            prop_assert_eq!(result, Err(Refusal::Contract(expected)));
            prop_assert_eq!(client.last_seq(&who.id(&env)), 0);
        }
    }
}

// ---------------------------------------------------------------------------
// Shared test vectors (LEDGER-SYNC section 8).
// ---------------------------------------------------------------------------

const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test-vectors.json");
const VECTOR_ENVELOPE: &[u8] = b"keptex-ledger-sync-test-envelope-v1";
const VECTOR_CONTRACT_ID: [u8; 32] = [0x11; 32];
/// A 1 057-byte envelope in the section 6 format (AAD with `seq = 1`), copied
/// on 2026-11-11 from `syncEnvelopeVector.envelope` of
/// `packages/ledger-sync/test-vectors.json`.
/// Opaque to the contract: only its shape and its SHA-256 matter here.
const FORMATTED_ENVELOPE_HEX: &str = include_str!("../testdata/sync-envelope-vector.hex");

fn formatted_envelope() -> StdVec<u8> {
    hex::decode(FORMATTED_ENVELOPE_HEX.trim()).unwrap()
}

struct Vectors {
    user_key: [u8; 64],
    ledger_seed: [u8; 32],
    identity: [u8; 32],
    contract_scval: StdVec<u8>,
    publish_payload: StdVec<u8>,
    publish_signature: [u8; 64],
    remove_payload: StdVec<u8>,
    remove_signature: [u8; 64],
    formatted_envelope: StdVec<u8>,
    formatted_publish_payload: StdVec<u8>,
    formatted_publish_signature: [u8; 64],
}

fn compute_vectors() -> Vectors {
    let mut user_key = [0u8; 64];
    for (i, byte) in user_key.iter_mut().enumerate() {
        *byte = i as u8;
    }
    let ledger_seed = ledger_seed(&user_key);
    let who = Identity::from_seed(ledger_seed);
    let identity = who.public();
    let publish_payload = publish_payload_ref(&VECTOR_CONTRACT_ID, &identity, 1, VECTOR_ENVELOPE);
    let remove_payload = remove_payload_ref(&VECTOR_CONTRACT_ID, &identity, 2);
    let formatted_envelope = formatted_envelope();
    let formatted_publish_payload =
        publish_payload_ref(&VECTOR_CONTRACT_ID, &identity, 1, &formatted_envelope);
    Vectors {
        user_key,
        ledger_seed,
        identity,
        contract_scval: contract_scval(&VECTOR_CONTRACT_ID),
        publish_signature: who.sign(&publish_payload),
        publish_payload,
        remove_signature: who.sign(&remove_payload),
        remove_payload,
        formatted_publish_signature: who.sign(&formatted_publish_payload),
        formatted_publish_payload,
        formatted_envelope,
    }
}

fn vectors_json(v: &Vectors) -> String {
    format!(
        r#"{{
  "spec": "LEDGER-SYNC.md v1, section 8",
  "generator": "keptex-sync-registry (Rust: hmac 0.12, sha2 0.10, ed25519-dalek 2)",
  "inputs": {{
    "userKey": "{user_key}",
    "contractId": "{contract_id}",
    "publishSeq": 1,
    "removeSeq": 2,
    "envelopeUtf8": "{envelope_utf8}",
    "envelope": "{envelope}"
  }},
  "outputs": {{
    "ledgerSeed": "{ledger_seed}",
    "identity": "{identity}",
    "contractScVal": "{contract_scval}",
    "publishPayload": "{publish_payload}",
    "publishSignature": "{publish_signature}",
    "removePayload": "{remove_payload}",
    "removeSignature": "{remove_signature}"
  }},
  "informative": {{
    "envelopeSha256": "{envelope_sha256}",
    "contractStrkey": "{contract_strkey}",
    "note": "The section 8 envelope is not in the section 6 format, so the contract refuses it with EnvelopeMalformed (6) before checking the signature. removePayload and removeSignature do not depend on the envelope and also follow a publish of formattedEnvelope."
  }},
  "formattedEnvelope": {{
    "source": "syncEnvelopeVector.envelope of packages/ledger-sync/test-vectors.json (AAD with seq = 1), copied on 2026-11-11; opaque to the contract",
    "envelopeLength": {formatted_len},
    "envelope": "{formatted_envelope}",
    "envelopeSha256": "{formatted_sha256}",
    "publishSeq": 1,
    "publishPayload": "{formatted_payload}",
    "publishSignature": "{formatted_signature}"
  }}
}}
"#,
        user_key = hex::encode(v.user_key),
        contract_id = hex::encode(VECTOR_CONTRACT_ID),
        envelope_utf8 = std::str::from_utf8(VECTOR_ENVELOPE).unwrap(),
        envelope = hex::encode(VECTOR_ENVELOPE),
        ledger_seed = hex::encode(v.ledger_seed),
        identity = hex::encode(v.identity),
        contract_scval = hex::encode(&v.contract_scval),
        publish_payload = hex::encode(&v.publish_payload),
        publish_signature = hex::encode(v.publish_signature),
        remove_payload = hex::encode(&v.remove_payload),
        remove_signature = hex::encode(v.remove_signature),
        envelope_sha256 = hex::encode(Sha256::digest(VECTOR_ENVELOPE)),
        contract_strkey = stellar_strkey::Contract(VECTOR_CONTRACT_ID),
        formatted_len = v.formatted_envelope.len(),
        formatted_envelope = hex::encode(&v.formatted_envelope),
        formatted_sha256 = hex::encode(Sha256::digest(&v.formatted_envelope)),
        formatted_payload = hex::encode(&v.formatted_publish_payload),
        formatted_signature = hex::encode(v.formatted_publish_signature),
    )
}

/// Recomputes the shared vectors and checks them against the committed file.
/// Set `KEPTEX_WRITE_VECTORS=1` to (re)write the file.
#[test]
fn shared_vectors_file_is_up_to_date() {
    let expected = vectors_json(&compute_vectors());
    if std::env::var_os("KEPTEX_WRITE_VECTORS").is_some() {
        std::fs::write(VECTORS_PATH, &expected).unwrap();
        println!("wrote {VECTORS_PATH}");
    }
    let committed = std::fs::read_to_string(VECTORS_PATH)
        .unwrap_or_else(|_| panic!("{VECTORS_PATH} missing; run with KEPTEX_WRITE_VECTORS=1"));
    assert_eq!(committed, expected, "test-vectors.json is stale");
}

fn json_hex(value: &serde_json::Value, section: &str, field: &str) -> StdVec<u8> {
    hex::decode(value[section][field].as_str().unwrap()).unwrap()
}

/// The contract, registered at the contract id of section 8, rebuilds the
/// recorded payloads, refuses the section 8 envelope on its format (not on
/// its signature), and accepts the recorded signatures over a formatted
/// envelope.
#[test]
fn contract_accepts_the_shared_vectors() {
    let text = std::fs::read_to_string(VECTORS_PATH).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();

    let contract_id: [u8; 32] = json_hex(&json, "inputs", "contractId").try_into().unwrap();
    let envelope = json_hex(&json, "inputs", "envelope");
    let identity: [u8; 32] = json_hex(&json, "outputs", "identity").try_into().unwrap();
    let contract_scval_hex = json_hex(&json, "outputs", "contractScVal");
    let publish_payload = json_hex(&json, "outputs", "publishPayload");
    let publish_signature: [u8; 64] = json_hex(&json, "outputs", "publishSignature")
        .try_into()
        .unwrap();
    let remove_payload = json_hex(&json, "outputs", "removePayload");
    let remove_signature: [u8; 64] = json_hex(&json, "outputs", "removeSignature")
        .try_into()
        .unwrap();
    let formatted = json_hex(&json, "formattedEnvelope", "envelope");
    let formatted_payload = json_hex(&json, "formattedEnvelope", "publishPayload");
    let formatted_signature: [u8; 64] = json_hex(&json, "formattedEnvelope", "publishSignature")
        .try_into()
        .unwrap();
    assert_eq!(contract_id, VECTOR_CONTRACT_ID);
    assert_eq!(envelope, VECTOR_ENVELOPE);
    assert!(well_formed(&formatted) && !well_formed(&envelope));

    let env = new_env();
    let contract = register(&env, &contract_id);
    let client = KeptexSyncRegistryClient::new(&env, &contract);
    let identity_n = BytesN::from_array(&env, &identity);

    // The contract's own encoding of its address and of the payloads is the
    // one recorded in the file.
    assert_eq!(
        contract.clone().to_xdr(&env),
        bytes(&env, &contract_scval_hex)
    );
    let (on_chain_publish, on_chain_remove, on_chain_formatted) =
        env.as_contract(&contract, || {
            let digest: BytesN<32> = env.crypto().sha256(&bytes(&env, &envelope)).into();
            let formatted_digest: BytesN<32> = env.crypto().sha256(&bytes(&env, &formatted)).into();
            (
                crate::publish_payload(&env, &identity_n, 1, &digest),
                crate::remove_payload(&env, &identity_n, 2),
                crate::publish_payload(&env, &identity_n, 1, &formatted_digest),
            )
        });
    assert_eq!(on_chain_publish, bytes(&env, &publish_payload));
    assert_eq!(on_chain_remove, bytes(&env, &remove_payload));
    assert_eq!(on_chain_formatted, bytes(&env, &formatted_payload));

    // The section 8 signature is valid for its payload...
    let key = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
    let signature = ed25519_dalek::Signature::from_bytes(&publish_signature);
    assert!(key.verify_strict(&publish_payload, &signature).is_ok());
    // ...but the section 8 envelope is refused on its format.
    assert_eq!(
        raw_publish(
            &env,
            &contract,
            &identity_n,
            1,
            &bytes(&env, &envelope),
            &sig(&env, &publish_signature)
        ),
        Err(Refusal::Contract(Error::EnvelopeMalformed))
    );

    client.publish(
        &identity_n,
        &1,
        &bytes(&env, &formatted),
        &sig(&env, &formatted_signature),
    );
    assert_eq!(client.get(&identity_n), Some(record(&env, 1, &formatted)));
    client.remove(&identity_n, &2, &sig(&env, &remove_signature));
    assert_eq!(client.get(&identity_n), None);
    assert_eq!(client.last_seq(&identity_n), 2);
    assert_eq!(client.stats(), stats(1, 1, 0));
}

// ---------------------------------------------------------------------------
// Costs.
// ---------------------------------------------------------------------------

const WASM_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/target/wasm32v1-none/release/keptex_sync_registry.wasm"
);

/// Mainnet settings read on 2026-11-11 (`stellar network settings`), as used
/// by the internal audit of that day. The rent rate is the network's
/// floor, which applies while the Soroban state stays under 2.0e9 bytes.
mod mainnet {
    pub const MIN_PERSISTENT_TTL: u32 = 2_073_600;
    pub const MAX_ENTRY_TTL: u32 = 3_110_400;
    pub const FEE_PER_RENT_1KB: i64 = 1_000;
    pub const PERSISTENT_RENT_RATE_DENOMINATOR: i64 = 1_215;
    pub const TEMPORARY_RENT_RATE_DENOMINATOR: i64 = 2_430;

    pub fn fee_configuration() -> soroban_env_host::fees::FeeConfiguration {
        soroban_env_host::fees::FeeConfiguration {
            fee_per_instruction_increment: 3,
            fee_per_disk_read_entry: 781,
            fee_per_write_entry: 1_250,
            fee_per_disk_read_1kb: 223,
            fee_per_write_1kb: 437,
            fee_per_historical_1kb: 2_029,
            fee_per_contract_event_1kb: 2_500,
            fee_per_transaction_size_1kb: 203,
        }
    }
}

/// Size of the persistent ledger entry of an identity as rent counts it: the
/// XDR size of its `LedgerEntry`.
fn record_entry_size(env: &Env, contract: &Address, identity: &BytesN<32>) -> usize {
    use soroban_sdk::xdr::{Limits, WriteXdr};
    let (key, value) = env.as_contract(contract, || {
        let record: Record = env.storage().persistent().get(identity).unwrap();
        (
            xdr::ScVal::try_from_val(env, &IntoVal::<Env, Val>::into_val(identity, env)).unwrap(),
            xdr::ScVal::try_from_val(env, &IntoVal::<Env, Val>::into_val(&record, env)).unwrap(),
        )
    });
    let contract_val: Val = contract.into_val(env);
    let xdr::ScVal::Address(contract_address) =
        xdr::ScVal::try_from_val(env, &contract_val).unwrap()
    else {
        panic!("not an address");
    };
    let entry = xdr::LedgerEntry {
        last_modified_ledger_seq: 0,
        data: xdr::LedgerEntryData::ContractData(xdr::ContractDataEntry {
            ext: xdr::ExtensionPoint::V0,
            contract: contract_address,
            key,
            durability: xdr::ContractDataDurability::Persistent,
            val: value,
        }),
        ext: xdr::LedgerEntryExt::V0,
    };
    entry.to_xdr(Limits::none()).unwrap().len()
}

/// Rent, in stroops, for `size` bytes over `ledgers` ledgers at the Mainnet
/// floor rate (formula of `soroban-env-host` 29.0.1, `fees.rs`).
fn rent(size: usize, ledgers: u32) -> i64 {
    let numerator = size as i64 * mainnet::FEE_PER_RENT_1KB * i64::from(ledgers);
    let denominator = 1_024 * mainnet::PERSISTENT_RENT_RATE_DENOMINATOR;
    (numerator + denominator - 1) / denominator
}

fn xlm(stroops: i64) -> f64 {
    stroops as f64 / 10_000_000.0
}

fn measure(env: &Env, label: &str, call: impl FnOnce()) -> soroban_env_host::FeeEstimate {
    call();
    let budget = env.cost_estimate().budget();
    let cpu = budget.cpu_instruction_cost();
    let mem = budget.memory_bytes_cost();
    let resources = env.cost_estimate().resources();
    let live = resources.estimate_fees(
        &mainnet::fee_configuration(),
        mainnet::FEE_PER_RENT_1KB,
        mainnet::PERSISTENT_RENT_RATE_DENOMINATOR,
        mainnet::TEMPORARY_RENT_RATE_DENOMINATOR,
    );
    let sdk = env.cost_estimate().fee();
    println!("[cost] {label}: cpu_instructions={cpu} memory_bytes={mem}");
    println!("[cost] {label}: resources={resources:?}");
    println!(
        "[cost] {label}: mainnet resource fee={} stroops ({:.4} XLM), rent {} | SDK estimate {} stroops",
        live.total,
        xlm(live.total),
        live.persistent_entry_rent,
        sdk.total
    );
    // Well inside the per-transaction network limits.
    assert!(cpu < 100_000_000, "{label}: {cpu} instructions");
    assert!(mem < 41_943_040, "{label}: {mem} bytes");
    live
}

fn mainnet_like_env() -> Env {
    let env = new_env();
    env.ledger()
        .set_min_persistent_entry_ttl(mainnet::MIN_PERSISTENT_TTL);
    env.ledger().set_max_entry_ttl(mainnet::MAX_ENTRY_TTL);
    env
}

/// Measures publishes up to the largest envelope (15 393 bytes) on the
/// release Wasm when it is built (`stellar contract build`), which includes
/// VM instantiation, and natively otherwise. Ledger TTL settings mirror
/// Mainnet, so a first publish creates the entry with 120 days of rent.
/// Run with `cargo test cost -- --nocapture` to see the figures.
#[test]
fn cost_of_publishes_up_to_the_largest_envelope() {
    let env = mainnet_like_env();
    let wasm = std::fs::read(WASM_PATH).ok();
    let address = address_from_id(&env, &CONTRACT_B);
    let (contract, mode) = match &wasm {
        Some(wasm) => {
            println!("[cost] wasm size: {} bytes", wasm.len());
            (env.register_at(&address, wasm.as_slice(), ()), "wasm")
        }
        None => {
            println!("[cost] {WASM_PATH} not built; measuring the native contract");
            (env.register_at(&address, KeptexSyncRegistry, ()), "native")
        }
    };
    let client = KeptexSyncRegistryClient::new(&env, &contract);

    // The very first write also extends the instance and the Wasm code entry.
    let bootstrap = Identity::numbered(8);
    let envelope = sealed(1, 0x80);
    let signature = bootstrap.sign_publish(&CONTRACT_B, 1, &envelope);
    measure(
        &env,
        &format!("{mode} first write on a fresh deployment, k=1"),
        || {
            client.publish(
                &bootstrap.id(&env),
                &1,
                &bytes(&env, &envelope),
                &sig(&env, &signature),
            );
        },
    );

    for (n, blocks) in [(10u8, 1u32), (11, 2), (12, 4), (13, ENVELOPE_MAX_BLOCKS)] {
        let who = Identity::numbered(n);
        let envelope = sealed(blocks, 0xc3);
        let signature = who.sign_publish(&CONTRACT_B, 1, &envelope);
        let label = format!(
            "{mode} first publish of an identity, {} bytes",
            envelope.len()
        );
        let live = measure(&env, &label, || {
            client.publish(
                &who.id(&env),
                &1,
                &bytes(&env, &envelope),
                &sig(&env, &signature),
            );
        });
        let size = record_entry_size(&env, &contract, &who.id(&env));
        println!(
            "[rent] envelope {} bytes: entry {size} bytes | 30 days {:.4} XLM, 120 days {:.4} XLM, 1 year {:.4} XLM | first publish resource fee {:.4} XLM",
            envelope.len(),
            xlm(rent(size, 30 * crate::LEDGERS_PER_DAY)),
            xlm(rent(size, 120 * crate::LEDGERS_PER_DAY)),
            xlm(rent(size, 365 * crate::LEDGERS_PER_DAY)),
            xlm(live.total),
        );
    }

    let who = Identity::numbered(13);
    let largest = sealed(ENVELOPE_MAX_BLOCKS, 0xc4);
    let signature = who.sign_publish(&CONTRACT_B, 2, &largest);
    measure(
        &env,
        &format!("{mode} replacing publish, 15393 bytes"),
        || {
            client.publish(
                &who.id(&env),
                &2,
                &bytes(&env, &largest),
                &sig(&env, &signature),
            );
        },
    );
    let small = sealed(1, 0xc5);
    let signature = who.sign_publish(&CONTRACT_B, 3, &small);
    measure(
        &env,
        &format!("{mode} replacing publish, 1057 bytes"),
        || {
            client.publish(
                &who.id(&env),
                &3,
                &bytes(&env, &small),
                &sig(&env, &signature),
            );
        },
    );
    let signature = who.sign_remove(&CONTRACT_B, 4);
    measure(&env, &format!("{mode} remove"), || {
        client.remove(&who.id(&env), &4, &sig(&env, &signature));
    });
}
