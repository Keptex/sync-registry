//! KeptexSyncRegistry, the on-chain half of Ledger Sync (LEDGER-SYNC v1).
//!
//! One encrypted metadata envelope per Ledger Identity. A write is authorised
//! by an Ed25519 signature of the Ledger Identity over a payload rebuilt
//! on-chain, bound to this contract and to the identity, at exactly the next
//! sequence number. The contract has no administrator, no upgrade entry point
//! and no constructor: a next version is a new contract.
//!
//! The normative specification is `LEDGER-SYNC.md` v1,
//! sections 3, 4, 5, 6 (envelope format only) and 8. The payload layout below
//! must stay byte-identical to the TypeScript implementation in
//! `@keptex/ledger-sync`.
//!
//! Storage layout (public, so that any client can read an entry with
//! `getLedgerEntries` without going through Keptex):
//!
//! - one persistent entry per identity, key `ScVal::Bytes(identity)` (the
//!   32-byte identity itself), value
//!   `Record { created_at, envelope, returned, seq, updated_at }` encoded as
//!   an `ScMap` with `Symbol` keys in that order. The same entry carries the
//!   last accepted sequence, so there is nothing else to keep alive for
//!   replay protection;
//! - a removal keeps the entry as a tombstone: `envelope` is empty and `seq`
//!   is the sequence of the accepted `remove`. Since a published envelope is
//!   never empty, an empty envelope in a raw ledger read always means
//!   "removed". The contract's `get` returns `None` for it and `last_seq`
//!   returns its sequence;
//! - instance storage, key `Symbol("stats")`, value
//!   `Stats { total_identities, total_publishes, total_returning }`.

#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype, symbol_short,
    xdr::ToXdr, Bytes, BytesN, Env, Symbol,
};

contractmeta!(
    key = "Description",
    val = "KeptexSyncRegistry: encrypted Ledger Sync envelopes, LEDGER-SYNC v1"
);

/// Domain-separation tag of the publish payload (UTF-8, no terminator).
pub const PUBLISH_TAG: &[u8] = b"keptex.sync.publish.v1";
/// Domain-separation tag of the remove payload (UTF-8, no terminator).
pub const REMOVE_TAG: &[u8] = b"keptex.sync.remove.v1";

/// Absolute bound on an envelope, in bytes (LEDGER-SYNC section 5).
pub const MAX_ENVELOPE_LEN: u32 = 16_384;
/// First byte of a sync envelope: format version 1 (section 6).
pub const ENVELOPE_VERSION: u8 = 0x01;
/// Fixed part of a sync envelope: version (1) + nonce (12) + GCM tag (16) +
/// plaintext length prefix (4).
pub const ENVELOPE_OVERHEAD: u32 = 33;
/// The padded plaintext grows by blocks of this size.
pub const ENVELOPE_BLOCK: u32 = 1_024;
/// Largest number of blocks: `33 + 1024 * 15 = 15 393` bytes.
pub const ENVELOPE_MAX_BLOCKS: u32 = 15;

/// A publish at least this long after the identity's first write marks the
/// identity as returning (`Record::returned`, `Stats::total_returning`).
pub const RETURN_DELAY_SECONDS: u64 = 86_400;

/// Number of ledgers in a day at the 5-second target ledger close time of the
/// networks at the time of writing. Only used to express the TTL constants
/// below in days.
pub const LEDGERS_PER_DAY: u32 = 17_280;

/// TTL, in ledgers, that an identity's entry is extended to by every accepted
/// `publish` or `remove`: at least about 30 days after the last write.
///
/// A new or restored persistent entry starts at the network minimum
/// (`min_persistent_ttl`: 2 073 600 ledgers, 120 days, on Mainnet on
/// 2026-11-11), so the first publish pays 120 days of rent and this extension
/// has no effect until the remaining TTL falls under the threshold, about 91
/// days later on Mainnet. The relayer extends active entries beyond that with
/// `ExtendFootprintTTLOp`. A persistent entry is never deleted: once its TTL
/// runs out it is archived and the next write restores it automatically
/// (CAP-66), so the tombstone, and with it replay protection, survives.
pub const RECORD_TTL_EXTEND_TO: u32 = 30 * LEDGERS_PER_DAY;
/// An entry is only extended when its remaining TTL is below this threshold,
/// so that at most one extension per day is paid for.
pub const RECORD_TTL_THRESHOLD: u32 = RECORD_TTL_EXTEND_TO - LEDGERS_PER_DAY;

/// TTL, in ledgers, that the contract instance and its Wasm code are
/// extended to by every accepted write: at least about 30 days, with the
/// same caveat as [`RECORD_TTL_EXTEND_TO`] about the network minimum.
pub const INSTANCE_TTL_EXTEND_TO: u32 = 30 * LEDGERS_PER_DAY;
/// Threshold below which the instance TTL is extended.
pub const INSTANCE_TTL_THRESHOLD: u32 = INSTANCE_TTL_EXTEND_TO - LEDGERS_PER_DAY;

/// Instance storage key of the cumulative counters.
const STATS_KEY: Symbol = symbol_short!("stats");

/// Typed refusals. A forged or mismatched signature is not listed here: it
/// makes `ed25519_verify` abort the invocation with a host `Crypto` error,
/// and no state change survives. Cheap checks run first.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// `publish` received an empty envelope.
    EnvelopeEmpty = 1,
    /// `publish` received an envelope longer than [`MAX_ENVELOPE_LEN`].
    EnvelopeTooLarge = 2,
    /// `seq` is 0; sequences start at 1.
    SequenceZero = 3,
    /// `seq` is not exactly the last sequence accepted for this identity, by
    /// `publish` or by `remove`, plus one (1 for the first write).
    SequenceMismatch = 4,
    /// `remove` was called for an identity with no published envelope (never
    /// published, or already removed).
    NotFound = 5,
    /// The envelope is not in the section 6 format: first byte
    /// [`ENVELOPE_VERSION`] and length `33 + 1024 * k` with `1 <= k <= 15`.
    EnvelopeMalformed = 6,
}

/// The entry stored for an identity.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    /// Ledger timestamp (Unix seconds) of the identity's first accepted write.
    pub created_at: u64,
    /// Encrypted envelope; empty after a `remove` (tombstone).
    pub envelope: Bytes,
    /// Set by the first publish made at least [`RETURN_DELAY_SECONDS`] after
    /// `created_at`.
    pub returned: bool,
    /// Last sequence accepted for the identity.
    pub seq: u64,
    /// Ledger timestamp (Unix seconds) of the last accepted write.
    pub updated_at: u64,
}

/// Cumulative public counters.
#[contracttype]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Stats {
    /// Number of distinct identities that have ever published.
    pub total_identities: u64,
    /// Number of accepted `publish` calls.
    pub total_publishes: u64,
    /// Number of identities that published again at least a day after their
    /// first write. Inflating it costs two publishes a day apart per identity.
    pub total_returning: u64,
}

/// Emitted on every accepted `publish`.
/// Topics: `[Symbol("sync_published"), identity]`; data: map
/// `{ envelope_len: u32, seq: u64 }`.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncPublished {
    #[topic]
    pub identity: BytesN<32>,
    pub seq: u64,
    pub envelope_len: u32,
}

/// Emitted on every accepted `remove`.
/// Topics: `[Symbol("sync_removed"), identity]`; data: map `{ seq: u64 }`.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncRemoved {
    #[topic]
    pub identity: BytesN<32>,
    pub seq: u64,
}

#[contract]
pub struct KeptexSyncRegistry;

#[contractimpl]
impl KeptexSyncRegistry {
    /// Publishes `envelope` for `identity` at sequence `seq`, which must be
    /// `last_seq(identity) + 1`.
    ///
    /// `sig` is the Ed25519 signature of the Ledger Identity over
    /// `"keptex.sync.publish.v1" || contract (40) || identity (32) ||
    /// seq (u64 BE) || SHA-256(envelope) (32)`, where `contract` is the XDR
    /// `ScVal` of this contract's address.
    ///
    /// Anyone may submit the call; only the signature authorises it.
    pub fn publish(
        env: Env,
        identity: BytesN<32>,
        seq: u64,
        envelope: Bytes,
        sig: BytesN<64>,
    ) -> Result<(), Error> {
        check_envelope(&envelope)?;

        let previous = read_record(&env, &identity);
        check_sequence(seq, previous.as_ref().map(|record| record.seq))?;

        let digest: BytesN<32> = env.crypto().sha256(&envelope).into();
        let payload = publish_payload(&env, &identity, seq, &digest);
        env.crypto().ed25519_verify(&identity, &payload, &sig);

        let now = env.ledger().timestamp();
        let envelope_len = envelope.len();
        let mut stats = read_stats(&env);
        let record = match previous {
            None => {
                stats.total_identities = stats.total_identities.saturating_add(1);
                Record {
                    created_at: now,
                    envelope,
                    returned: false,
                    seq,
                    updated_at: now,
                }
            }
            Some(previous) => {
                let returns_now = !previous.returned
                    && now.saturating_sub(previous.created_at) >= RETURN_DELAY_SECONDS;
                if returns_now {
                    stats.total_returning = stats.total_returning.saturating_add(1);
                }
                Record {
                    created_at: previous.created_at,
                    envelope,
                    returned: previous.returned || returns_now,
                    seq,
                    updated_at: now,
                }
            }
        };
        store_record(&env, &identity, &record);

        stats.total_publishes = stats.total_publishes.saturating_add(1);
        env.storage().instance().set(&STATS_KEY, &stats);
        extend_instance(&env);

        SyncPublished {
            identity,
            seq,
            envelope_len,
        }
        .publish(&env);
        Ok(())
    }

    /// Removes the envelope of `identity` at sequence `seq`, which must be
    /// `last_seq(identity) + 1`, keeping `seq` as a tombstone so that no
    /// earlier signed payload can ever be replayed.
    ///
    /// `sig` is the Ed25519 signature of the Ledger Identity over
    /// `"keptex.sync.remove.v1" || contract (40) || identity (32) ||
    /// seq (u64 BE)`.
    pub fn remove(env: Env, identity: BytesN<32>, seq: u64, sig: BytesN<64>) -> Result<(), Error> {
        if seq == 0 {
            return Err(Error::SequenceZero);
        }
        let previous = read_record(&env, &identity).ok_or(Error::NotFound)?;
        if previous.envelope.is_empty() {
            return Err(Error::NotFound);
        }
        check_sequence(seq, Some(previous.seq))?;

        let payload = remove_payload(&env, &identity, seq);
        env.crypto().ed25519_verify(&identity, &payload, &sig);

        let tombstone = Record {
            created_at: previous.created_at,
            envelope: Bytes::new(&env),
            returned: previous.returned,
            seq,
            updated_at: env.ledger().timestamp(),
        };
        store_record(&env, &identity, &tombstone);
        extend_instance(&env);

        SyncRemoved { identity, seq }.publish(&env);
        Ok(())
    }

    /// Returns the published record of `identity`, or `None` if it never
    /// published or if its envelope was removed.
    pub fn get(env: Env, identity: BytesN<32>) -> Option<Record> {
        read_record(&env, &identity).filter(|record| !record.envelope.is_empty())
    }

    /// Returns the last sequence ever accepted for `identity`, by `publish`
    /// or by `remove`, or 0 if none. The next write must use
    /// `last_seq + 1`, including after a removal.
    pub fn last_seq(env: Env, identity: BytesN<32>) -> u64 {
        read_record(&env, &identity).map_or(0, |record| record.seq)
    }

    /// Returns the cumulative counters.
    pub fn stats(env: Env) -> Stats {
        read_stats(&env)
    }
}

/// Checks the absolute bound, then the section 6 format: first byte
/// [`ENVELOPE_VERSION`] and length `33 + 1024 * k` with `1 <= k <= 15`.
fn check_envelope(envelope: &Bytes) -> Result<(), Error> {
    let len = envelope.len();
    if len == 0 {
        return Err(Error::EnvelopeEmpty);
    }
    if len > MAX_ENVELOPE_LEN {
        return Err(Error::EnvelopeTooLarge);
    }
    let blocks_len = len
        .checked_sub(ENVELOPE_OVERHEAD)
        .ok_or(Error::EnvelopeMalformed)?;
    let blocks = blocks_len / ENVELOPE_BLOCK;
    if blocks_len % ENVELOPE_BLOCK != 0
        || blocks == 0
        || blocks > ENVELOPE_MAX_BLOCKS
        || envelope.get(0) != Some(ENVELOPE_VERSION)
    {
        return Err(Error::EnvelopeMalformed);
    }
    Ok(())
}

/// Applies the sequence rule: `seq` is at least 1 and exactly the last
/// accepted sequence plus one (1 when the identity has never written).
fn check_sequence(seq: u64, last: Option<u64>) -> Result<(), Error> {
    if seq == 0 {
        return Err(Error::SequenceZero);
    }
    match last.unwrap_or(0).checked_add(1) {
        Some(expected) if seq == expected => Ok(()),
        _ => Err(Error::SequenceMismatch),
    }
}

/// `tag || contract (40) || identity (32) || seq (u64 BE)`.
fn payload_prefix(env: &Env, tag: &[u8], identity: &BytesN<32>, seq: u64) -> Bytes {
    let mut payload = Bytes::from_slice(env, tag);
    payload.append(&env.current_contract_address().to_xdr(env));
    payload.append(&Bytes::from(identity));
    payload.extend_from_array(&seq.to_be_bytes());
    payload
}

/// Publish payload, LEDGER-SYNC section 4.
fn publish_payload(env: &Env, identity: &BytesN<32>, seq: u64, digest: &BytesN<32>) -> Bytes {
    let mut payload = payload_prefix(env, PUBLISH_TAG, identity, seq);
    payload.append(&Bytes::from(digest));
    payload
}

/// Remove payload, LEDGER-SYNC section 4.
fn remove_payload(env: &Env, identity: &BytesN<32>, seq: u64) -> Bytes {
    payload_prefix(env, REMOVE_TAG, identity, seq)
}

fn store_record(env: &Env, identity: &BytesN<32>, record: &Record) {
    let storage = env.storage().persistent();
    storage.set(identity, record);
    let (threshold, extend_to) = ttl_bounds(env, RECORD_TTL_THRESHOLD, RECORD_TTL_EXTEND_TO);
    storage.extend_ttl(identity, threshold, extend_to);
}

fn extend_instance(env: &Env) {
    let (threshold, extend_to) = ttl_bounds(env, INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    env.storage().instance().extend_ttl(threshold, extend_to);
}

/// Clamps the TTL constants to the network's maximum entry TTL, so that the
/// requested extension never exceeds what the network allows.
fn ttl_bounds(env: &Env, threshold: u32, extend_to: u32) -> (u32, u32) {
    let extend_to = extend_to.min(env.storage().max_ttl());
    (threshold.min(extend_to), extend_to)
}

/// The stored entry of `identity`, tombstone included.
fn read_record(env: &Env, identity: &BytesN<32>) -> Option<Record> {
    env.storage().persistent().get(identity)
}

fn read_stats(env: &Env) -> Stats {
    env.storage().instance().get(&STATS_KEY).unwrap_or_default()
}

#[cfg(test)]
mod test;
