# KeptexSyncRegistry

The on-chain half of Ledger Sync: a Soroban contract that stores one encrypted metadata envelope per Ledger Identity. A write is authorised only by an Ed25519 signature of that identity, verified inside the contract over a payload bound to this contract, to the identity and to exactly the next sequence number. The contract knows neither the user, nor their wallet, nor the content of the envelope; it only enforces the envelope's outer shape.

- Normative specification: [`docs/LEDGER-SYNC.md`](docs/LEDGER-SYNC.md) v1, sections 3, 4, 5, 6 (envelope shape), 7 and 8. The TypeScript side (`@keptex/ledger-sync`, in [Keptex/engine](https://github.com/Keptex/engine)) implements the same payloads independently; [`test-vectors.json`](test-vectors.json) is the shared check.
- No administrator, no upgrade entry point, no constructor. A next version is a new contract.
- Status: built and tested, **deployed on testnet** (`CAPGBXSCUX2JHGWJ232KS24ROXMDOXDML6DMZINRFN3IKX7JNYEXPCJY`, 2026-11-12, see Testnet deployment), not deployed on Mainnet.
- Audit: an internal audit on 2026-11-11. Findings: F1, an inflated sequence from a lying read could freeze an identity at `u64::MAX`; F2, cheap inflation of the counters; F3, the published cost ignored Mainnet's 120-day minimum time to live; F4, 20 non-canonical public key encodings that the host decodes were refused by the TypeScript client; NV-1, the relayer budget can be drained by fresh identities. F1, F3 and F4 are fixed in this version (F4 on the client side, in `@keptex/stellar-root`); F2 and NV-1 are mitigated by the on-chain envelope format, the `total_returning` counter and the relayer requirements below. No third-party audit yet.

## Interface

```rust
pub fn publish(env: Env, identity: BytesN<32>, seq: u64, envelope: Bytes, sig: BytesN<64>) -> Result<(), Error>
pub fn remove(env: Env, identity: BytesN<32>, seq: u64, sig: BytesN<64>) -> Result<(), Error>
pub fn get(env: Env, identity: BytesN<32>) -> Option<Record>  // Record { created_at, envelope, returned, seq, updated_at }
pub fn last_seq(env: Env, identity: BytesN<32>) -> u64
pub fn stats(env: Env) -> Stats                               // Stats { total_identities, total_publishes, total_returning }
```

| Function | Behaviour |
|---|---|
| `publish` | Envelope in the section 6 shape: first byte `0x01`, length `33 + 1024 * k` with `1 <= k <= 15` (1 057 to 15 393 bytes, within the absolute bound of 16 384). `seq` exactly `last_seq + 1` (1 for the first write). Signature verified with `env.crypto().ed25519_verify` over the publish payload rebuilt on-chain. Writes the record, extends its TTL, increments `total_publishes` and, on the identity's first write, `total_identities`; the first publish made at least 86 400 seconds after `created_at` sets `returned` and increments `total_returning`. Emits `SyncPublished`. |
| `remove` | Same exact-increment rule, signature over the remove payload. Deletes the envelope and keeps the sequence, `created_at` and `returned` as a tombstone; emits `SyncRemoved`. Refused with `NotFound` if there is no published envelope. |
| `get` | The published record, or `None` if the identity never published or its envelope was removed. |
| `last_seq` | The last sequence ever accepted (publish or remove), or 0. The next write, from any device, must use `last_seq + 1` (specification, section 7). |
| `stats` | Cumulative counters. |

Anyone may submit a valid signed call: there is no `require_auth`, and the relayer that pays the fees is a convenience, not an authority.

### Sequence rule

The contract accepts only `seq == last_seq + 1`, for `publish` and `remove` alike. A signed call with an inflated sequence, for instance `u64::MAX` obtained from a lying read, is simply refused, so it can no longer freeze an identity; a signed call that a relayer or an RPC withholds can only land if nothing was written since it was signed. Sequences therefore have no gaps.

### Signed payloads

All integers big-endian, tags UTF-8 without terminator, signature Ed25519 over the raw bytes (no pre-hash):

```
publish: "keptex.sync.publish.v1" || contract (40) || identity (32) || seq (u64, 8) || SHA-256(envelope) (32)
remove:  "keptex.sync.remove.v1"  || contract (40) || identity (32) || seq (u64, 8)
contract = 00000012 || 00000001 || contract id (32)     (ScVal::Address(Contract) in XDR)
```

`contract` is what `env.current_contract_address().to_xdr(&env)` returns; a test asserts the 40-byte shape and prefix.

### Errors

| Code | Name | Meaning |
|---|---|---|
| 1 | `EnvelopeEmpty` | `publish` with an empty envelope |
| 2 | `EnvelopeTooLarge` | envelope longer than 16 384 bytes |
| 3 | `SequenceZero` | `seq` is 0 |
| 4 | `SequenceMismatch` | `seq` is not `last_seq + 1` |
| 5 | `NotFound` | `remove` with no published envelope (never published, or already removed) |
| 6 | `EnvelopeMalformed` | envelope not in the section 6 shape (first byte, or length not `33 + 1024 * k` with `1 <= k <= 15`) |

A forged, mismatched or replayed-across-roles signature is not a typed error: `ed25519_verify` makes the host abort the invocation with `Error(Crypto, InvalidInput)` ("failed ED25519 verification", or "invalid ed25519 public key" when `identity` is not a curve point). The host verifies with `ed25519-dalek`'s `verify_strict`. Cheap checks (envelope, sequence, presence) run before the signature, so a call that fails several checks reports the first cheap one.

### Events

| Event | Topics | Data |
|---|---|---|
| `SyncPublished` | `Symbol("sync_published")`, `Bytes(identity)` | map `{ envelope_len: u32, seq: u64 }` |
| `SyncRemoved` | `Symbol("sync_removed")`, `Bytes(identity)` | map `{ seq: u64 }` |

### Storage layout

Readable by anyone with `getLedgerEntries`, without going through Keptex:

| Entry | Key | Value |
|---|---|---|
| persistent, one per identity | `ScVal::Bytes(identity)` (the 32 raw bytes) | `ScMap { created_at: u64, envelope: Bytes, returned: bool, seq: u64, updated_at: u64 }` (`Record`, keys in that order) |
| instance | `Symbol("stats")` | `ScMap { total_identities: u64, total_publishes: u64, total_returning: u64 }` |

The same persistent entry carries the envelope and the last accepted sequence. After a `remove` it remains as a tombstone with an **empty envelope** and the removal's `seq`: a raw ledger read must treat an empty envelope as "removed" (a published envelope is never empty). `get` returns `None` for it and `last_seq` returns its sequence. `created_at` and `updated_at` are ledger timestamps in Unix seconds.

`scripts/read-entry.sh` builds the key with `stellar xdr encode --type ScVal` (`{"bytes":"<identity hex>"}`), for example `AAAADQAAACC…`.

## Time to live and archival

| Constant | Value | Effect |
|---|---|---|
| `RECORD_TTL_EXTEND_TO` | 518 400 ledgers (30 days at 5 s) | every accepted write extends the identity's entry to at least 30 days |
| `RECORD_TTL_THRESHOLD` | 501 120 ledgers (29 days) | the extension only happens below this, so at most once a day |
| `INSTANCE_TTL_EXTEND_TO` | 518 400 ledgers | same for the instance and the Wasm code |
| `INSTANCE_TTL_THRESHOLD` | 501 120 ledgers | idem |

**The network minimum dominates.** A new or restored persistent entry starts at the network's `min_persistent_ttl`, which on Mainnet is 2 073 600 ledgers, **120 days** (read on 2026-11-11). The first publish of an identity therefore pays 120 days of rent, and the 30-day extension has no effect until the remaining TTL falls under 29 days, about 91 days after creation or restoration; it only matters for entries written regularly after that, or if the network lowers its minimum. Both constants are clamped to the network's maximum entry TTL (180 days on Mainnet). The relayer extends active entries beyond that with `ExtendFootprintTTLOp`; the test `network_minimum_ttl_dominates_the_first_months` reproduces the Mainnet behaviour.

**After archival nothing is reset.** A persistent entry whose TTL runs out is archived, never deleted. Since protocol 23 (CAP-66) a transaction that touches an archived persistent entry restores it automatically (rent is charged as for a new entry, with the network minimum TTL), and RPC simulation marks it for restoration; the host's recording mode used by the tests does the same. The tombstone, and the replay protection it carries, survives archival: `last_seq` never falls back to 0 and an old signed publish stays refused (`archived_entry_is_restored_never_reset`). A client that reads an archived entry directly with `getLedgerEntries` may need the relayer to restore it first (`RestoreFootprintOp`) or to rely on the next publish doing it.

## Measured costs

### Rent at the Mainnet floor rate (internal audit, 2026-11-11)

Source: internal audit of the contract, 2026-11-11, with the Mainnet settings read that day (`stellar network settings`). The rent rate is computed by the host from the size of the Soroban state: with an average state of 1.64e9 bytes against a target of 3e9, the formula goes below its floor, so the network charges the **floor of 1 000 stroops per KB**. It stays there while the state is under about 2.0e9 bytes and rises to 10 000 at the target. Rent for an entry of `size` bytes over `ledgers` ledgers is `ceil(size × 1 000 × ledgers / (1 024 × 1 215))`, plus 1 271 stroops per TTL extension.

Audited version (entry = envelope + 188 bytes), rent only:

| Envelope | Entry | 30 days | 120 days (paid at creation) | 1 year |
|---|---:|---:|---:|---:|
| 1 KiB | 1 212 B | 0.0505 XLM | 0.2020 XLM | 0.6144 XLM |
| 2 KiB | 2 236 B | 0.0932 XLM | 0.3727 XLM | 1.1335 XLM |
| 4 KiB | 4 284 B | 0.1785 XLM | 0.7140 XLM | 2.1717 XLM |
| 16 KiB | 16 572 B | 0.6905 XLM | 2.7620 XLM | 8.4011 XLM |

Full resource fee of a first publish measured by the audit: 2 026 602, 3 733 721, 7 147 961 and 27 633 398 stroops (0.20, 0.37, 0.71 and 2.76 XLM).

This version adds `created_at` and `returned` to the record (entry = envelope + 247 bytes) and only accepts the section 6 sizes. Same parameters, measured by `cost_of_publishes_up_to_the_largest_envelope` on the release Wasm:

| Envelope | Entry | 30 days | 120 days | 1 year | First publish, resource fee |
|---|---:|---:|---:|---:|---:|
| 1 057 B (k = 1) | 1 304 B | 0.0543 XLM | 0.2173 XLM | 0.6611 XLM | 2 180 064 stroops (0.218 XLM) |
| 2 081 B (k = 2) | 2 328 B | 0.0970 XLM | 0.3880 XLM | 1.1802 XLM | 3 887 184 stroops (0.389 XLM) |
| 4 129 B (k = 4) | 4 376 B | 0.1823 XLM | 0.7293 XLM | 2.2184 XLM | 7 301 424 stroops (0.730 XLM) |
| 15 393 B (k = 15) | 15 640 B | 0.6517 XLM | 2.6067 XLM | 7.9286 XLM | 26 079 742 stroops (2.608 XLM) |

A replacing publish pays no rent while the size does not grow: 11 824 stroops for 15 393 bytes, 5 469 for 1 057 bytes; a `remove` costs 2 770 stroops (resource fees, Mainnet schedule). Add the transaction size and history fees (203 + 2 029 stroops per KB of transaction, about 35 000 stroops for a 15 393-byte envelope) and the inclusion fee (100 stroops minimum). The figures are a snapshot: rent scales with the state-size rate.

### Why the SDK's own estimate is far higher

`env.cost_estimate().fee()` in `soroban-sdk` 29.0.1 is deliberately pessimistic and was the source of the figures previously published here (8.3 XLM for a 16 KiB first publish):

1. it prices rent at **12 000 stroops per KB**, an intentional overestimate written in the SDK, against the 1 000 the network charges today: a factor of 12 on rent;
2. its other rates are a Mainnet snapshot of 2026-07-10 (for example 7 stroops per 10 000 instructions and 875 per KB written, against 3 and 437 now);
3. the test ledger defaults to a minimum persistent TTL of 4 096 ledgers, so a test that does not set Mainnet's 120 days measures the contract's 30-day extension instead of the rent a real first publish pays.

The cost test prints both: the Mainnet estimate computed with `soroban-env-host`'s own `estimate_fees` and the Mainnet schedule above, and the SDK estimate (313 M stroops for the 15 393-byte first publish, twelve times the real figure).

### Budget

| Invocation (release Wasm, 8 764 bytes) | CPU instructions | Memory bytes |
|---|---:|---:|
| First publish of an identity, 15 393 B | 1 812 178 | 1 351 443 |
| Replacing publish, 15 393 B | 1 837 730 | 1 383 760 |
| First publish of an identity, 1 057 B | 1 016 869 | 1 293 283 |
| `remove` | 932 669 | 1 288 331 |

Under 0.5 % of the 400 000 000 instructions allowed per transaction; the largest entry (15 640 bytes) is far under the 65 536-byte entry limit.

## Relayer requirements

The contract cannot tell a real user from a fake one: an identity is deliberately unlinked from any wallet, and a key pair costs nothing. The relayer pays for every write it submits, and an identity's first publish (or the restoration of an archived entry) prepays 120 days of rent, up to 2.6 XLM for the largest envelope. A per-identity limit does nothing against fresh identities. Before the relayer pays for anything on Mainnet:

- **Global cap on creations.** A ceiling on new identities per hour and per day, a separate budget for creations and for updates, and a circuit breaker that stops creations when the budget is spent.
- **Size cap on a first publish.** For example k ≤ 2 (2 081 bytes) for the first write of an identity; larger envelopes only once the identity has `returned`.
- **Costlier fakes.** Optionally an anonymous per-installation token or a small proof of work for creations.
- **Extensions.** Extend the TTL only of identities that have written again (`returned`, or a recent `updated_at`); restorations follow the creation caps.
- **Checks before paying.** Verify the signature off-chain, check `seq == last_seq + 1` and the envelope shape, simulate, and only then submit.
- **Publication.** Publish the relayer's source account and the script that computes the public counters.

What a reviewer can verify alone, without trusting Keptex:

1. **Contract and build.** The contract ID and a SEP-55 verified build: the Wasm hash on chain matches the build of this source, so the counters have the published semantics and no one can change them (no administrator, no upgrade).
2. **Events.** `getEvents` filtered by the contract ID (a look-alike contract can emit the same event names). From them: distinct identities, identities with at least two publishes on distinct days, identities active over 30 days, cohorts and bursts per ledger, all comparable with `stats`.
3. **Fee payers.** The share of transactions paid by the relayer against direct submissions. One account creating many identities, or one invocation publishing for several identities (a contract-to-contract call, which the client never makes), signals inflation.
4. **Envelope sizes.** `envelope_len` in the events, or the entries themselves with `getLedgerEntries`; the shape is enforced on chain, so only the size distribution is informative.
5. **Spend.** The relayer account's XLM spending, consistent with the announced counts.

The counter to trust most is `total_returning`: inflating it costs two publishes at least a day apart per fake identity, the first of them at least 0.218 XLM of resource fee today, mostly prepaid rent. Retention computed from the events (identities writing again on a later day) is the defensible metric; the cumulative `total_identities` is not.

## Threat model

From section 13 of the [technical architecture](https://github.com/Keptex/docs/blob/main/TECHNICAL-ARCHITECTURE.md), the rows that concern the contract, updated with the internal audit of 2026-11-11. Attacker: controls every argument, the order and timing of transactions, every account except the signing ones, can deploy look-alike contracts and shape the ledger state.

| Threat | Vector | Response in the contract | Tests |
|---|---|---|---|
| Spoofing | Forged signature on `publish` or `remove` | `ed25519_verify` (strict) over a payload rebuilt on-chain from the call's own arguments | `invalid_signature_is_refused`, `signature_by_another_identity_is_refused`, `small_order_identity_is_refused`, randomised alterations |
| Spoofing | Replay of a signed call, withheld call | exact increment of `seq` per identity, tombstone kept after `remove`, including through archival | `sequence_jumps_are_refused`, `withheld_signed_call_is_refused_after_honest_writes`, `old_publish_cannot_be_replayed_after_remove`, `archived_entry_is_restored_never_reset` |
| Denial of service | Inflated sequence from a lying read (`u64::MAX`), which froze an identity under the earlier "strictly greater" rule (audit F1) | only `last_seq + 1` is accepted | `inflated_sequence_from_a_lying_read_cannot_freeze_an_identity`, `first_write_must_use_sequence_one` |
| Spoofing | Replay across roles or contracts | distinct tags for publish and remove; the contract address, which includes the network, is inside the payload | `publish_signature_cannot_be_replayed_as_remove_and_conversely`, `signature_for_another_contract_is_refused` |
| Tampering | Envelope altered by a relayer or in transit | SHA-256 of the envelope inside the signed payload; AES-256-GCM with the identity and sequence in the AAD on the client side | `tampered_envelope_is_refused`, randomised alterations |
| Repudiation | Disputed write | one `SyncPublished` or `SyncRemoved` event per accepted write, `stats` counters in contract state | `publish_emits_sync_published_with_envelope_length`, `remove_emits_sync_removed`, `stats_count_identities_once_and_every_publish` |
| Information disclosure | Reading the ledger | the contract only ever holds the encrypted, padded envelope; identity unlinked to the wallet | (client side) |
| Information disclosure | Harvest now, decrypt later: every envelope archived, opened once the wallet key can be recovered | none in the contract, by design: the history of the chain is permanent and the contract cannot hide it; the defence is the client's key derivation (random Secret Key only, section 9 of the specification) | (client side, `second-factor.test.ts`) |
| Denial of service | Spam, oversized or junk writes, counter inflation (audit F2) | section 6 shape enforced, so a fake identity costs as much as a real one; whoever submits pays fees and rent; `total_returning` needs a second publish a day later; relayer caps (see above) | `envelope_format_bounds`, `format_rule_matches_the_specification`, `returning_*` |
| Denial of service | Archived entry, unavailable relayer | automatic restoration on the next write; reads need neither the relayer nor a transaction | `archived_entry_is_restored_never_reset` |
| Elevation of privilege | Takeover of the contract | no administrator, no upgrade, no constructor; the contract never calls `require_auth` and holds no funds | `anyone_may_submit_a_valid_signed_call` |
| Elevation of privilege | Compromised relayer account | can only pay for transactions; cannot write without an identity signature | all signature tests |

What remains visible on the ledger: that an identity exists, the size class of its envelope, the times of its writes and of a removal. A removal does not erase history: every earlier version of the envelope stays readable, encrypted, in the history of the chain, and no contract can change that. The contract sees an identity, a sequence and an opaque envelope; it protects the integrity of the write (who may write, in which order), not the confidentiality of the content, which rests entirely on the client's key derivation. Long-term confidentiality against "harvest now, decrypt later" therefore holds only for identities derived from a vault with a random Secret Key (second-factor mode); see [LEDGER-SYNC.md section 9](docs/LEDGER-SYNC.md). A client should confirm a `remove` by reading the tombstone back, since a relayer can withhold the call without saying so.

Known limits, none of which breaks a guarantee above:

- **Racing devices.** Two devices signing the same `seq` race; one call fails, that device reads `last_seq` again and re-encrypts for the new sequence (section 7).
- **Instance counters are a shared write.** Every `publish` writes the instance entry (`stats`), so publishes serialise against each other. Acceptable at the expected volume; a future version could derive the counters from events.
- **Non-canonical public key encodings.** Like `ed25519-dalek`, the host decodes a public key whose y coordinate is encoded as y + p (twenty such encodings decode to valid points of mixed order). Signing for one requires a discrete logarithm, so no one can use it; the specification (section 1) now describes this decoding.
- **Address encoding.** If a future SDK changed `Address::to_xdr`, every signature would fail: the contract fails closed.

## Build and verification

Toolchain pinned in `rust-toolchain.toml` (Rust 1.93.0, target `wasm32v1-none`), `stellar` CLI 27.0.0.

```sh
stellar contract build --locked          # optimised Wasm in target/wasm32v1-none/release/keptex_sync_registry.wasm
cargo test --locked                      # 41 tests; the cost test also measures the Wasm if it is built
cargo test cost -- --nocapture           # print the measured budgets and fees
cargo clippy --locked --all-targets -- -D warnings
SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2=1 cargo clippy --locked --target wasm32v1-none --release -- -D warnings
cargo audit                              # .cargo/audit.toml documents the one ignored advisory
KEPTEX_WRITE_VECTORS=1 cargo test shared_vectors_file_is_up_to_date   # rewrite test-vectors.json
```

Release Wasm on 2026-11-11: 8 764 bytes, sha256 `94ba633e149c61e33299e3d0344a64dad3640e26c033c47c8c14b1bb733995a8`.

`test-vectors.json` is recomputed by the tests from the inputs of section 8 (HMAC-SHA-256, SHA-256 and Ed25519 from `hmac`, `sha2` and `ed25519-dalek`) and compared byte for byte with the committed file. The section 8 envelope is not in the section 6 shape, so another test checks that the contract refuses it with `EnvelopeMalformed` even though its signature is valid, then publishes a formatted envelope (`formattedEnvelope`, taken from the `@keptex/ledger-sync` vectors) with signatures computed here, and removes it with the section 8 remove signature.

`cargo audit` ignores two advisories, both reached only on the host target (the tests) and absent from the `wasm32v1-none` build: RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5, through the test host's `k256` and `p256`, no fix within `soroban-sdk` 29.0.1) and RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3 and 5.0.0, AVX-512 backend, through `soroban-env-host` and the tests' `ed25519-dalek`). Reported as warnings, which do not fail the run: `paste` and `chrono` (unmaintained) and `heapless` 0.8.0 (unsound, through `stellar-strkey` in `soroban-sdk`). The reasons are in [`.cargo/audit.toml`](.cargo/audit.toml).

### SDK version

`soroban-sdk` is pinned to **29.0.1**, whose environment interface is protocol 29. On 2026-11-11 the testnet runs protocol 30 and Mainnet protocol 29: a protocol 29 contract deploys on both, whereas 30.0.0 exists only as a release candidate and its Wasm would be refused by Mainnet until it upgrades. Scout (CoinFabrik `cargo-scout-audit`) announces support up to `soroban-sdk` 28; 29.0.1 is one major version ahead, see below.

### Static analysis (Scout)

Not run successfully yet. On 2026-11-11, `cargo install cargo-scout-audit` (0.3.17) did not complete within a 15-minute budget, and the locally installed 0.3.16 stopped before analysing anything: it compiles the crate for `wasm32-unknown-unknown` with its pinned `nightly-2025-08-07` toolchain (Rust 1.91), and the build script of `soroban-sdk` 29.0.1 refuses that target from Rust 1.82 onwards (`reference-types` and `multi-value` are enabled there; the supported target is `wasm32v1-none`). The SDK's build script also requires the `SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2` marker that `stellar contract build` sets on wasm targets.

Until a Scout release builds Soroban crates for `wasm32v1-none`, the static checks in CI are `cargo clippy -D warnings` on both targets and `cargo audit`. The code avoids the patterns Scout's detectors look for: no `unwrap` or `expect` in the contract, saturating counters, checked sequence arithmetic, `overflow-checks = true` in the release profile, no `require_auth`, no cross-contract call, no upgrade path, bounded input size. A Scout step will be added to `.github/workflows/ci.yml` once a supported version runs.

## Deployment

Deployed on testnet only (see Testnet deployment below). Two scripts, both run against the testnet:

- `scripts/deploy-testnet.sh <testnet|futurenet|local> [source-identity]` creates or reuses a stellar CLI identity funded by friendbot, builds, deploys, signs a demonstration publish (a random 1 057-byte envelope in the section 6 shape) with a throwaway Ledger Identity (random seed in a private temporary directory, or `KEPTEX_DEMO_SEED_FILE`), submits it and reads it back. Any other network name, Mainnet included, is refused, and so is a name whose effective passphrase in the stellar CLI configuration is not that network's own (the Mainnet passphrase explicitly), as well as `STELLAR_RPC_URL` or `STELLAR_NETWORK_PASSPHRASE` overrides. `KEPTEX_DEPLOY_DRY_RUN=1` stops right after this guard, with no network call.
- `scripts/read-entry.sh <network> <contract-id> <identity-hex> [source-account]` reads an identity's entry with `getLedgerEntries` (no transaction), and optionally calls `get`, `last_seq` and `stats` through simulation.

The demonstration signer is `examples/sign_payload.rs` (`cargo run --example sign_payload -- publish <contract> <seq> <envelope-hex> <seed-file>`), a test tool only; it refuses an envelope outside the section 6 shape. Before Mainnet: a SEP-55 verified build linking the source to the deployed Wasm hash.

## Testnet deployment

Deployed on the Stellar **testnet** on 2026-11-12. Not deployed on Mainnet.

| | |
|---|---|
| Network | testnet (`Test SDF Network ; September 2015`, public RPC `https://soroban-testnet.stellar.org`) |
| Contract | `CAPGBXSCUX2JHGWJ232KS24ROXMDOXDML6DMZINRFN3IKX7JNYEXPCJY` ([explorer](https://stellar.expert/explorer/testnet/contract/CAPGBXSCUX2JHGWJ232KS24ROXMDOXDML6DMZINRFN3IKX7JNYEXPCJY)) |
| Wasm hash | `94ba633e149c61e33299e3d0344a64dad3640e26c033c47c8c14b1bb733995a8` (8 764 bytes), the hash of the build from this repository (`stellar contract build --locked`), checked against the Wasm fetched from the ledger |
| Deployment transaction | [`386fb18c...acadb`](https://stellar.expert/explorer/testnet/tx/386fb18c05a4f5cc50bb4b9afdeee364f0454df7d1fcdb6453f7f8aadb0acadb) (Wasm upload: [`21d8aa7b...d295`](https://stellar.expert/explorer/testnet/tx/21d8aa7b7acc6d1243754aa725fd46cdefd17919fa0203e056e88a4e22b9d295)) |
| Demonstration publish, seq 1 | [`fd386fcc...724d`](https://stellar.expert/explorer/testnet/tx/fd386fcc4447a35afde9d2862899dfe1db9f1321f7da8154b9814d051577724d), 1 057-byte envelope |
| Demonstration publish, seq 2 (replacement) | [`3163b597...d4d8`](https://stellar.expert/explorer/testnet/tx/3163b5974e161173ddc35e736b440ff3dec2b127199639dea48194ca96e1d4d8), 2 081-byte envelope |
| Demonstration Ledger Identity | `03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8`, derived from the public test seed `000102...1f` (bytes 0 to 31); it has no link with any wallet |

The writes above are demonstrations signed by a test identity, **not users**: they are not traction and say nothing about usage. The envelopes are test content, with no real data. State read on 2026-11-12: `last_seq` of the demonstration identity is 2, `stats()` returns `{"total_identities":1,"total_publishes":2,"total_returning":0}`, and the two `sync_published` events are visible with `getEvents`.

Read it without any account of yours:

```
stellar contract invoke --id CAPGBXSCUX2JHGWJ232KS24ROXMDOXDML6DMZINRFN3IKX7JNYEXPCJY --network testnet --source-account <any funded testnet account> --send=no -- stats
scripts/read-entry.sh testnet CAPGBXSCUX2JHGWJ232KS24ROXMDOXDML6DMZINRFN3IKX7JNYEXPCJY 03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8
```

The testnet is reset from time to time by the Stellar Development Foundation: the contract and its entries will then disappear and it will have to be deployed again (new address). The mainnet is the place where the grant metric will be read, not this deployment.

Measured on testnet, to compare with the Mainnet estimates of the section above: the first publish (1 057 bytes) was charged 1.9486 XLM (19 486 479 stroops), a replacement with a 2 081-byte envelope 0.0438 XLM (437 645 stroops). The first publish is high because it also paid, once, for extending the time to live of the contract instance and of its Wasm, which a fresh deployment holds at the testnet minimum of 120 960 ledgers (about 7 days; 120 days on Mainnet). Simulated afterwards for a new identity, the resource fee is 0.0639 XLM for 1 057 bytes and 0.7549 XLM for 15 393 bytes, with the testnet's 7-day minimum, so these figures are not comparable with the Mainnet 120-day estimates and the cost of a first publish on Mainnet remains the estimate of the section above until it is measured there.

## Repository layout

| Path | Content |
|---|---|
| `src/lib.rs` | The contract |
| `src/test.rs` | Unit, negative, randomised, shared-vector and cost tests |
| `test-vectors.json` | Shared vectors of section 8, recomputed by the tests |
| `testdata/sync-envelope-vector.hex` | A formatted envelope from the `@keptex/ledger-sync` vectors |
| `examples/sign_payload.rs` | Test signer used by the deployment script |
| `scripts/` | `deploy-testnet.sh` and `read-entry.sh` (see Deployment) |
| `docs/LEDGER-SYNC.md` | The normative specification, identical to the copy in Keptex/engine |
| `.github/workflows/ci.yml` | Build, clippy on both targets, `cargo audit`, tests |

The source comments and the metadata of `test-vectors.json` name the specification `LEDGER-SYNC.md`, published here as [`docs/LEDGER-SYNC.md`](docs/LEDGER-SYNC.md). The outputs of `test-vectors.json` are byte-identical to those of `packages/ledger-sync/test-vectors.json` in Keptex/engine (compared on 2026-11-11); no CI step compares the two repositories yet.

## Licence

Apache License 2.0, see [LICENSE](LICENSE). The client packages in [Keptex/engine](https://github.com/Keptex/engine) are under a different licence (PolyForm Noncommercial 1.0.0). Security reports: see [SECURITY.md](SECURITY.md).
