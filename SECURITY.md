# Security policy

This policy covers the KeptexSyncRegistry Soroban contract in this repository:
`src/lib.rs`, its tests, the shared vectors and the two scripts in `scripts/`.
The specification is [docs/LEDGER-SYNC.md](docs/LEDGER-SYNC.md).

## Status

- Deployed on the Stellar testnet only (contract `CAPGBXSCUX2JHGWJ232KS24ROXMDOXDML6DMZINRFN3IKX7JNYEXPCJY`, 2026-11-12), with demonstration writes. Not deployed on Mainnet. The testnet is reset from time to time.
- Internal audit on 2026-11-11; its findings are summarised in the
  [README](README.md) (Measured costs, Relayer requirements, Threat model).
- No third-party audit yet. One will be done before any Mainnet deployment.

## Reporting a vulnerability

**Please report privately, not through public issues.**

- Email `security@keptex.com` (if the dedicated mailbox is not live yet,
  `contact@keptex.com` with `[SECURITY]` in the subject).
- First response within 7 calendar days; coordinated disclosure within 90 days
  of acknowledgement, negotiable for issues that need downstream coordination.
- Reporters are credited unless they ask to stay anonymous.

Please include the affected commit, a description of the impact and a minimal
reproduction, ideally a failing test in `src/test.rs`.

## In scope

- Writing, replacing or removing an identity's record without its Ledger
  Identity signature.
- Replaying a signed call (across roles, contracts, networks, or after a removal
  or an archival).
- Locking an identity, or making it diverge from the specification.
- Counter manipulation beyond what the README documents (inflating
  `total_identities` or `total_publishes` costs fees and rent; `total_returning`
  costs a second publish at least a day later).
- Divergence between the contract and the shared vectors or the specification.

## Out of scope

- The relayer, the RPC providers and the client applications, which are not in
  this repository; the client packages are covered by the policy of
  [Keptex/engine](https://github.com/Keptex/engine).
- The Soroban host and the Stellar network themselves.
- What the specification declares public: the identity pseudonym, the times and
  sequences of writes, the envelope size class, and the encrypted envelopes kept
  in the ledger history after a removal.
