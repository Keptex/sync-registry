#!/usr/bin/env bash
# Reads the KeptexSyncRegistry entry of one Ledger Identity. Read-only: no
# transaction is signed or submitted.
#
# Usage:
#   scripts/read-entry.sh <network> <contract-id> <identity-hex> [source-account]
#
#   <network>         a network known to the stellar CLI (testnet, futurenet,
#                     local, or a configured mainnet entry: reading is safe).
#   <contract-id>     the contract address, C...
#   <identity-hex>    the 32-byte Ledger Identity, 64 hexadecimal characters.
#   [source-account]  optional. Without it, the entry is read directly from
#                     the ledger (getLedgerEntries through `stellar contract
#                     read`), which is what the Sync Client does. With it, the
#                     contract's `get`, `last_seq` and `stats` are also called through
#                     simulation (`--send=no`), which needs an existing
#                     account as the simulated source; nothing is submitted.
#
# Storage key of an entry: ScVal::Bytes(identity), persistent durability.
# Value: ScMap { created_at: u64, envelope: Bytes, returned: bool, seq: u64,
# updated_at: u64 }; an empty envelope is a removal tombstone whose seq is the
# last accepted sequence.
set -euo pipefail

usage() {
  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

[[ $# -ge 3 && $# -le 4 ]] || usage
NETWORK="$1"
CONTRACT_ID="$2"
IDENTITY="$(tr '[:upper:]' '[:lower:]' <<<"$3")"
SOURCE="${4:-}"

[[ "$CONTRACT_ID" =~ ^C[A-Z2-7]{55}$ ]] || { echo "error: '$CONTRACT_ID' is not a contract strkey" >&2; exit 2; }
[[ "$IDENTITY" =~ ^[0-9a-f]{64}$ ]] || { echo "error: identity must be 64 hexadecimal characters" >&2; exit 2; }
command -v stellar >/dev/null 2>&1 || { echo "error: 'stellar' not found in PATH" >&2; exit 1; }

# ScVal::Bytes(identity) as base64 XDR, built offline by the CLI.
KEY_XDR="$(stellar xdr encode --type ScVal <<<"{\"bytes\":\"$IDENTITY\"}")"

echo "==> ledger entry (getLedgerEntries), key $KEY_XDR"
stellar contract read --network "$NETWORK" --id "$CONTRACT_ID" \
  --durability persistent --key-xdr "$KEY_XDR" --output json

if [[ -n "$SOURCE" ]]; then
  echo "==> get (simulation)"
  stellar contract invoke --id "$CONTRACT_ID" --source-account "$SOURCE" --network "$NETWORK" --send=no \
    -- get --identity "$IDENTITY"
  echo "==> last_seq (simulation)"
  stellar contract invoke --id "$CONTRACT_ID" --source-account "$SOURCE" --network "$NETWORK" --send=no \
    -- last_seq --identity "$IDENTITY"
  echo "==> stats (simulation)"
  stellar contract invoke --id "$CONTRACT_ID" --source-account "$SOURCE" --network "$NETWORK" --send=no \
    -- stats
fi
