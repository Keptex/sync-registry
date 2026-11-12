#!/usr/bin/env bash
# Deploys KeptexSyncRegistry to a test network, then submits one demonstration
# publish signed by a throwaway test Ledger Identity.
#
# Usage:
#   scripts/deploy-testnet.sh <network> [source-identity]
#
#   <network>          a network known to the stellar CLI: testnet, futurenet
#                      or local. Any other value, mainnet included, is refused,
#                      and so is a name whose configured passphrase is not that
#                      network's own (the Mainnet passphrase explicitly).
#   [source-identity]  name of the stellar CLI identity that deploys and pays
#                      the fees (default: keptex-sync-test). If it does not
#                      exist it is generated and funded through friendbot.
#
# Environment:
#   KEPTEX_DEMO_SEED_FILE  file holding the 32-byte seed (64 hex characters)
#                          of the demo Ledger Identity. If unset, a random
#                          seed is written to a private temporary directory
#                          that is deleted on exit. If set and missing, it is
#                          created with mode 600 so that the demo identity can
#                          be reused (for example to sign a remove later).
#   KEPTEX_DEPLOY_DRY_RUN  if set to 1, stop right after the network guard,
#                          before any key, build, network call or deployment.
#
# No key is hard-coded: the deployer key lives in the stellar CLI keystore and
# the demo identity seed comes from /dev/urandom. The demo envelope is random
# bytes in the section 6 shape (0x01, 1 057 bytes); it carries no user data.
set -euo pipefail

usage() {
  sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

[[ $# -ge 1 && $# -le 2 ]] || usage
NETWORK="$1"
SOURCE="${2:-keptex-sync-test}"

refuse() {
  echo "error: $*" >&2
  exit 2
}

TESTNET_PASSPHRASE="Test SDF Network ; September 2015"
FUTURENET_PASSPHRASE="Test SDF Future Network ; October 2022"
LOCAL_PASSPHRASE="Standalone Network ; February 2017"
MAINNET_PASSPHRASE="Public Global Stellar Network ; September 2015"

case "$NETWORK" in
  testnet) EXPECTED_PASSPHRASE="$TESTNET_PASSPHRASE" ;;
  futurenet) EXPECTED_PASSPHRASE="$FUTURENET_PASSPHRASE" ;;
  local) EXPECTED_PASSPHRASE="$LOCAL_PASSPHRASE" ;;
  *) refuse "refusing network '$NETWORK'; this script only targets testnet, futurenet or local" ;;
esac

for tool in stellar cargo od tr awk sort; do
  command -v "$tool" >/dev/null 2>&1 || { echo "error: '$tool' not found in PATH" >&2; exit 1; }
done

# The name alone is not enough: an alias called "testnet" could point at
# Mainnet. Environment overrides could also bypass the named configuration.
for var in STELLAR_NETWORK_PASSPHRASE STELLAR_RPC_URL; do
  [[ -z "${!var:-}" ]] || refuse "unset $var: the network must come from the named configuration only"
done

# Effective passphrase of the named network, read from the local stellar CLI
# configuration (no network call).
PASSPHRASES="$(stellar network ls --long | awk -v name="$NETWORK" '
  /^Name: / { current = substr($0, 7) }
  /^Network passphrase: / && current == name { print substr($0, 21) }' | sort -u)"
case "$(grep -c . <<<"$PASSPHRASES" || true)" in
  0) refuse "network '$NETWORK' is not configured in the stellar CLI" ;;
  1) ;;
  *) refuse "network '$NETWORK' is configured with several passphrases: $(tr '\n' '|' <<<"$PASSPHRASES")" ;;
esac
[[ "$PASSPHRASES" != "$MAINNET_PASSPHRASE" ]] ||
  refuse "network '$NETWORK' resolves to the Mainnet passphrase; refusing"
[[ "$PASSPHRASES" == "$EXPECTED_PASSPHRASE" ]] ||
  refuse "network '$NETWORK' has passphrase '$PASSPHRASES', expected '$EXPECTED_PASSPHRASE'"
echo "==> network guard passed: $NETWORK ($PASSPHRASES)"

if [[ "${KEPTEX_DEPLOY_DRY_RUN:-}" == "1" ]]; then
  echo "dry run: stopping before any key, build, network call or deployment"
  exit 0
fi

CRATE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$CRATE_DIR"
WASM="target/wasm32v1-none/release/keptex_sync_registry.wasm"

WORK_DIR="$(mktemp -d)"
chmod 700 "$WORK_DIR"
trap 'rm -rf "$WORK_DIR"' EXIT

random_hex() {
  od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'
}

# 1. Deployer identity, funded by friendbot on first use.
if stellar keys address "$SOURCE" >/dev/null 2>&1; then
  echo "==> using existing identity '$SOURCE'"
else
  echo "==> generating identity '$SOURCE' and funding it through friendbot ($NETWORK)"
  stellar keys generate "$SOURCE" --network "$NETWORK" --fund
fi
echo "    deployer: $(stellar keys address "$SOURCE")"

# 2. Release build, optimised.
echo "==> building the contract"
stellar contract build --locked
shasum -a 256 "$WASM" 2>/dev/null || sha256sum "$WASM"

# 3. Deployment. No constructor, no administrator.
echo "==> deploying to $NETWORK"
CONTRACT_ID="$(stellar contract deploy --wasm "$WASM" --source-account "$SOURCE" --network "$NETWORK")"
echo "    contract: $CONTRACT_ID"

# 4. Demo Ledger Identity and envelope.
SEED_FILE="${KEPTEX_DEMO_SEED_FILE:-$WORK_DIR/demo-identity.seed}"
if [[ ! -f "$SEED_FILE" ]]; then
  (umask 077 && random_hex 32 >"$SEED_FILE")
fi
# Smallest envelope the contract accepts: 0x01 then 1 056 random bytes
# (33 + 1024 * 1 bytes in all, LEDGER-SYNC section 6). Random content, no data.
ENVELOPE_HEX="01$(random_hex 1056)"
SEQ=1

echo "==> signing a demo publish (seq $SEQ, 1 057-byte random envelope)"
SIGNED="$(cargo run --quiet --locked --example sign_payload -- \
  publish "$CONTRACT_ID" "$SEQ" "$ENVELOPE_HEX" "$SEED_FILE")"
IDENTITY="$(sed -n 's/^identity=//p' <<<"$SIGNED")"
SIGNATURE="$(sed -n 's/^signature=//p' <<<"$SIGNED")"
[[ ${#IDENTITY} -eq 64 && ${#SIGNATURE} -eq 128 ]] || { echo "error: signer output malformed" >&2; exit 1; }
echo "    identity: $IDENTITY"

# 5. Submission: the deployer pays, the identity signature authorises.
echo "==> submitting publish"
stellar contract invoke --id "$CONTRACT_ID" --source-account "$SOURCE" --network "$NETWORK" --send=yes \
  -- publish --identity "$IDENTITY" --seq "$SEQ" --envelope "$ENVELOPE_HEX" --sig "$SIGNATURE"

# 6. Read back through simulation.
echo "==> reading back"
stellar contract invoke --id "$CONTRACT_ID" --source-account "$SOURCE" --network "$NETWORK" --send=no \
  -- get --identity "$IDENTITY"
stellar contract invoke --id "$CONTRACT_ID" --source-account "$SOURCE" --network "$NETWORK" --send=no \
  -- last_seq --identity "$IDENTITY"
stellar contract invoke --id "$CONTRACT_ID" --source-account "$SOURCE" --network "$NETWORK" --send=no \
  -- stats

cat <<EOF

Done.
  network:  $NETWORK
  contract: $CONTRACT_ID
  identity: $IDENTITY
Read the entry without a transaction:
  scripts/read-entry.sh $NETWORK $CONTRACT_ID $IDENTITY
EOF
