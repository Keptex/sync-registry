//! Signs a LEDGER-SYNC v1 payload with a throwaway test Ledger Identity.
//!
//! Used by `scripts/deploy-testnet.sh` for the demonstration publish. It is a
//! test tool: real Ledger Identities are derived from `userKey` on the device
//! and never touch this program.
//!
//! Usage:
//!   sign_payload publish <contract-strkey> <seq> <envelope-hex> <seed-file>
//!   sign_payload remove  <contract-strkey> <seq> <seed-file>
//!
//! `<seed-file>` holds the 32-byte Ed25519 seed as 64 hexadecimal characters.
//! The envelope must have the section 6 shape (first byte `0x01`, length
//! `33 + 1024 * k` with `1 <= k <= 15`), which the contract enforces.
//! Output, one `key=value` per line: `identity`, `payload`, `signature`
//! (lowercase hexadecimal).

use std::{env, fs, process::ExitCode, str::FromStr};

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

fn contract_scval(contract_id: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0x12, 0, 0, 0, 0x01];
    out.extend_from_slice(contract_id);
    out
}

fn payload(tag: &[u8], contract_id: &[u8; 32], identity: &[u8; 32], seq: u64) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend_from_slice(&contract_scval(contract_id));
    out.extend_from_slice(identity);
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

fn read_seed(path: &str) -> Result<[u8; 32], String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let bytes = hex::decode(text.trim()).map_err(|e| format!("seed is not hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "seed must be exactly 32 bytes".to_string())
}

fn contract_id(strkey: &str) -> Result<[u8; 32], String> {
    stellar_strkey::Contract::from_str(strkey)
        .map(|c| c.0)
        .map_err(|e| format!("invalid contract strkey {strkey}: {e:?}"))
}

fn run(args: &[String]) -> Result<(), String> {
    let usage = "usage: sign_payload publish <contract> <seq> <envelope-hex> <seed-file>\n       sign_payload remove <contract> <seq> <seed-file>";
    let (tag, contract, seq, envelope, seed_path): (&[u8], _, _, Option<Vec<u8>>, _) = match args {
        [cmd, contract, seq, envelope, seed] if cmd == "publish" => (
            b"keptex.sync.publish.v1",
            contract,
            seq,
            Some(hex::decode(envelope).map_err(|e| format!("envelope is not hex: {e}"))?),
            seed,
        ),
        [cmd, contract, seq, seed] if cmd == "remove" => {
            (b"keptex.sync.remove.v1", contract, seq, None, seed)
        }
        _ => return Err(usage.to_string()),
    };
    let contract_id = contract_id(contract)?;
    let seq: u64 = seq.parse().map_err(|e| format!("invalid seq: {e}"))?;
    let key = SigningKey::from_bytes(&read_seed(seed_path)?);
    let identity = key.verifying_key().to_bytes();

    let mut message = payload(tag, &contract_id, &identity, seq);
    if let Some(envelope) = envelope {
        let len = envelope.len();
        let well_formed = (33 + 1024..=33 + 1024 * 15).contains(&len)
            && (len - 33).is_multiple_of(1024)
            && envelope[0] == 0x01;
        if !well_formed {
            return Err(
                "envelope must start with 0x01 and be 33 + 1024 * k bytes, 1 <= k <= 15"
                    .to_string(),
            );
        }
        message.extend_from_slice(&Sha256::digest(&envelope));
    }
    let signature = key.sign(&message).to_bytes();

    println!("identity={}", hex::encode(identity));
    println!("payload={}", hex::encode(&message));
    println!("signature={}", hex::encode(signature));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
