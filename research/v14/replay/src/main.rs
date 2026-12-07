use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bincode::Options;
use risc0_binfmt::ProgramBinary;
use risc0_zkos_v1compat::V1COMPAT_ELF;
use risc0_zkvm::{
    Digest, InnerAssumptionReceipt, InnerReceipt, Receipt, VerifierContext, compute_image_id,
    sha::Digestible,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use sha3::{
    Digest as HashDigest, Sha3_256, Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::{
    env, fs,
    io::{self, Read},
};

const INPUT_LIMIT: u64 = 32 * 1024;
const RECEIPT_LIMIT: u64 = 64 * 1024 * 1024;
const POLYNOMIAL_BYTES: usize = 384;
const RANK: usize = 3;
const MODULUS: u16 = 3329;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyInput {
    proof: String,
    expected_journal: Vec<u8>,
}

fn read_input<T: DeserializeOwned>(limit: u64) -> Result<T> {
    let mut bytes = Vec::new();
    io::stdin().take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "replay input exceeds limit");
    serde_json::from_slice(&bytes).context("invalid replay input")
}

fn verifier_parameters(context: &VerifierContext) -> Result<Digest> {
    Ok(context
        .composite_verifier_parameters()
        .context("missing composite verifier parameters")?
        .digest())
}

fn image_id() -> Result<Digest> {
    let path = env::var_os("QUBI_V14_REPLAY_ELF")
        .context("set QUBI_V14_REPLAY_ELF to the archived guest.elf")?;
    let guest = fs::read(&path).with_context(|| format!("reading guest ELF {path:?}"))?;
    let program = ProgramBinary::new(&guest, V1COMPAT_ELF).encode();
    Ok(compute_image_id(&program)?)
}

fn decode_pair(bytes: &[u8]) -> [u16; 2] {
    let [first, middle, last]: [u8; 3] = bytes.try_into().expect("three packed bytes");
    [
        u16::from(first) | (u16::from(middle & 15) << 8),
        u16::from(middle >> 4) | (u16::from(last) << 4),
    ]
}

fn sample_polynomial(rho: &[u8], row: u8, column: u8) -> [u16; 256] {
    let mut shake = Shake128::default();
    shake.update(rho);
    // These indices produce the transposed matrix consumed by the V14 guest.
    shake.update(&[row, column]);
    let mut reader = shake.finalize_xof();
    let mut samples = [0; 256];
    let mut count = 0;
    loop {
        let mut encoded = [0; 3];
        XofReader::read(&mut reader, &mut encoded);
        for coefficient in decode_pair(&encoded).into_iter().filter(|&c| c < MODULUS) {
            samples[count] = coefficient;
            count += 1;
            if count == samples.len() {
                return samples;
            }
        }
    }
}

fn prepare(key: &[u8]) -> Result<Vec<u8>> {
    let rho_offset = RANK * POLYNOMIAL_BYTES;
    ensure!(
        key.len() == rho_offset + 32,
        "invalid encapsulation key length"
    );
    ensure!(
        key[..rho_offset]
            .chunks_exact(3)
            .flat_map(decode_pair)
            .all(|c| c < MODULUS),
        "noncanonical encapsulation key"
    );
    let mut prepared = Sha3_256::digest(key).to_vec();
    for row in 0..RANK as u8 {
        for column in 0..RANK as u8 {
            let samples = sample_polynomial(&key[rho_offset..], row, column);
            for pair in samples.chunks_exact(2) {
                let (first, second) = (pair[0], pair[1]);
                prepared.extend_from_slice(&[
                    first as u8,
                    ((first >> 8) | (second << 4)) as u8,
                    (second >> 4) as u8,
                ]);
            }
        }
    }
    Ok(prepared)
}

fn verify(input: VerifyInput, context: &VerifierContext, image: Digest) -> Result<()> {
    ensure!(
        !input.expected_journal.is_empty() && input.expected_journal.len() < INPUT_LIMIT as usize,
        "invalid public journal length"
    );
    let proof = STANDARD
        .decode(input.proof)
        .context("invalid proof encoding")?;
    let receipt: Receipt = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(RECEIPT_LIMIT)
        .reject_trailing_bytes()
        .deserialize(&proof)
        .context("invalid proof receipt")?;
    ensure!(
        receipt.journal.bytes == input.expected_journal,
        "literal delivery and approval journal mismatch"
    );

    let InnerReceipt::Composite(composite) = &receipt.inner else {
        bail!("only composite STARK receipts are accepted");
    };
    ensure!(
        matches!(
            composite.assumption_receipts.as_slice(),
            [] | [InnerAssumptionReceipt::Succinct(_)]
        ),
        "unexpected proof assumptions"
    );
    ensure!(
        composite.verifier_parameters == verifier_parameters(context)?,
        "receipt parameters differ from the pinned verifier parameters"
    );
    receipt
        .verify_with_context(context, image)
        .context("proof verification failed")?;
    Ok(())
}

fn main() -> Result<()> {
    let context = VerifierContext::default().with_dev_mode(false);
    let result = match env::args().nth(1).as_deref() {
        Some("profile") => json!({
            "image_id": image_id()?.to_string(),
            "parameters": verifier_parameters(&context)?.to_string(),
            "receipt_format": "composite",
            "segment_limit_po2": 18,
        }),
        Some("prepare") => json!(prepare(&read_input::<Vec<u8>>(INPUT_LIMIT)?)?),
        Some("verify") => {
            let image = image_id()?;
            verify(
                read_input(RECEIPT_LIMIT.div_ceil(3) * 4 + INPUT_LIMIT)?,
                &context,
                image,
            )?;
            json!({"accepted": true, "image_id": image.to_string()})
        }
        _ => bail!("expected profile, prepare, or verify"),
    };
    println!("{result}");
    Ok(())
}
