use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

pub(crate) const REGISTRY_SEED: &[u8] = b"registry";
pub(crate) const VERSION_SEED: &[u8] = b"version";
pub(crate) const CHECKPOINT_SEED: &[u8] = b"checkpoint";

const REGISTRY_TAG: &[u8; 8] = b"QUBIREG1";
const VERSION_TAG: &[u8; 8] = b"QUBIVER1";
const CHECKPOINT_TAG: &[u8; 8] = b"QUBICPT1";

pub(crate) const REGISTRY_BYTES: usize = 40;
pub(crate) const RECORD_BYTES: usize = 108;

pub(crate) fn registry_data(authority: &Pubkey) -> [u8; REGISTRY_BYTES] {
    let mut data = [0; REGISTRY_BYTES];
    data[..8].copy_from_slice(REGISTRY_TAG);
    data[8..].copy_from_slice(authority.as_ref());
    data
}

pub(crate) fn version_data(
    registry: &Pubkey,
    version: u32,
    wire_spec_digest: &[u8; 32],
    verifier_id: &[u8; 32],
) -> [u8; RECORD_BYTES] {
    record_data(
        VERSION_TAG,
        registry,
        version,
        wire_spec_digest,
        verifier_id,
    )
}

pub(crate) fn checkpoint_data(
    registry: &Pubkey,
    version: u32,
    record_id: &[u8; 32],
    commitment: &[u8; 32],
) -> [u8; RECORD_BYTES] {
    record_data(CHECKPOINT_TAG, registry, version, record_id, commitment)
}

fn record_data(
    tag: &[u8; 8],
    registry: &Pubkey,
    version: u32,
    first: &[u8; 32],
    second: &[u8; 32],
) -> [u8; RECORD_BYTES] {
    let mut data = [0; RECORD_BYTES];
    data[..8].copy_from_slice(tag);
    data[8..40].copy_from_slice(registry.as_ref());
    data[40..44].copy_from_slice(&version.to_le_bytes());
    data[44..76].copy_from_slice(first);
    data[76..].copy_from_slice(second);
    data
}

pub(crate) fn check_version(
    data: &[u8],
    registry: &Pubkey,
    version: u32,
) -> Result<(), ProgramError> {
    if data.len() != RECORD_BYTES
        || &data[..8] != VERSION_TAG
        || &data[8..40] != registry.as_ref()
        || data[40..44] != version.to_le_bytes()
        || data[44..76] == [0; 32]
        || data[76..] == [0; 32]
    {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_exact_public_fields_and_checks_manifest_scope() {
        let authority = Pubkey::new_from_array([1; 32]);
        let registry = Pubkey::new_from_array([2; 32]);
        assert_eq!(
            registry_data(&authority),
            [b"QUBIREG1".as_slice(), &[1; 32]].concat().as_slice()
        );

        let version = version_data(&registry, 0x12345678, &[3; 32], &[4; 32]);
        let checkpoint = checkpoint_data(&registry, 0x12345678, &[5; 32], &[6; 32]);
        assert_eq!(
            &version[..44],
            [b"QUBIVER1".as_slice(), &[2; 32], &[0x78, 0x56, 0x34, 0x12]].concat()
        );
        assert_eq!(&version[44..], [[3; 32], [4; 32]].concat());
        assert_eq!(
            &checkpoint[..44],
            [b"QUBICPT1".as_slice(), &[2; 32], &[0x78, 0x56, 0x34, 0x12]].concat()
        );
        assert_eq!(&checkpoint[44..], [[5; 32], [6; 32]].concat());
        assert_eq!(check_version(&version, &registry, 0x12345678), Ok(()));
        for invalid in [
            check_version(&version, &authority, 0x12345678),
            check_version(&version, &registry, 0x12345679),
            check_version(&checkpoint, &registry, 0x12345678),
            check_version(&version[..107], &registry, 0x12345678),
            check_version(
                &version_data(&registry, 1, &[0; 32], &[4; 32]),
                &registry,
                1,
            ),
        ] {
            assert_eq!(invalid, Err(ProgramError::InvalidAccountData));
        }
    }
}
