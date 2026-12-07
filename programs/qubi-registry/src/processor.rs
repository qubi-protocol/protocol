use solana_account_info::AccountInfo;
use solana_cpi::{invoke, invoke_signed};
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;
use solana_rent::Rent;
use solana_system_interface::{instruction as system, program as system_program};
use solana_sysvar::Sysvar;

use crate::{
    instruction::Instruction,
    state::{self, CHECKPOINT_SEED, REGISTRY_SEED, VERSION_SEED},
};

pub(crate) fn process(
    program_id: &Pubkey,
    accounts: &[AccountInfo<'_>],
    instruction: Instruction,
) -> ProgramResult {
    match (instruction, accounts) {
        (Instruction::Initialize, [authority, registry, system_program]) => create_record(
            program_id,
            authority,
            registry,
            system_program,
            &[REGISTRY_SEED, authority.key.as_ref()],
            &state::registry_data(authority.key),
        ),
        (
            Instruction::RegisterVersion {
                version,
                wire_spec_digest,
                verifier_id,
            },
            [authority, registry, manifest, system_program],
        ) => {
            check_registry(program_id, authority, registry)?;
            create_record(
                program_id,
                authority,
                manifest,
                system_program,
                &[VERSION_SEED, registry.key.as_ref(), &version.to_le_bytes()],
                &state::version_data(registry.key, version, &wire_spec_digest, &verifier_id),
            )
        }
        (
            Instruction::AppendCheckpoint {
                version,
                record_id,
                commitment,
            },
            [authority, registry, manifest, checkpoint, system_program],
        ) => {
            check_registry(program_id, authority, registry)?;
            pda_bump(
                program_id,
                manifest.key,
                &[VERSION_SEED, registry.key.as_ref(), &version.to_le_bytes()],
            )?;
            check_owned(program_id, manifest)?;
            state::check_version(&manifest.try_borrow_data()?, registry.key, version)?;
            create_record(
                program_id,
                authority,
                checkpoint,
                system_program,
                &[CHECKPOINT_SEED, registry.key.as_ref(), &record_id],
                &state::checkpoint_data(registry.key, version, &record_id, &commitment),
            )
        }
        _ => Err(ProgramError::InvalidArgument),
    }
}

fn check_authority(authority: &AccountInfo<'_>) -> ProgramResult {
    if !authority.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !authority.is_writable
        || authority.executable
        || authority.owner != &system_program::ID
        || !authority.data_is_empty()
    {
        return Err(ProgramError::InvalidArgument);
    }
    Ok(())
}

fn check_owned(program_id: &Pubkey, account: &AccountInfo<'_>) -> ProgramResult {
    if account.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    if account.executable {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

fn check_registry(
    program_id: &Pubkey,
    authority: &AccountInfo<'_>,
    registry: &AccountInfo<'_>,
) -> ProgramResult {
    check_authority(authority)?;
    pda_bump(
        program_id,
        registry.key,
        &[REGISTRY_SEED, authority.key.as_ref()],
    )?;
    check_owned(program_id, registry)?;
    if registry.try_borrow_data()?.as_ref() != state::registry_data(authority.key) {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

fn pda_bump(program_id: &Pubkey, key: &Pubkey, seeds: &[&[u8]]) -> Result<u8, ProgramError> {
    let (expected, bump) =
        Pubkey::try_find_program_address(seeds, program_id).ok_or(ProgramError::InvalidSeeds)?;
    if key != &expected {
        return Err(ProgramError::InvalidSeeds);
    }
    Ok(bump)
}

fn check_target(program_id: &Pubkey, target: &AccountInfo<'_>) -> ProgramResult {
    if !target.is_writable || target.executable {
        return Err(ProgramError::InvalidArgument);
    }
    if target.owner == program_id {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    if target.owner != &system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !target.data_is_empty() {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

fn create_record<'a>(
    program_id: &Pubkey,
    authority: &AccountInfo<'a>,
    target: &AccountInfo<'a>,
    system_program: &AccountInfo<'a>,
    seeds: &[&[u8]],
    data: &[u8],
) -> ProgramResult {
    check_authority(authority)?;
    if system_program.key != &system_program::ID || !system_program.executable {
        return Err(ProgramError::IncorrectProgramId);
    }
    let bump = [pda_bump(program_id, target.key, seeds)?];
    check_target(program_id, target)?;

    let mut signer_seeds = [&[][..]; 4];
    signer_seeds[..seeds.len()].copy_from_slice(seeds);
    signer_seeds[seeds.len()] = &bump;
    let signer = &[&signer_seeds[..=seeds.len()]];

    let minimum = Rent::get()?.minimum_balance(data.len());
    let funded = target.lamports();
    let space = data.len() as u64;
    if funded == 0 {
        invoke_signed(
            &system::create_account(authority.key, target.key, minimum, space, program_id),
            &[authority.clone(), target.clone(), system_program.clone()],
            signer,
        )?;
    } else {
        // A transfer to an unused PDA must not reserve the address or prevent its initialization.
        if funded < minimum {
            invoke(
                &system::transfer(authority.key, target.key, minimum - funded),
                &[authority.clone(), target.clone(), system_program.clone()],
            )?;
        }
        invoke_signed(
            &system::allocate(target.key, space),
            &[target.clone(), system_program.clone()],
            signer,
        )?;
        invoke_signed(
            &system::assign(target.key, program_id),
            &[target.clone(), system_program.clone()],
            signer,
        )?;
    }

    let mut contents = target.try_borrow_mut_data()?;
    if contents.len() != data.len() {
        return Err(ProgramError::InvalidAccountData);
    }
    contents.copy_from_slice(data);
    Ok(())
}
