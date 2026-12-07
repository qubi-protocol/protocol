mod instruction;
mod processor;
mod state;

use solana_account_info::AccountInfo;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

solana_pubkey::declare_id!("8Ycr8zFYo8EK3McFW5erzBkSJWGpXgpF54s6WKB6FoEL");

#[cfg(not(feature = "no-entrypoint"))]
solana_program_entrypoint::entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo<'_>],
    data: &[u8],
) -> ProgramResult {
    if program_id != &ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    processor::process(
        program_id,
        accounts,
        instruction::Instruction::decode(data)?,
    )
}
