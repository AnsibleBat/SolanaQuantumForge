
#![no_std]
#![deny(missing_docs)]
#![warn(clippy::all)]

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::AccountInfo,
    entrypoint::ProgramResult,
    msg,
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    sysvar::Sysvar,
};

pub mod constants;
pub mod errors;
pub mod instructions;
pub mod processor;
pub mod state;
pub mod validation;

#[cfg(feature = "anchor")]
pub mod anchor;

pub use constants::{AlgoId, SecurityLevel};
pub use errors::{RegistryError, RegistryResult};
pub use instructions::{RegistryInstruction, InitializeRegistry, UpdateRegistry, ValidateAlgorithm};
pub use processor::RegistryProcessor;
pub use state::{RegistryConfig, AlgorithmInfo, RegistryState};
pub use validation::{validate_algorithm, validate_security_level, is_algorithm_enabled};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    RegistryProcessor::process(program_id, accounts, instruction_data)
}

pub const PROGRAM_VERSION: u8 = 1;

pub const MAX_ON_CHAIN_ALGORITHMS: usize = 64;

pub const MAX_STACK_USAGE: usize = 4096;

pub const TARGET_CU_USAGE: u64 = 1050;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_program_constants() {
        assert_eq!(PROGRAM_VERSION, 1);
        assert!(MAX_ON_CHAIN_ALGORITHMS > 0);
        assert!(MAX_STACK_USAGE > 0);
        assert!(TARGET_CU_USAGE > 0);
    }
}
