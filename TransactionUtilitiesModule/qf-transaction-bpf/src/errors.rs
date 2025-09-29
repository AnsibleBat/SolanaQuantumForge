use solana_program::{
    decode_error::DecodeError,
    msg,
    program_error::{PrintProgramError, ProgramError},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransactionBpfError {
    InvalidSignature,
    InvalidKey,
    InsufficientSignatures,
    ComputeLimitExceeded,
    StackOverflow,
    InvalidAlgorithm,
    DecapsulationFailed,
    InvalidInstructionData,
    InvalidAccountData,
    AccountNotInitialized,
    UnauthorizedSigner,
    ReplayAttack,
    TransactionExpired,
    BatchVerificationFailed,
    UnsupportedVersion,
}

impl From<TransactionBpfError> for ProgramError {
    fn from(e: TransactionBpfError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

impl<T> DecodeError<T> for TransactionBpfError {
    fn type_of() -> &'static str {
        "TransactionBpfError"
    }
}

impl PrintProgramError for TransactionBpfError {
    fn print<E>(&self)
    where
        E: 'static + std::error::Error + DecodeError<E> + PrintProgramError + num_traits::FromPrimitive,
    {
        match self {
            TransactionBpfError::InvalidSignature => {
                msg!("Error: Invalid quantum signature provided")
            }
            TransactionBpfError::InvalidKey => {
                msg!("Error: Invalid public key format or size")
            }
            TransactionBpfError::InsufficientSignatures => {
                msg!("Error: Insufficient signatures for multisig threshold")
            }
            TransactionBpfError::ComputeLimitExceeded => {
                msg!("Error: Compute unit limit exceeded")
            }
            TransactionBpfError::StackOverflow => {
                msg!("Error: Stack size limit exceeded")
            }
            TransactionBpfError::InvalidAlgorithm => {
                msg!("Error: Unsupported cryptographic algorithm")
            }
            TransactionBpfError::DecapsulationFailed => {
                msg!("Error: Key exchange decapsulation failed")
            }
            TransactionBpfError::InvalidInstructionData => {
                msg!("Error: Invalid instruction data format")
            }
            TransactionBpfError::InvalidAccountData => {
                msg!("Error: Invalid account data format")
            }
            TransactionBpfError::AccountNotInitialized => {
                msg!("Error: Account not properly initialized")
            }
            TransactionBpfError::UnauthorizedSigner => {
                msg!("Error: Unauthorized signer for multisig")
            }
            TransactionBpfError::ReplayAttack => {
                msg!("Error: Replay attack detected")
            }
            TransactionBpfError::TransactionExpired => {
                msg!("Error: Transaction has expired")
            }
            TransactionBpfError::BatchVerificationFailed => {
                msg!("Error: Batch verification failed")
            }
            TransactionBpfError::UnsupportedVersion => {
                msg!("Error: Unsupported transaction version")
            }
        }
    }
}

pub type TransactionBpfResult<T> = Result<T, TransactionBpfError>;

pub fn map_hybrid_error(error_code: u32) -> TransactionBpfError {
    match error_code {
        1 => TransactionBpfError::InvalidSignature,
        2 => TransactionBpfError::InvalidKey,
        3 => TransactionBpfError::InvalidAlgorithm,
        4 => TransactionBpfError::DecapsulationFailed,
        _ => TransactionBpfError::InvalidInstructionData,
    }
}
