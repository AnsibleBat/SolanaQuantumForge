#![no_std]
#![deny(missing_docs)]

pub mod constants;
pub mod errors;
pub mod verify;
pub mod decapsulate;
pub mod anchor;
pub mod performance;
pub mod security;

pub use constants::*;
pub use decapsulate::*;
pub use errors::*;
pub use verify::*;
use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::AccountInfo,
    entrypoint,
    entrypoint::ProgramResult,
    msg,
    program_error::ProgramError,
    pubkey::Pubkey,
};

#[cfg(not(feature = "no-entrypoint"))]
entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }

    let instruction_type = instruction_data[0];
    let data = &instruction_data[1..];

    match instruction_type {
        INSTRUCTION_VERIFY_QUANTUM_SIGNATURE => {
            verify_quantum_signature_instruction(program_id, accounts, data)
        }
        INSTRUCTION_VERIFY_MULTISIG => {
            verify_multisig_instruction(program_id, accounts, data)
        }
        INSTRUCTION_DECAPSULATE_SHARED_SECRET => {
            decapsulate_shared_secret_instruction(program_id, accounts, data)
        }
        INSTRUCTION_BATCH_VERIFY => {
            batch_verify_instruction(program_id, accounts, data)
        }
        _ => {
            msg!("Unknown instruction type: {}", instruction_type);
            Err(ProgramError::InvalidInstructionData)
        }
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct VerifyQuantumSignatureData {
    pub signature_algorithm: u8,
    pub signature: [u8; MAX_SIGNATURE_SIZE],
    pub signature_len: u16,
    pub public_key: [u8; MAX_PUBKEY_SIZE],
    pub public_key_len: u16,
    pub message_hash: [u8; 32],
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct VerifyMultisigData {
    pub threshold: u8,
    pub signatures: [[u8; MAX_SIGNATURE_SIZE]; MAX_MULTISIG_SIGNERS],
    pub signature_lens: [u16; MAX_MULTISIG_SIGNERS],
    pub public_keys: [[u8; MAX_PUBKEY_SIZE]; MAX_MULTISIG_SIGNERS],
    pub public_key_lens: [u16; MAX_MULTISIG_SIGNERS],
    pub signature_count: u8,
    pub message_hash: [u8; 32],
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct DecapsulateData {
    pub algorithm: u8,
    pub ciphertext: [u8; MAX_CIPHERTEXT_SIZE],
    pub ciphertext_len: u16,
    pub secret_key: [u8; MAX_SECRET_KEY_SIZE],
    pub secret_key_len: u16,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct BatchVerifyData {
    pub verification_count: u8,
    pub verifications: [VerifyQuantumSignatureData; MAX_BATCH_SIZE],
}

fn verify_quantum_signature_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let verify_data = VerifyQuantumSignatureData::try_from_slice(data)
        .map_err(|_| ProgramError::InvalidInstructionData)?;

    let signature = &verify_data.signature[..verify_data.signature_len as usize];
    let public_key = &verify_data.public_key[..verify_data.public_key_len as usize];

    let is_valid = verify_quantum_signature(
        verify_data.signature_algorithm,
        signature,
        public_key,
        &verify_data.message_hash,
    )?;

    if !is_valid {
        return Err(TransactionBpfError::InvalidSignature.into());
    }

    if !accounts.is_empty() {
        let result_account = &accounts[0];
        if result_account.is_writable {
            let mut data = result_account.try_borrow_mut_data()?;
            if !data.is_empty() {
                data[0] = if is_valid { 1 } else { 0 };
            }
        }
    }

    Ok(())
}

fn verify_multisig_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let multisig_data = VerifyMultisigData::try_from_slice(data)
        .map_err(|_| ProgramError::InvalidInstructionData)?;

    if multisig_data.signature_count == 0 || multisig_data.threshold == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }

    if multisig_data.signature_count < multisig_data.threshold {
        return Err(TransactionBpfError::InsufficientSignatures.into());
    }

    let mut valid_signatures = 0u8;

    for i in 0..multisig_data.signature_count as usize {
        let signature = &multisig_data.signatures[i][..multisig_data.signature_lens[i] as usize];
        let public_key = &multisig_data.public_keys[i][..multisig_data.public_key_lens[i] as usize];

        let algorithm = determine_signature_algorithm(signature.len())?;

        match verify_quantum_signature(
            algorithm,
            signature,
            public_key,
            &multisig_data.message_hash,
        ) {
            Ok(true) => valid_signatures += 1,
            Ok(false) => continue,
            Err(_) => continue,
        }

        if valid_signatures >= multisig_data.threshold {
            break;
        }
    }

    let is_valid = valid_signatures >= multisig_data.threshold;

    if !accounts.is_empty() {
        let result_account = &accounts[0];
        if result_account.is_writable {
            let mut data = result_account.try_borrow_mut_data()?;
            if data.len() >= 2 {
                data[0] = if is_valid { 1 } else { 0 };
                data[1] = valid_signatures;
            }
        }
    }

    if !is_valid {
        return Err(TransactionBpfError::InsufficientSignatures.into());
    }

    Ok(())
}

fn decapsulate_shared_secret_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let decap_data = DecapsulateData::try_from_slice(data)
        .map_err(|_| ProgramError::InvalidInstructionData)?;

    let ciphertext = &decap_data.ciphertext[..decap_data.ciphertext_len as usize];
    let secret_key = &decap_data.secret_key[..decap_data.secret_key_len as usize];

    let shared_secret = decapsulate_shared_secret(
        decap_data.algorithm,
        ciphertext,
        secret_key,
    )?;

    if !accounts.is_empty() {
        let result_account = &accounts[0];
        if result_account.is_writable {
            let mut data = result_account.try_borrow_mut_data()?;
            if data.len() >= shared_secret.len() + 1 {
                data[0] = shared_secret.len() as u8;
                data[1..shared_secret.len() + 1].copy_from_slice(&shared_secret);
            }
        }
    }

    Ok(())
}

fn batch_verify_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let batch_data = BatchVerifyData::try_from_slice(data)
        .map_err(|_| ProgramError::InvalidInstructionData)?;

    if batch_data.verification_count == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }

    let mut valid_count = 0u8;
    let mut total_count = batch_data.verification_count;

    for i in 0..batch_data.verification_count as usize {
        let verify_data = &batch_data.verifications[i];
        let signature = &verify_data.signature[..verify_data.signature_len as usize];
        let public_key = &verify_data.public_key[..verify_data.public_key_len as usize];

        match verify_quantum_signature(
            verify_data.signature_algorithm,
            signature,
            public_key,
            &verify_data.message_hash,
        ) {
            Ok(true) => valid_count += 1,
            Ok(false) => continue,
            Err(_) => continue,
        }
    }

    if !accounts.is_empty() {
        let result_account = &accounts[0];
        if result_account.is_writable {
            let mut data = result_account.try_borrow_mut_data()?;
            if data.len() >= 3 {
                data[0] = if valid_count == total_count { 1 } else { 0 };
                data[1] = valid_count;
                data[2] = total_count;
            }
        }
    }

    Ok(())
}

fn determine_signature_algorithm(signature_len: usize) -> Result<u8, ProgramError> {
    match signature_len {
        64 => Ok(SIGNATURE_ALGORITHM_ED25519),
        2420 => Ok(SIGNATURE_ALGORITHM_DILITHIUM2),
        3293 => Ok(SIGNATURE_ALGORITHM_DILITHIUM3),
        4595 => Ok(SIGNATURE_ALGORITHM_DILITHIUM5),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

pub fn estimate_compute_units_for_verification(
    signature_algorithm: u8,
    batch_size: u8,
) -> u32 {
    let base_cu = match signature_algorithm {
        SIGNATURE_ALGORITHM_ED25519 => COMPUTE_UNITS_ED25519_VERIFY,
        SIGNATURE_ALGORITHM_DILITHIUM2 => COMPUTE_UNITS_DILITHIUM2_VERIFY,
        SIGNATURE_ALGORITHM_DILITHIUM3 => COMPUTE_UNITS_DILITHIUM3_VERIFY,
        SIGNATURE_ALGORITHM_DILITHIUM5 => COMPUTE_UNITS_DILITHIUM5_VERIFY,
        _ => COMPUTE_UNITS_ED25519_VERIFY,
    };

    let batch_overhead = if batch_size > 1 {
        COMPUTE_UNITS_BATCH_OVERHEAD * (batch_size as u32)
    } else {
        0
    };

    base_cu * (batch_size as u32) + batch_overhead
}

pub fn validate_stack_usage() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_determine_signature_algorithm() {
        assert_eq!(determine_signature_algorithm(64).unwrap(), SIGNATURE_ALGORITHM_ED25519);
        assert_eq!(determine_signature_algorithm(2420).unwrap(), SIGNATURE_ALGORITHM_DILITHIUM2);
        assert_eq!(determine_signature_algorithm(3293).unwrap(), SIGNATURE_ALGORITHM_DILITHIUM3);
        assert_eq!(determine_signature_algorithm(4595).unwrap(), SIGNATURE_ALGORITHM_DILITHIUM5);
        assert!(determine_signature_algorithm(100).is_err());
    }

    #[test]
    fn test_compute_unit_estimation() {
        let ed25519_cu = estimate_compute_units_for_verification(SIGNATURE_ALGORITHM_ED25519, 1);
        let dilithium3_cu = estimate_compute_units_for_verification(SIGNATURE_ALGORITHM_DILITHIUM3, 1);
        
        assert!(dilithium3_cu > ed25519_cu);
        assert!(ed25519_cu <= MAX_COMPUTE_UNITS_PER_TRANSACTION);
        assert!(dilithium3_cu <= MAX_COMPUTE_UNITS_PER_TRANSACTION);
    }

    #[test]
    fn test_batch_compute_estimation() {
        let single_cu = estimate_compute_units_for_verification(SIGNATURE_ALGORITHM_ED25519, 1);
        let batch_cu = estimate_compute_units_for_verification(SIGNATURE_ALGORITHM_ED25519, 5);
        
        assert!(batch_cu > single_cu * 5);
        assert!(batch_cu <= MAX_COMPUTE_UNITS_PER_TRANSACTION);
    }
}
