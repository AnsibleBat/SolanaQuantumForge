use crate::{constants::*, errors::*, verify::*, decapsulate::*};
use anchor_lang::prelude::*;
use solana_program::{msg, program_error::ProgramError};

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct QuantumAuthority {
    pub crypto_mode: u8,
    pub signature_algorithm: u8,
    pub public_key: [u8; MAX_PUBKEY_SIZE],
    pub public_key_len: u16,
    pub threshold: u8,
    pub signer_count: u8,
    pub created_at: u64,
    pub last_used: u64,
    pub nonce_count: u8,
    pub seen_nonces: [[u8; 32]; 16],
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct QuantumKeyExchange {
    pub algorithm: u8,
    pub public_key: [u8; MAX_PUBKEY_SIZE],
    pub public_key_len: u16,
    pub secret_key: [u8; MAX_SECRET_KEY_SIZE],
    pub secret_key_len: u16,
    pub created_at: u64,
    pub last_used: u64,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct QuantumMultisig {
    pub threshold: u8,
    pub total_signers: u8,
    pub crypto_mode: u8,
    pub public_keys: [[u8; MAX_PUBKEY_SIZE]; MAX_MULTISIG_SIGNERS],
    pub public_key_lens: [u16; MAX_MULTISIG_SIGNERS],
    pub signature_algorithms: [u8; MAX_MULTISIG_SIGNERS],
    pub created_at: u64,
    pub last_used: u64,
    pub transaction_count: u64,
}

impl QuantumAuthority {
    pub const LEN: usize = 8 + 1 + 1 + MAX_PUBKEY_SIZE + 2 + 1 + 1 + 8 + 8 + 1 + (32 * 16);

    pub fn new(
        crypto_mode: u8,
        signature_algorithm: u8,
        public_key: &[u8],
    ) -> Result<Self, ProgramError> {
        if public_key.len() > MAX_PUBKEY_SIZE {
            return Err(TransactionBpfError::InvalidKey.into());
        }

        let mut authority = Self {
            crypto_mode,
            signature_algorithm,
            public_key: [0u8; MAX_PUBKEY_SIZE],
            public_key_len: public_key.len() as u16,
            threshold: 1,
            signer_count: 1,
            created_at: Clock::get()?.unix_timestamp as u64,
            last_used: 0,
            nonce_count: 0,
            seen_nonces: [[0u8; 32]; 16],
        };

        authority.public_key[..public_key.len()].copy_from_slice(public_key);
        Ok(authority)
    }

    pub fn verify_signature(
        &mut self,
        signature: &[u8],
        message_hash: &[u8; 32],
        nonce: Option<&[u8; 32]>,
    ) -> Result<bool, ProgramError> {
        if let Some(nonce_bytes) = nonce {
            if self.has_seen_nonce(nonce_bytes) {
                return Err(TransactionBpfError::ReplayAttack.into());
            }
            self.add_nonce(nonce_bytes)?;
        }

        let public_key = &self.public_key[..self.public_key_len as usize];
        let is_valid = verify_quantum_signature(
            self.signature_algorithm,
            signature,
            public_key,
            message_hash,
        )?;

        if is_valid {
            self.last_used = Clock::get()?.unix_timestamp as u64;
        }

        Ok(is_valid)
    }

    pub fn has_seen_nonce(&self, nonce: &[u8; 32]) -> bool {
        for i in 0..self.nonce_count as usize {
            if &self.seen_nonces[i] == nonce {
                return true;
            }
        }
        false
    }

    pub fn add_nonce(&mut self, nonce: &[u8; 32]) -> Result<(), ProgramError> {
        if self.nonce_count >= 16 {
            for i in 0..15 {
                self.seen_nonces[i] = self.seen_nonces[i + 1];
            }
            self.seen_nonces[15] = *nonce;
        } else {
            self.seen_nonces[self.nonce_count as usize] = *nonce;
            self.nonce_count += 1;
        }
        Ok(())
    }
}

impl QuantumKeyExchange {
    pub const LEN: usize = 8 + 1 + MAX_PUBKEY_SIZE + 2 + MAX_SECRET_KEY_SIZE + 2 + 8 + 8;

    pub fn new(
        algorithm: u8,
        public_key: &[u8],
        secret_key: &[u8],
    ) -> Result<Self, ProgramError> {
        if public_key.len() > MAX_PUBKEY_SIZE || secret_key.len() > MAX_SECRET_KEY_SIZE {
            return Err(TransactionBpfError::InvalidKey.into());
        }

        let mut kex = Self {
            algorithm,
            public_key: [0u8; MAX_PUBKEY_SIZE],
            public_key_len: public_key.len() as u16,
            secret_key: [0u8; MAX_SECRET_KEY_SIZE],
            secret_key_len: secret_key.len() as u16,
            created_at: Clock::get()?.unix_timestamp as u64,
            last_used: 0,
        };

        kex.public_key[..public_key.len()].copy_from_slice(public_key);
        kex.secret_key[..secret_key.len()].copy_from_slice(secret_key);
        Ok(kex)
    }

    pub fn decapsulate(&mut self, ciphertext: &[u8]) -> Result<[u8; MAX_SHARED_SECRET_SIZE], ProgramError> {
        let secret_key = &self.secret_key[..self.secret_key_len as usize];
        let shared_secret = decapsulate_shared_secret(self.algorithm, ciphertext, secret_key)?;
        
        self.last_used = Clock::get()?.unix_timestamp as u64;
        Ok(shared_secret)
    }
}

impl QuantumMultisig {
    pub const LEN: usize = 8 + 1 + 1 + 1 + (MAX_PUBKEY_SIZE * MAX_MULTISIG_SIGNERS) + 
                           (2 * MAX_MULTISIG_SIGNERS) + MAX_MULTISIG_SIGNERS + 8 + 8 + 8;

    pub fn new(
        threshold: u8,
        total_signers: u8,
        crypto_mode: u8,
    ) -> Result<Self, ProgramError> {
        if threshold == 0 || threshold > total_signers || total_signers > MAX_MULTISIG_SIGNERS as u8 {
            return Err(TransactionBpfError::InvalidInstructionData.into());
        }

        Ok(Self {
            threshold,
            total_signers,
            crypto_mode,
            public_keys: [[0u8; MAX_PUBKEY_SIZE]; MAX_MULTISIG_SIGNERS],
            public_key_lens: [0u16; MAX_MULTISIG_SIGNERS],
            signature_algorithms: [0u8; MAX_MULTISIG_SIGNERS],
            created_at: Clock::get()?.unix_timestamp as u64,
            last_used: 0,
            transaction_count: 0,
        })
    }

    pub fn add_signer(
        &mut self,
        index: u8,
        public_key: &[u8],
        signature_algorithm: u8,
    ) -> Result<(), ProgramError> {
        if index >= self.total_signers || public_key.len() > MAX_PUBKEY_SIZE {
            return Err(TransactionBpfError::InvalidInstructionData.into());
        }

        let idx = index as usize;
        self.public_keys[idx][..public_key.len()].copy_from_slice(public_key);
        self.public_key_lens[idx] = public_key.len() as u16;
        self.signature_algorithms[idx] = signature_algorithm;

        Ok(())
    }

    pub fn verify_multisig(
        &mut self,
        signatures: &[[u8; MAX_SIGNATURE_SIZE]],
        signature_lens: &[u16],
        message_hash: &[u8; 32],
        signature_count: u8,
    ) -> Result<bool, ProgramError> {
        if signature_count < self.threshold {
            return Err(TransactionBpfError::InsufficientSignatures.into());
        }

        let is_valid = verify_multisig_threshold(
            signatures,
            signature_lens,
            &self.public_keys,
            &self.public_key_lens,
            message_hash,
            &self.signature_algorithms,
            signature_count,
            self.threshold,
        )?;

        if is_valid {
            self.last_used = Clock::get()?.unix_timestamp as u64;
            self.transaction_count += 1;
        }

        Ok(is_valid)
    }
}

pub fn has_quantum_signature(
    account: &Account<QuantumAuthority>,
    signature: &[u8],
    message_hash: &[u8; 32],
) -> Result<(), ProgramError> {
    let public_key = &account.public_key[..account.public_key_len as usize];
    let is_valid = verify_quantum_signature(
        account.signature_algorithm,
        signature,
        public_key,
        message_hash,
    )?;

    if !is_valid {
        return Err(TransactionBpfError::InvalidSignature.into());
    }

    Ok(())
}

pub fn has_multisig(
    account: &Account<QuantumMultisig>,
    signatures: &[[u8; MAX_SIGNATURE_SIZE]],
    signature_lens: &[u16],
    message_hash: &[u8; 32],
    signature_count: u8,
) -> Result<(), ProgramError> {
    let is_valid = verify_multisig_threshold(
        signatures,
        signature_lens,
        &account.public_keys,
        &account.public_key_lens,
        message_hash,
        &account.signature_algorithms,
        signature_count,
        account.threshold,
    )?;

    if !is_valid {
        return Err(TransactionBpfError::InsufficientSignatures.into());
    }

    Ok(())
}

pub fn has_key_exchange(
    account: &Account<QuantumKeyExchange>,
    ciphertext: &[u8],
    expected_shared_secret: &[u8; MAX_SHARED_SECRET_SIZE],
) -> Result<(), ProgramError> {
    let secret_key = &account.secret_key[..account.secret_key_len as usize];
    let shared_secret = decapsulate_shared_secret(account.algorithm, ciphertext, secret_key)?;

    if &shared_secret != expected_shared_secret {
        return Err(TransactionBpfError::DecapsulationFailed.into());
    }

    Ok(())
}

#[macro_export]
macro_rules! require_quantum_signature {
    ($account:expr, $signature:expr, $message_hash:expr) => {
        has_quantum_signature($account, $signature, $message_hash)?;
    };
}

#[macro_export]
macro_rules! require_multisig {
    ($account:expr, $signatures:expr, $signature_lens:expr, $message_hash:expr, $signature_count:expr) => {
        has_multisig($account, $signatures, $signature_lens, $message_hash, $signature_count)?;
    };
}

#[macro_export]
macro_rules! require_key_exchange {
    ($account:expr, $ciphertext:expr, $expected_shared_secret:expr) => {
        has_key_exchange($account, $ciphertext, $expected_shared_secret)?;
    };
}

pub use require_quantum_signature;
pub use require_multisig;
pub use require_key_exchange;
