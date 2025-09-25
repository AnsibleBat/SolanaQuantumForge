
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "anchor")]
use anchor_lang::prelude::*;

#[cfg(feature = "anchor")]
use crate::{
    constants::ParameterSet,
    errors::DilithiumBpfError,
    verify::verify_signature_hash,
};


#[cfg(feature = "anchor")]
#[account]
#[derive(Debug)]
pub struct DilithiumPublicKeyAccount {
    pub parameter_set: ParameterSet,
    pub key_bytes: Vec<u8>,
    pub metadata: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[cfg(feature = "anchor")]
impl DilithiumPublicKeyAccount {
pub fn space(key_size: usize, metadata_len: Option<usize>) -> usize {
        8 +
        1 +
        4 + key_size +
        1 + metadata_len.unwrap_or(0) +
        8 +
        8
    }
    
pub fn initialize(
        &mut self,
        parameter_set: ParameterSet,
        key_bytes: Vec<u8>,
        metadata: Option<String>,
        clock: &Clock,
    ) -> Result<()> {
     
        if key_bytes.len() != parameter_set.public_key_size() {
            return Err(DilithiumBpfError::BufferSizeError.into());
        }
        
        self.parameter_set = parameter_set;
        self.key_bytes = key_bytes;
        self.metadata = metadata;
        self.created_at = clock.unix_timestamp;
        self.updated_at = clock.unix_timestamp;
        
        Ok(())
    }
    
pub fn update(
        &mut self,
        key_bytes: Option<Vec<u8>>,
        metadata: Option<String>,
        clock: &Clock,
    ) -> Result<()> {
        if let Some(new_key_bytes) = key_bytes {
            if new_key_bytes.len() != self.parameter_set.public_key_size() {
                return Err(DilithiumBpfError::BufferSizeError.into());
            }
            self.key_bytes = new_key_bytes;
        }
        
        if let Some(new_metadata) = metadata {
            self.metadata = Some(new_metadata);
        }
        
        self.updated_at = clock.unix_timestamp;
        Ok(())
    }
    
pub fn verify_signature(
        &self,
        message_hash: &[u8; 32],
        signature_bytes: &[u8],
    ) -> Result<()> {
        verify_signature_hash(
            &self.key_bytes,
            message_hash,
            signature_bytes,
            self.parameter_set,
        )
        .map_err(|e| e.into())
    }
}


#[cfg(feature = "anchor")]
#[account]
#[derive(Debug)]
pub struct DilithiumMultisigAccount {
    pub threshold: u8,
    pub signers: Vec<Pubkey>,
    pub parameter_set: ParameterSet,
    pub description: Option<String>,
    pub created_at: i64,
}

#[cfg(feature = "anchor")]
impl DilithiumMultisigAccount {
pub const MAX_SIGNERS: usize = 10;
pub fn space(num_signers: usize, description_len: Option<usize>) -> usize {
        8 +
        1 +
        4 + (num_signers * 32) +
        1 +
        1 + description_len.unwrap_or(0) +
        8
    }
    
pub fn initialize(
        &mut self,
        threshold: u8,
        signers: Vec<Pubkey>,
        parameter_set: ParameterSet,
        description: Option<String>,
        clock: &Clock,
    ) -> Result<()> {
        
        if signers.is_empty() {
            return Err(DilithiumBpfError::InvalidInstructionData.into());
        }
        
        if signers.len() > Self::MAX_SIGNERS {
            return Err(DilithiumBpfError::InvalidInstructionData.into());
        }
        
        if threshold == 0 || threshold as usize > signers.len() {
            return Err(DilithiumBpfError::InvalidInstructionData.into());
        }
        
        self.threshold = threshold;
        self.signers = signers;
        self.parameter_set = parameter_set;
        self.description = description;
        self.created_at = clock.unix_timestamp;
        
        Ok(())
    }
    
pub fn verify_multisig(
        &self,
        message_hash: &[u8; 32],
        signatures: &[(Pubkey, Vec<u8>)],
        public_key_accounts: &[Account<DilithiumPublicKeyAccount>],
    ) -> Result<()> {
        if signatures.len() < self.threshold as usize {
            return Err(DilithiumBpfError::InvalidSignature.into());
        }
        
        let mut valid_signatures = 0u8;
        
        for (signer_pubkey, signature_bytes) in signatures {
            
            if !self.signers.contains(signer_pubkey) {
                continue;
            }
            
            let pk_account = public_key_accounts
                .iter()
                .find(|acc| acc.key() == *signer_pubkey)
                .ok_or(DilithiumBpfError::InvalidPublicKey)?;
            
            if pk_account.parameter_set != self.parameter_set {
                return Err(DilithiumBpfError::UnsupportedParameterSet.into());
            }
            
            match pk_account.verify_signature(message_hash, signature_bytes) {
                Ok(()) => valid_signatures += 1,
                Err(_) => continue,
            }
            
            if valid_signatures >= self.threshold {
                return Ok(());
            }
        }
        
        Err(DilithiumBpfError::InvalidSignature.into())
    }
}

#[cfg(feature = "anchor")]
#[macro_export]
macro_rules! assert_dilithium_signature {
    ($public_key:expr, $message_hash:expr, $signature:expr, $parameter_set:expr) => {
        $crate::verify::verify_signature_hash(
            $public_key,
            $message_hash,
            $signature,
            $parameter_set,
        )
        .map_err(|e| {
            anchor_lang::prelude::msg!("Dilithium signature verification failed");
            e
        })?
    };
}

#[cfg(feature = "anchor")]
#[macro_export]
macro_rules! assert_dilithium_signature_msg {
    ($public_key:expr, $message_hash:expr, $signature:expr, $parameter_set:expr, $msg:expr) => {
        $crate::verify::verify_signature_hash(
            $public_key,
            $message_hash,
            $signature,
            $parameter_set,
        )
        .map_err(|e| {
            anchor_lang::prelude::msg!($msg);
            e
        })?
    };
}

#[cfg(feature = "anchor")]
pub struct DilithiumSignatureConstraint {
    pub public_key: Vec<u8>,
    pub message_hash: [u8; 32],
    pub signature: Vec<u8>,
    pub parameter_set: ParameterSet,
}

#[cfg(feature = "anchor")]
impl DilithiumSignatureConstraint {
    pub fn new(
        public_key: Vec<u8>,
        message_hash: [u8; 32],
        signature: Vec<u8>,
        parameter_set: ParameterSet,
    ) -> Self {
        Self {
            public_key,
            message_hash,
            signature,
            parameter_set,
        }
    }
    
    pub fn validate(&self) -> Result<()> {
        verify_signature_hash(
            &self.public_key,
            &self.message_hash,
            &self.signature,
            self.parameter_set,
        )
        .map_err(|e| e.into())
    }
}

#[cfg(feature = "anchor")]
pub mod helpers {
    use super::*;
    
pub fn hash_instruction_data(instruction_data: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(instruction_data);
        hasher.finalize().into()
    }
    
pub fn hash_combined_data(data_sources: &[&[u8]]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for data in data_sources {
            hasher.update(data);
        }
        hasher.finalize().into()
    }
    
pub fn validate_public_key_account_space(
        account_info: &AccountInfo,
        parameter_set: ParameterSet,
        metadata_len: Option<usize>,
    ) -> Result<()> {
        let required_space = DilithiumPublicKeyAccount::space(
            parameter_set.public_key_size(),
            metadata_len,
        );
        
        if account_info.data_len() < required_space {
            return Err(DilithiumBpfError::AccountDataTooSmall.into());
        }
        
        Ok(())
    }
    
pub fn validate_multisig_account_space(
        account_info: &AccountInfo,
        num_signers: usize,
        description_len: Option<usize>,
    ) -> Result<()> {
        let required_space = DilithiumMultisigAccount::space(num_signers, description_len);
        
        if account_info.data_len() < required_space {
            return Err(DilithiumBpfError::AccountDataTooSmall.into());
        }
        
        Ok(())
    }
}

#[cfg(feature = "anchor")]
pub mod contexts {
    use super::*;
    
    #[derive(Accounts)]
    pub struct InitializeDilithiumKey<'info> {
        #[account(
            init,
            payer = payer,
            space = DilithiumPublicKeyAccount::space(1952, Some(100))
        )]
        pub dilithium_key: Account<'info, DilithiumPublicKeyAccount>,
        
        #[account(mut)]
        pub payer: Signer<'info>,
        
        pub system_program: Program<'info, System>,
    }
    
pub struct VerifyDilithiumSignature<'info> {
        pub dilithium_key: Account<'info, DilithiumPublicKeyAccount>,
        pub signer: Signer<'info>,
    }
    
pub struct InitializeDilithiumMultisig<'info> {
        #[account(
            init,
            payer = payer,
            space = DilithiumMultisigAccount::space(5, Some(200))
        )]
        pub multisig: Account<'info, DilithiumMultisigAccount>,
        
        #[account(mut)]
        pub payer: Signer<'info>,
        
        pub system_program: Program<'info, System>,
    }
    
pub struct MultisigVerify<'info> {
        pub multisig: Account<'info, DilithiumMultisigAccount>,
    }
    
pub struct InitializeDilithiumMultisig<'info> {
        #[account(
            init,
            payer = payer,
            space = DilithiumMultisigAccount::space(5, Some(200))
        )]
        pub multisig: Account<'info, DilithiumMultisigAccount>,
        
        #[account(mut)]
        pub payer: Signer<'info>,
        
        pub system_program: Program<'info, System>,
    }
    
pub struct VerifyDilithiumMultisig<'info> {
        pub multisig: Account<'info, DilithiumMultisigAccount>,
            
    }
}

#[cfg(all(test, feature = "anchor"))]
mod tests {
    use super::*;
    
    #[test]
    fn test_account_space_calculation() {
        let space = DilithiumPublicKeyAccount::space(1952, Some(100));
        assert!(space > 1952);
        
        let multisig_space = DilithiumMultisigAccount::space(3, Some(50));
        assert!(multisig_space > 96);
    }
    
    #[test]
    fn test_constraint_creation() {
        let constraint = DilithiumSignatureConstraint::new(
            vec![0u8; 1952],
            [0u8; 32],
            vec![0u8; 3293],
            ParameterSet::Dilithium3,
        );
        
        assert_eq!(constraint.public_key.len(), 1952);
        assert_eq!(constraint.signature.len(), 3293);
    }
    
    #[test]
    fn test_helper_functions() {
        let data = b"test instruction data";
        let hash = helpers::hash_instruction_data(data);
        assert_eq!(hash.len(), 32);
        
        let combined_hash = helpers::hash_combined_data(&[b"part1", b"part2", b"part3"]);
        assert_eq!(combined_hash.len(), 32);
        assert_ne!(hash, combined_hash);
    }
}