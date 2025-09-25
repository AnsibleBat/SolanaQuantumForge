#![cfg_attr(not(feature = "std"), no_std)]

use crate::constants::{ParameterSet, common, compute_units, memory};
use crate::errors::{DilithiumBpfError, DilithiumBpfResult, validation};
use pqcrypto_dilithium::*;
use solana_program::{
    program_error::ProgramError,
    msg,
};

#[derive(Debug, Clone, Copy)]
pub struct VerificationContext {
    pub parameter_set: ParameterSet,
    pub max_compute_units: u64,
    pub strict_validation: bool,
}

impl VerificationContext {
    pub const fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            max_compute_units: compute_units::verification_cost(parameter_set),
            strict_validation: true,
        }
    }
    
    pub const fn for_hash_verification(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            max_compute_units: compute_units::hash_verification_cost(parameter_set),
            strict_validation: true,
        }
    }
    
    pub const fn with_compute_limit(mut self, max_compute_units: u64) -> Self {
        self.max_compute_units = max_compute_units;
        self
    }
    
    pub const fn with_relaxed_validation(mut self) -> Self {
        self.strict_validation = false;
        self
    }
    
    pub const fn fits_bpf_constraints(&self) -> bool {
        memory::fits_bpf_constraints(self.parameter_set)
    }
}

pub fn verify_signature_hash(
    public_key_bytes: &[u8],
    message_hash: &[u8],
    signature_bytes: &[u8],
    parameter_set: ParameterSet,
) -> Result<(), ProgramError> {

    validation::validate_public_key_size(public_key_bytes, parameter_set)?;
    validation::validate_message_hash_size(message_hash)?;
    validation::validate_signature_size(signature_bytes, parameter_set)?;
    

    if !memory::fits_bpf_constraints(parameter_set) {
        msg!("Parameter set {} exceeds BPF constraints", parameter_set.name());
        return Err(DilithiumBpfError::MemoryError.into());
    }
    

    match parameter_set {
        ParameterSet::Dilithium2 => {
            #[cfg(feature = "dilithium2")]
            {
                verify_dilithium2(public_key_bytes, message_hash, signature_bytes)
            }
            #[cfg(not(feature = "dilithium2"))]
            {
                msg!("Dilithium2 feature not enabled");
                Err(DilithiumBpfError::FeatureNotEnabled.into())
            }
        }
        ParameterSet::Dilithium3 => {
            #[cfg(feature = "dilithium3")]
            {
                verify_dilithium3(public_key_bytes, message_hash, signature_bytes)
            }
            #[cfg(not(feature = "dilithium3"))]
            {
                msg!("Dilithium3 feature not enabled");
                Err(DilithiumBpfError::FeatureNotEnabled.into())
            }
        }
        ParameterSet::Dilithium5 => {
            #[cfg(feature = "dilithium5")]
            {
                verify_dilithium5(public_key_bytes, message_hash, signature_bytes)
            }
            #[cfg(not(feature = "dilithium5"))]
            {
                msg!("Dilithium5 feature not enabled");
                Err(DilithiumBpfError::FeatureNotEnabled.into())
            }
        }
    }
}

pub fn verify_signature_hash_with_context(
    public_key_bytes: &[u8],
    message_hash: &[u8],
    signature_bytes: &[u8],
    context: &VerificationContext,
) -> Result<(), ProgramError> {

    if context.strict_validation && !context.fits_bpf_constraints() {
        msg!("Verification context exceeds BPF constraints");
        return Err(DilithiumBpfError::MemoryError.into());
    }
    
    verify_signature_hash(
        public_key_bytes,
        message_hash,
        signature_bytes,
        context.parameter_set,
    )
}

pub fn batch_verify_signatures(
    verifications: &[(ParameterSet, &[u8], &[u8], &[u8])],
    max_total_compute_units: u64,
) -> Result<Vec<bool>, ProgramError> {
    let mut results = Vec::with_capacity(verifications.len());
    let mut total_estimated_cu = 0u64;
    
    for (param_set, pk_bytes, hash, sig_bytes) in verifications {

        let estimated_cu = compute_units::hash_verification_cost(*param_set);
        if total_estimated_cu + estimated_cu > max_total_compute_units {
            msg!("Batch verification would exceed compute unit limit");
            return Err(DilithiumBpfError::ComputeUnitLimitExceeded.into());
        }
        
        match verify_signature_hash(pk_bytes, hash, sig_bytes, *param_set) {
            Ok(()) => results.push(true),
            Err(ProgramError::Custom(code)) if code == DilithiumBpfError::InvalidSignature as u32 => {
                results.push(false)
            }
            Err(e) => return Err(e),
        }
        
        total_estimated_cu += estimated_cu;
    }
    
    Ok(results)
}

pub fn batch_verify_all_signatures(
    verifications: &[(ParameterSet, &[u8], &[u8], &[u8])],
    max_total_compute_units: u64,
) -> Result<bool, ProgramError> {
    let results = batch_verify_signatures(verifications, max_total_compute_units)?;
    Ok(results.iter().all(|&valid| valid))
}

#[cfg(feature = "dilithium2")]
fn verify_dilithium2(
    public_key_bytes: &[u8],
    message_hash: &[u8],
    signature_bytes: &[u8],
) -> Result<(), ProgramError> {
    let pk = dilithium2::PublicKey::from_bytes(public_key_bytes)
        .map_err(|_| DilithiumBpfError::InvalidPublicKey)?;
    
    let sig = dilithium2::Signature::from_bytes(signature_bytes)
        .map_err(|_| DilithiumBpfError::InvalidSignatureFormat)?;
    
    dilithium2::verify(message_hash, &sig, &pk)
        .map_err(|_| DilithiumBpfError::InvalidSignature)?;
    
    Ok(())
}

#[cfg(feature = "dilithium3")]
fn verify_dilithium3(
    public_key_bytes: &[u8],
    message_hash: &[u8],
    signature_bytes: &[u8],
) -> Result<(), ProgramError> {
    let pk = dilithium3::PublicKey::from_bytes(public_key_bytes)
        .map_err(|_| DilithiumBpfError::InvalidPublicKey)?;
    
    let sig = dilithium3::Signature::from_bytes(signature_bytes)
        .map_err(|_| DilithiumBpfError::InvalidSignatureFormat)?;
    
    dilithium3::verify(message_hash, &sig, &pk)
        .map_err(|_| DilithiumBpfError::InvalidSignature)?;
    
    Ok(())
}

#[cfg(feature = "dilithium5")]
fn verify_dilithium5(
    public_key_bytes: &[u8],
    message_hash: &[u8],
    signature_bytes: &[u8],
) -> Result<(), ProgramError> {
    let pk = dilithium5::PublicKey::from_bytes(public_key_bytes)
        .map_err(|_| DilithiumBpfError::InvalidPublicKey)?;
    
    let sig = dilithium5::Signature::from_bytes(signature_bytes)
        .map_err(|_| DilithiumBpfError::InvalidSignatureFormat)?;
    
    dilithium5::verify(message_hash, &sig, &pk)
        .map_err(|_| DilithiumBpfError::InvalidSignature)?;
    
    Ok(())
}

pub mod utils {
    use super::*;
    
    pub const fn estimate_compute_units(
        parameter_set: ParameterSet,
        is_hash_verification: bool,
    ) -> u64 {
        if is_hash_verification {
            compute_units::hash_verification_cost(parameter_set)
        } else {
            compute_units::verification_cost(parameter_set)
        }
    }
    
    pub fn is_parameter_set_supported(parameter_set: ParameterSet) -> bool {
        match parameter_set {
            ParameterSet::Dilithium2 => cfg!(feature = "dilithium2"),
            ParameterSet::Dilithium3 => cfg!(feature = "dilithium3"),
            ParameterSet::Dilithium5 => cfg!(feature = "dilithium5"),
        }
    }
    
    pub const fn recommended_for_on_chain() -> ParameterSet {

        ParameterSet::Dilithium2
    }
    
    pub const fn max_batch_size(
        parameter_set: ParameterSet,
        total_cu_limit: u64,
    ) -> usize {
        let per_verification_cu = compute_units::hash_verification_cost(parameter_set);
        (total_cu_limit / per_verification_cu) as usize
    }
    
    pub fn validate_transaction_limits(
        parameter_set: ParameterSet,
        batch_size: usize,
    ) -> DilithiumBpfResult<()> {

        const MAX_TRANSACTION_CU: u64 = 1_400_000;
        
        let total_cu = compute_units::hash_verification_cost(parameter_set) * batch_size as u64;
        
        if total_cu > MAX_TRANSACTION_CU {
            Err(DilithiumBpfError::ComputeUnitLimitExceeded)
        } else {
            Ok(())
        }
    }
}

pub mod instruction {
    use super::*;
    use borsh::{BorshDeserialize, BorshSerialize};
    
    #[derive(BorshSerialize, BorshDeserialize, Debug, Clone)]
    pub struct VerifySignatureInstruction {
        pub parameter_set: ParameterSet,
        pub public_key: Vec<u8>,
        pub message_hash: [u8; 32],
        pub signature: Vec<u8>,
    }
    
    #[derive(BorshSerialize, BorshDeserialize, Debug, Clone)]
    pub struct BatchVerifyInstruction {
        pub max_compute_units: u64,
        pub verifications: Vec<VerificationData>,
    }
    
    #[derive(BorshSerialize, BorshDeserialize, Debug, Clone)]
    pub struct VerificationData {
        pub parameter_set: ParameterSet,
        pub public_key: Vec<u8>,
        pub message_hash: [u8; 32],
        pub signature: Vec<u8>,
    }
    
    impl VerifySignatureInstruction {
        pub fn execute(&self) -> Result<(), ProgramError> {
            verify_signature_hash(
                &self.public_key,
                &self.message_hash,
                &self.signature,
                self.parameter_set,
            )
        }
        
        pub fn validate(&self) -> DilithiumBpfResult<()> {
            validation::validate_public_key_size(&self.public_key, self.parameter_set)?;
            validation::validate_signature_size(&self.signature, self.parameter_set)?;
            
            if !utils::is_parameter_set_supported(self.parameter_set) {
                return Err(DilithiumBpfError::FeatureNotEnabled);
            }
            
            Ok(())
        }
    }
    
    impl BatchVerifyInstruction {
        pub fn execute(&self) -> Result<Vec<bool>, ProgramError> {
            let verifications: Vec<_> = self.verifications.iter()
                .map(|v| (v.parameter_set, v.public_key.as_slice(), v.message_hash.as_slice(), v.signature.as_slice()))
                .collect();
            
            batch_verify_signatures(&verifications, self.max_compute_units)
        }
        
        pub fn validate(&self) -> DilithiumBpfResult<()> {
            if self.verifications.is_empty() {
                return Err(DilithiumBpfError::InvalidInstructionData);
            }
            
            for verification in &self.verifications {
                validation::validate_public_key_size(&verification.public_key, verification.parameter_set)?;
                validation::validate_signature_size(&verification.signature, verification.parameter_set)?;
                
                if !utils::is_parameter_set_supported(verification.parameter_set) {
                    return Err(DilithiumBpfError::FeatureNotEnabled);
                }
            }
            
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_verification_context() {
        let ctx = VerificationContext::new(ParameterSet::Dilithium2);
        assert_eq!(ctx.parameter_set, ParameterSet::Dilithium2);
        assert!(ctx.strict_validation);
        assert!(ctx.fits_bpf_constraints());
        
        let ctx_hash = VerificationContext::for_hash_verification(ParameterSet::Dilithium3);
        assert_eq!(ctx_hash.max_compute_units, compute_units::hash_verification_cost(ParameterSet::Dilithium3));
    }
    
    #[test]
    fn test_compute_unit_estimation() {
        let cu_hash = utils::estimate_compute_units(ParameterSet::Dilithium2, true);
        let cu_full = utils::estimate_compute_units(ParameterSet::Dilithium2, false);
        
        assert!(cu_hash < cu_full);
        assert!(cu_hash > 0);
    }
    
    #[test]
    fn test_batch_size_calculation() {
        let max_size = utils::max_batch_size(ParameterSet::Dilithium2, 1_000_000);
        assert!(max_size > 0);
        

        assert!(max_size >= 10);
    }
    
    #[test]
    fn test_transaction_limits() {

        assert!(utils::validate_transaction_limits(ParameterSet::Dilithium2, 10).is_ok());
        

        assert!(utils::validate_transaction_limits(ParameterSet::Dilithium5, 100).is_err());
    }
    
    #[test]
    fn test_parameter_set_support() {

        let _supported = utils::is_parameter_set_supported(ParameterSet::Dilithium2);
        let _recommended = utils::recommended_for_on_chain();
    }
}