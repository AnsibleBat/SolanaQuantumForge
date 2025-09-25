#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
#![warn(clippy::all)]

pub use crate::errors::dilithium_bpf_error;

pub mod constants;
pub mod errors;
pub mod verify;
pub mod lattice;

#[cfg(feature = "anchor")]
pub mod anchor;

pub use constants::{ParameterSet, common, compute_units, memory};
pub use errors::{DilithiumBpfError, DilithiumBpfResult};
pub use verify::{
    verify_signature_hash, verify_signature_hash_with_context,
    batch_verify_signatures, batch_verify_all_signatures,
    VerificationContext
};

#[cfg(feature = "anchor")]
pub use anchor::{
    DilithiumPublicKeyAccount, DilithiumMultisigAccount,
    DilithiumSignatureConstraint, assert_dilithium_signature,
    assert_dilithium_signature_msg
};

pub mod prelude {
    pub use crate::{
        ParameterSet, DilithiumBpfError, DilithiumBpfResult,
        verify_signature_hash, VerificationContext,
        constants::compute_units,
    };
    
    #[cfg(feature = "anchor")]
    pub use crate::{
        DilithiumPublicKeyAccount, DilithiumMultisigAccount,
        assert_dilithium_signature
    };
}

pub mod api {
    use crate::{
        ParameterSet, verify_signature_hash,
        constants::compute_units
    };
    use solana_program::program_error::ProgramError;
    
    pub fn verify_dilithium_signature(
        parameter_set: ParameterSet,
        public_key_bytes: &[u8],
        message_hash: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), ProgramError> {
        verify_signature_hash(
            public_key_bytes,
            message_hash,
            signature_bytes,
            parameter_set,
        )
    }
    
    pub fn estimate_verification_cost(parameter_set: ParameterSet) -> u64 {
        compute_units::hash_verification_cost(parameter_set)
    }
    
    pub fn is_within_compute_limits(
        parameter_set: ParameterSet,
        batch_size: usize,
    ) -> bool {
        let total_cu = compute_units::hash_verification_cost(parameter_set) * batch_size as u64;
        total_cu <= 1_400_000
    }
}

pub mod utils {
    use crate::{
        ParameterSet, constants::{compute_units, memory},
        verify::utils as verify_utils
    };
    
    pub fn recommended_parameter_set_for_on_chain() -> ParameterSet {
        verify_utils::recommended_for_on_chain()
    }
    
    pub fn get_compute_unit_estimate(
        parameter_set: ParameterSet,
        is_hash_verification: bool,
    ) -> u64 {
        verify_utils::estimate_compute_units(parameter_set, is_hash_verification)
    }
    
    pub fn check_bpf_constraints(parameter_set: ParameterSet) -> bool {
        memory::fits_bpf_constraints(parameter_set)
    }
    
    pub fn max_batch_size_for_transaction(parameter_set: ParameterSet) -> usize {
        verify_utils::max_batch_size(parameter_set, 1_400_000)
    }
}

pub mod version {
    pub const VERSION: &str = env!("CARGO_PKG_VERSION");
    pub const NAME: &str = env!("CARGO_PKG_NAME");
    pub const DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");
    
    pub fn version_string() -> String {
        format!("{} v{}", NAME, VERSION)
    }
    
    pub fn full_version_string() -> String {
        format!("{} v{} - {}", NAME, VERSION, DESCRIPTION)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_basic_api() {
        let param_set = ParameterSet::Dilithium2;
        let estimate = api::estimate_verification_cost(param_set);
        assert!(estimate > 0);
        
        let within_limits = api::is_within_compute_limits(param_set, 10);
        assert!(within_limits);
    }
    
    #[test]
    fn test_utils() {
        let recommended = utils::recommended_parameter_set_for_on_chain();
        assert_eq!(recommended, ParameterSet::Dilithium2);
        
        let estimate = utils::get_compute_unit_estimate(ParameterSet::Dilithium2, true);
        assert!(estimate > 0);
        
        let constraints_ok = utils::check_bpf_constraints(ParameterSet::Dilithium2);
        assert!(constraints_ok);
        
        let max_batch = utils::max_batch_size_for_transaction(ParameterSet::Dilithium2);
        assert!(max_batch > 0);
    }
    
    #[test]
    fn test_version_info() {
        assert!(!version::VERSION.is_empty());
        assert!(!version::NAME.is_empty());
        assert!(!version::version_string().is_empty());
        assert!(!version::full_version_string().is_empty());
    }
    
    #[test]
    fn test_error_macro() {
        let error = dilithium_bpf_error!(InvalidPublicKey);
        assert_eq!(error, DilithiumBpfError::InvalidPublicKey);
    }
    
    #[test]
    fn test_parameter_set_sizes() {
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            assert!(param_set.public_key_size() > 0);
            assert!(param_set.signature_size() > 0);
            assert!(param_set.security_level() > 0);
        }
    }
}