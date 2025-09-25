#![deny(missing_docs)]
#![warn(clippy::all)]
#![cfg_attr(not(feature = "std"), no_std)]

pub use crate::errors::dilithium_error;
pub mod constants;
pub mod errors;
pub mod serialize;
pub mod keygen;
pub mod sign;
pub mod verify;
pub mod lattice;

pub use constants::{ParameterSet, common};
pub use errors::{DilithiumError, DilithiumResult};
pub use serialize::{
    DilithiumPublicKey, DilithiumSecretKey, DilithiumSignature, DilithiumKeypair
};

pub use keygen::{
    generate_keypair_random, generate_keypair_from_seed, generate_keypair_with_rng,
    derive_keypair, KeygenContext
};
pub use sign::{
    sign_direct, sign_prehashed, sign_hash, sign_multiple, sign_detached,
    sign_with_context, hash_message, SigningContext
};
pub use verify::{
    verify_direct, verify_prehashed, verify_hash, verify_multiple, verify_detached,
    verify_with_context, batch_verify, batch_verify_all, VerificationContext
};

pub mod prelude {
    pub use crate::{
        ParameterSet, DilithiumError, DilithiumResult,
        DilithiumPublicKey, DilithiumSecretKey, DilithiumSignature, DilithiumKeypair,
        generate_keypair_random, generate_keypair_from_seed, KeygenContext,
        sign_direct, sign_prehashed, sign_hash, hash_message, SigningContext,
        verify_direct, verify_prehashed, verify_hash, VerificationContext,
        constants::tradeoffs,
    };
}

pub mod api {
    use crate::{
        ParameterSet, DilithiumResult, DilithiumKeypair, DilithiumSignature,
        generate_keypair_random, sign_direct, verify_direct
    };
    
pub fn sign_message(
        parameter_set: ParameterSet,
        message: &[u8],
    ) -> DilithiumResult<(DilithiumKeypair, DilithiumSignature)> {
        let keypair = generate_keypair_random(parameter_set)?;
        let signature = sign_direct(&keypair.secret_key, message)?;
        Ok((keypair, signature))
    }
    
pub fn verify_message(
        keypair: &DilithiumKeypair,
        message: &[u8],
    ) -> DilithiumResult<bool> {
        verify_direct(&keypair.public_key, message, &keypair.signature)
    }
    
pub fn sign_message(
        parameter_set: ParameterSet,
        message: &[u8],
    ) -> DilithiumResult<(DilithiumKeypair, DilithiumSignature)> {
        let keypair = generate_keypair_random(parameter_set)?;
        let signature = sign_direct(&keypair.secret_key, message)?;
        Ok((keypair, signature))
    }
    
    pub fn verify_message(
        keypair: &DilithiumKeypair,
        message: &[u8],
        signature: &DilithiumSignature,
    ) -> DilithiumResult<bool> {
        verify_direct(&keypair.public_key, message, signature)
    }
    
    pub fn test_sign_verify_cycle(
        parameter_set: ParameterSet,
        message: &[u8],
    ) -> DilithiumResult<bool> {
        let (keypair, signature) = sign_message(parameter_set, message)?;
        verify_message(&keypair, message, &signature)
    }
}

pub mod utils {
    
    use crate::{
        ParameterSet, DilithiumResult, constants::tradeoffs,
        keygen::utils as keygen_utils, sign::utils as sign_utils,
        verify::utils as verify_utils
    };
    
    pub fn recommended_parameter_set(use_case: &str) -> ParameterSet {
        tradeoffs::recommended_for_use_case(use_case)
    }
    
    pub fn get_performance_profile(parameter_set: ParameterSet) -> tradeoffs::PerformanceProfile {
        tradeoffs::get_performance_profile(parameter_set)
    }
    
    pub fn estimate_cycle_time(parameter_set: ParameterSet) -> std::time::Duration {
        let keygen_time = keygen_utils::estimate_keygen_time(parameter_set);
        let sign_time = sign_utils::estimate_signing_time(parameter_set);
        let verify_time = verify_utils::estimate_verification_time(parameter_set);
        
        keygen_time + sign_time + verify_time
    }
    
    pub fn parameter_sets_compatible(set1: ParameterSet, set2: ParameterSet) -> bool {
        set1 == set2
    }
    
    pub fn get_size_info(parameter_set: ParameterSet) -> SizeInfo {
        SizeInfo {
            parameter_set,
            public_key_size: parameter_set.public_key_size(),
            secret_key_size: parameter_set.secret_key_size(),
            signature_size: parameter_set.signature_size(),
            security_level: parameter_set.security_level(),
        }
    }
    
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SizeInfo {
        pub parameter_set: ParameterSet,
        pub public_key_size: usize,
        pub secret_key_size: usize,
        pub signature_size: usize,
        pub security_level: u32,
    }
    
    impl std::fmt::Display for SizeInfo {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "{}: PK={} bytes, SK={} bytes, Sig={} bytes, Security={} bits",
                self.parameter_set.name(),
                self.public_key_size,
                self.secret_key_size,
                self.signature_size,
                self.security_level
            )
        }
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
    fn test_basic_functionality() {
        let param_set = ParameterSet::Dilithium2;
        let message = b"Test message for basic functionality";
        

        let result = api::test_sign_verify_cycle(param_set, message).unwrap();
        assert!(result);
    }
    
    #[test]
    fn test_prelude_imports() {
        use crate::prelude::*;
        
        let keypair = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
        let message = b"Prelude test message";
        
        let signature = sign_direct(&keypair.secret_key, message).unwrap();
        let is_valid = verify_direct(&keypair.public_key, message, &signature).unwrap();
        
        assert!(is_valid);
    }
    
    #[test]
    fn test_api_functions() {
        let param_set = ParameterSet::Dilithium2;
        let message = b"API test message";
        
        let (keypair, signature) = api::sign_message(param_set, message).unwrap();
        let is_valid = api::verify_message(&keypair, message, &signature).unwrap();
        
        assert!(is_valid);
    }
    
    #[test]
    fn test_utils() {
        let param_set = utils::recommended_parameter_set("wallet");
        assert_eq!(param_set, ParameterSet::Dilithium3);
        
        let profile = utils::get_performance_profile(param_set);
        assert!(profile.keygen_cycles > 0);
        
        let cycle_time = utils::estimate_cycle_time(param_set);
        assert!(cycle_time.as_nanos() > 0);
        
        assert!(utils::parameter_sets_compatible(param_set, param_set));
        assert!(!utils::parameter_sets_compatible(ParameterSet::Dilithium2, ParameterSet::Dilithium3));
        
        let size_info = utils::get_size_info(param_set);
        assert_eq!(size_info.parameter_set, param_set);
        assert!(size_info.public_key_size > 0);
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
        let error = dilithium_error!(InvalidPublicKey, "test error");
        match error {
            DilithiumError::InvalidPublicKey { reason } => {
                assert_eq!(reason, "test error");
            }
            _ => panic!("Wrong error type"),
        }
    }
    
    #[test]
    fn test_all_parameter_sets() {
        let message = b"Parameter set compatibility test";
        
        for &param_set in &[ParameterSet::Dilithium2, ParameterSet::Dilithium3, ParameterSet::Dilithium5] {
            let result = api::test_sign_verify_cycle(param_set, message);
            

            match result {
                Ok(valid) => assert!(valid),
                Err(DilithiumError::FeatureNotEnabled { .. }) => {

                    continue;
                }
                Err(e) => panic!("Unexpected error for {}: {:?}", param_set.name(), e),
            }
        }
    }
}