use crate::constants::{ParameterSet, common};
use crate::errors::{DilithiumError, DilithiumResult};
use crate::serialize::{DilithiumSecretKey, DilithiumSignature};
use pqcrypto_dilithium::*;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub struct SigningContext {
    pub parameter_set: ParameterSet,
    pub pre_hash: bool,
    pub max_direct_message_size: usize,
}

impl SigningContext {
    pub fn new(parameter_set: ParameterSet) -> Self {
        Self {
            parameter_set,
            pre_hash: false,
            max_direct_message_size: common::MAX_MESSAGE_SIZE,
        }
    }
    
    pub fn with_pre_hash(mut self) -> Self {
        self.pre_hash = true;
        self
    }
    
    pub fn with_max_message_size(mut self, size: usize) -> Self {
        self.max_direct_message_size = size;
        self
    }
    
    pub fn sign(
        &self,
        secret_key: &DilithiumSecretKey,
        message: &[u8],
    ) -> DilithiumResult<DilithiumSignature> {
        if self.pre_hash || message.len() > self.max_direct_message_size {
            sign_prehashed(secret_key, message)
        } else {
            sign_direct(secret_key, message)
        }
    }
}

pub fn sign_direct(
    secret_key: &DilithiumSecretKey,
    message: &[u8],
) -> DilithiumResult<DilithiumSignature> {

    secret_key.validate()?;
    
    if message.is_empty() {
        return Err(DilithiumError::invalid_message(
            "Message cannot be empty"
        ));
    }
    
    if message.len() > common::MAX_MESSAGE_SIZE {
        return Err(DilithiumError::invalid_message(
            format!(
                "Message too large for direct signing: {} bytes (max: {})",
                message.len(),
                common::MAX_MESSAGE_SIZE
            )
        ));
    }
    

    match secret_key.parameter_set {
        ParameterSet::Dilithium2 => {
            #[cfg(feature = "dilithium2")]
            {
                let sk = dilithium2::SecretKey::from_bytes(secret_key.as_bytes())
                    .map_err(|e| DilithiumError::signing_error(format!("Invalid secret key: {}", e)))?;
                
                let sig = dilithium2::sign(message, &sk);
                DilithiumSignature::from_bytes(secret_key.parameter_set, sig.as_bytes())
            }
            #[cfg(not(feature = "dilithium2"))]
            {
                Err(DilithiumError::FeatureNotEnabled {
                    feature: "dilithium2".to_string(),
                })
            }
        }
        ParameterSet::Dilithium3 => {
            #[cfg(feature = "dilithium3")]
            {
                let sk = dilithium3::SecretKey::from_bytes(secret_key.as_bytes())
                    .map_err(|e| DilithiumError::signing_error(format!("Invalid secret key: {}", e)))?;
                
                let sig = dilithium3::sign(message, &sk);
                DilithiumSignature::from_bytes(secret_key.parameter_set, sig.as_bytes())
            }
            #[cfg(not(feature = "dilithium3"))]
            {
                Err(DilithiumError::FeatureNotEnabled {
                    feature: "dilithium3".to_string(),
                })
            }
        }
        ParameterSet::Dilithium5 => {
            #[cfg(feature = "dilithium5")]
            {
                let sk = dilithium5::SecretKey::from_bytes(secret_key.as_bytes())
                    .map_err(|e| DilithiumError::signing_error(format!("Invalid secret key: {}", e)))?;
                
                let sig = dilithium5::sign(message, &sk);
                DilithiumSignature::from_bytes(secret_key.parameter_set, sig.as_bytes())
            }
            #[cfg(not(feature = "dilithium5"))]
            {
                Err(DilithiumError::FeatureNotEnabled {
                    feature: "dilithium5".to_string(),
                })
            }
        }
    }
}

pub fn sign_prehashed(
    secret_key: &DilithiumSecretKey,
    message: &[u8],
) -> DilithiumResult<DilithiumSignature> {

    let message_hash = hash_message(message);
    

    let result = sign_direct(secret_key, &message_hash);
    
    result
}

pub fn sign_hash(
    secret_key: &DilithiumSecretKey,
    message_hash: &[u8; 32],
) -> DilithiumResult<DilithiumSignature> {
    sign_direct(secret_key, message_hash)
}

pub fn sign_multiple(
    secret_key: &DilithiumSecretKey,
    messages: &[&[u8]],
    pre_hash: bool,
) -> DilithiumResult<Vec<DilithiumSignature>> {
    let mut signatures = Vec::with_capacity(messages.len());
    
    for message in messages {
        let signature = if pre_hash {
            sign_prehashed(secret_key, message)?
        } else {
            sign_direct(secret_key, message)?
        };
        signatures.push(signature);
    }
    
    Ok(signatures)
}

pub fn sign_detached(
    secret_key: &DilithiumSecretKey,
    message: &[u8],
) -> DilithiumResult<(DilithiumSignature, [u8; 32])> {
    let message_hash = hash_message(message);
    let signature = sign_hash(secret_key, &message_hash)?;
    Ok((signature, message_hash))
}

pub fn sign_with_context(
    secret_key: &DilithiumSecretKey,
    message: &[u8],
    context: &[u8],
) -> DilithiumResult<DilithiumSignature> {

    let mut combined = Vec::with_capacity(message.len() + context.len() + 8);
    combined.extend_from_slice(&(message.len() as u32).to_le_bytes());
    combined.extend_from_slice(&(context.len() as u32).to_le_bytes());
    combined.extend_from_slice(message);
    combined.extend_from_slice(context);
    

    let result = sign_prehashed(secret_key, &combined);
    

    combined.zeroize();
    
    result
}

pub fn hash_message(message: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(message);
    hasher.finalize().into()
}

pub fn validate_signature_format(
    signature: &DilithiumSignature,
    expected_parameter_set: ParameterSet,
) -> DilithiumResult<()> {
    signature.validate()?;
    
    if signature.parameter_set != expected_parameter_set {
        return Err(DilithiumError::UnsupportedParameterSet {
            param_set: format!(
                "Expected {}, got {}",
                expected_parameter_set.name(),
                signature.parameter_set.name()
            ),
        });
    }
    
    Ok(())
}

pub mod utils {
    use super::*;
    
    pub fn estimate_signing_time(parameter_set: ParameterSet) -> std::time::Duration {
        use crate::constants::tradeoffs::get_performance_profile;
        
        let profile = get_performance_profile(parameter_set);

        std::time::Duration::from_nanos(profile.sign_cycles)
    }
    
    pub fn signature_size(parameter_set: ParameterSet) -> usize {
        parameter_set.signature_size()
    }
    
    pub fn should_pre_hash(message_size: usize) -> bool {
        message_size > common::MAX_MESSAGE_SIZE
    }
    
    pub fn context_for_use_case(use_case: &str) -> SigningContext {
        let parameter_set = crate::constants::tradeoffs::recommended_for_use_case(use_case);
        
        match use_case {
            "on_chain" | "solana" => SigningContext::new(parameter_set).with_pre_hash(),
            "high_throughput" => SigningContext::new(ParameterSet::Dilithium2),
            _ => SigningContext::new(parameter_set),
        }
    }
    
    pub fn benchmark_signing(
        secret_key: &DilithiumSecretKey,
        message_size: usize,
        iterations: usize,
    ) -> DilithiumResult<std::time::Duration> {
        let message = vec![0u8; message_size];
        let start = std::time::Instant::now();
        
        for _ in 0..iterations {
            let _ = sign_direct(secret_key, &message)?;
        }
        
        Ok(start.elapsed() / iterations as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::ParameterSet;
    use crate::keygen::generate_keypair_random;
    
    #[test]
    fn test_direct_signing() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Hello, quantum-safe world!";
        
        let signature = sign_direct(&keypair.secret_key, message).unwrap();
        
        assert_eq!(signature.parameter_set, param_set);
        assert_eq!(signature.size(), param_set.signature_size());
        assert!(validate_signature_format(&signature, param_set).is_ok());
    }
    
    #[test]
    fn test_prehashed_signing() {
        let param_set = ParameterSet::Dilithium3;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"This message will be hashed before signing";
        
        let signature = sign_prehashed(&keypair.secret_key, message).unwrap();
        
        assert_eq!(signature.parameter_set, param_set);
        assert_eq!(signature.size(), param_set.signature_size());
    }
    
    #[test]
    fn test_hash_signing() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Test message for hashing";
        let message_hash = hash_message(message);
        
        let signature = sign_hash(&keypair.secret_key, &message_hash).unwrap();
        
        assert_eq!(signature.parameter_set, param_set);
        assert_eq!(signature.size(), param_set.signature_size());
    }
    
    #[test]
    fn test_signing_context() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Context-based signing test";
        
        let context = SigningContext::new(param_set).with_pre_hash();
        let signature = context.sign(&keypair.secret_key, message).unwrap();
        
        assert_eq!(signature.parameter_set, param_set);
    }
    
    #[test]
    fn test_multiple_signing() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let messages = vec![b"Message 1".as_slice(), b"Message 2".as_slice(), b"Message 3".as_slice()];
        
        let signatures = sign_multiple(&keypair.secret_key, &messages, false).unwrap();
        
        assert_eq!(signatures.len(), messages.len());
        for signature in &signatures {
            assert_eq!(signature.parameter_set, param_set);
        }
    }
    
    #[test]
    fn test_detached_signing() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Detached signature test";
        
        let (signature, hash) = sign_detached(&keypair.secret_key, message).unwrap();
        
        assert_eq!(signature.parameter_set, param_set);
        assert_eq!(hash, hash_message(message));
    }
    
    #[test]
    fn test_context_signing() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Message with context";
        let context = b"test_context";
        
        let signature = sign_with_context(&keypair.secret_key, message, context).unwrap();
        
        assert_eq!(signature.parameter_set, param_set);
    }
    
    #[test]
    fn test_empty_message_error() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let empty_message = b"";
        
        let result = sign_direct(&keypair.secret_key, empty_message);
        assert!(result.is_err());
        
        match result.unwrap_err() {
            DilithiumError::InvalidMessage { .. } => {},
            _ => panic!("Expected InvalidMessage error"),
        }
    }
    
    #[test]
    fn test_large_message_error() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let large_message = vec![0u8; common::MAX_MESSAGE_SIZE + 1];
        
        let result = sign_direct(&keypair.secret_key, &large_message);
        assert!(result.is_err());
    }
    
    #[test]
    fn test_hash_message() {
        let message = b"Test message for hashing";
        let hash1 = hash_message(message);
        let hash2 = hash_message(message);
        

        assert_eq!(hash1, hash2);
        assert_eq!(hash1.len(), 32);
        

        let different_message = b"Different test message";
        let hash3 = hash_message(different_message);
        assert_ne!(hash1, hash3);
    }
    
    #[test]
    fn test_utils() {
        let param_set = ParameterSet::Dilithium2;
        
        let signing_time = utils::estimate_signing_time(param_set);
        assert!(signing_time.as_nanos() > 0);
        
        let sig_size = utils::signature_size(param_set);
        assert_eq!(sig_size, param_set.signature_size());
        
        assert!(utils::should_pre_hash(common::MAX_MESSAGE_SIZE + 1));
        assert!(!utils::should_pre_hash(100));
        
        let context = utils::context_for_use_case("on_chain");
        assert!(context.pre_hash);
    }
}