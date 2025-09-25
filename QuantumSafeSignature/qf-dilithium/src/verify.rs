use crate::constants::{ParameterSet, common};
use crate::errors::{DilithiumError, DilithiumResult};
use crate::serialize::{DilithiumPublicKey, DilithiumSignature};
use crate::sign::hash_message;
use pqcrypto_dilithium::*;

#[derive(Debug, Clone)]
pub struct VerificationContext {
    pub parameter_set: ParameterSet,
    pub pre_hash: bool,
    pub max_direct_message_size: usize,
}

impl VerificationContext {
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
    
    pub fn verify(
        &self,
        public_key: &DilithiumPublicKey,
        message: &[u8],
        signature: &DilithiumSignature,
    ) -> DilithiumResult<bool> {
        if self.pre_hash || message.len() > self.max_direct_message_size {
            verify_prehashed(public_key, message, signature)
        } else {
            verify_direct(public_key, message, signature)
        }
    }
}

pub fn verify_direct(
    public_key: &DilithiumPublicKey,
    message: &[u8],
    signature: &DilithiumSignature,
) -> DilithiumResult<bool> {
    public_key.validate()?;
    signature.validate()?;
    
    if public_key.parameter_set != signature.parameter_set {
        return Err(DilithiumError::UnsupportedParameterSet {
            param_set: format!(
                "Public key uses {}, signature uses {}",
                public_key.parameter_set.name(),
                signature.parameter_set.name()
            ),
        });
    }
    
    if message.is_empty() {
        return Err(DilithiumError::invalid_message(
            "Message cannot be empty"
        ));
    }
    
    if message.len() > common::MAX_MESSAGE_SIZE {
        return Err(DilithiumError::invalid_message(
            format!(
                "Message too large for direct verification: {} bytes (max: {})",
                message.len(),
                common::MAX_MESSAGE_SIZE
            )
        ));
    }
    
    match public_key.parameter_set {
        ParameterSet::Dilithium2 => {
            #[cfg(feature = "dilithium2")]
            {
                let pk = dilithium2::PublicKey::from_bytes(public_key.as_bytes())
                    .map_err(|e| DilithiumError::verification_error(format!("Invalid public key: {}", e)))?;
                
                let sig = dilithium2::Signature::from_bytes(signature.as_bytes())
                    .map_err(|e| DilithiumError::verification_error(format!("Invalid signature: {}", e)))?;
                
                match dilithium2::verify(message, &sig, &pk) {
                    Ok(()) => Ok(true),
                    Err(_) => Ok(false),
                }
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
                let pk = dilithium3::PublicKey::from_bytes(public_key.as_bytes())
                    .map_err(|e| DilithiumError::verification_error(format!("Invalid public key: {}", e)))?;
                
                let sig = dilithium3::Signature::from_bytes(signature.as_bytes())
                    .map_err(|e| DilithiumError::verification_error(format!("Invalid signature: {}", e)))?;
                
                match dilithium3::verify(message, &sig, &pk) {
                    Ok(()) => Ok(true),
                    Err(_) => Ok(false),
                }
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
                let pk = dilithium5::PublicKey::from_bytes(public_key.as_bytes())
                    .map_err(|e| DilithiumError::verification_error(format!("Invalid public key: {}", e)))?;
                
                let sig = dilithium5::Signature::from_bytes(signature.as_bytes())
                    .map_err(|e| DilithiumError::verification_error(format!("Invalid signature: {}", e)))?;
                
                match dilithium5::verify(message, &sig, &pk) {
                    Ok(()) => Ok(true),
                    Err(_) => Ok(false),
                }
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


pub fn verify_prehashed(
    public_key: &DilithiumPublicKey,
    message: &[u8],
    signature: &DilithiumSignature,
) -> DilithiumResult<bool> {
    let message_hash = hash_message(message);
    verify_direct(public_key, &message_hash, signature)
}


pub fn verify_hash(
    public_key: &DilithiumPublicKey,
    message_hash: &[u8; 32],
    signature: &DilithiumSignature,
) -> DilithiumResult<bool> {
    verify_direct(public_key, message_hash, signature)
}


pub fn verify_multiple(
    public_key: &DilithiumPublicKey,
    messages: &[&[u8]],
    signatures: &[DilithiumSignature],
    pre_hash: bool,
) -> DilithiumResult<Vec<bool>> {
    if messages.len() != signatures.len() {
        return Err(DilithiumError::invalid_message(
            "Number of messages and signatures must match"
        ));
    }
    
    let mut results = Vec::with_capacity(messages.len());
    
    for (message, signature) in messages.iter().zip(signatures.iter()) {
        let result = if pre_hash {
            verify_prehashed(public_key, message, signature)?
        } else {
            verify_direct(public_key, message, signature)?
        };
        results.push(result);
    }
    
    Ok(results)
}


pub fn verify_detached(
    public_key: &DilithiumPublicKey,
    message_hash: &[u8; 32],
    signature: &DilithiumSignature,
) -> DilithiumResult<bool> {
    verify_hash(public_key, message_hash, signature)
}


pub fn verify_with_context(
    public_key: &DilithiumPublicKey,
    message: &[u8],
    context: &[u8],
    signature: &DilithiumSignature,
) -> DilithiumResult<bool> {
    
    let mut combined = Vec::with_capacity(message.len() + context.len() + 8);
    combined.extend_from_slice(&(message.len() as u32).to_le_bytes());
    combined.extend_from_slice(&(context.len() as u32).to_le_bytes());
    combined.extend_from_slice(message);
    combined.extend_from_slice(context);
    
    verify_prehashed(public_key, &combined, signature)
}

pub fn batch_verify(
    public_keys: &[DilithiumPublicKey],
    messages: &[&[u8]],
    signatures: &[DilithiumSignature],
    pre_hash: bool,
) -> DilithiumResult<Vec<bool>> {
    if public_keys.len() != messages.len() || messages.len() != signatures.len() {
    
    let mut results = Vec::with_capacity(public_keys.len());
    
    for (public_key, message, signature) in public_keys.iter().zip(messages.iter()).zip(signatures.iter()) {
        let result = if pre_hash {
            verify_prehashed(public_key, message, signature)?
        } else {
            verify_direct(public_key, message, signature)?
        };
        results.push(result);
    }
    
    Ok(results)
}

pub fn batch_verify(
    public_keys: &[DilithiumPublicKey],
    messages: &[&[u8]],
    signatures: &[DilithiumSignature],
    pre_hash: bool,
) -> DilithiumResult<Vec<bool>> {
    if public_keys.len() != messages.len() || messages.len() != signatures.len() {
        return Err(DilithiumError::invalid_message(
            "Number of public keys, messages, and signatures must match"
        ));
    }
    
    let mut results = Vec::with_capacity(public_keys.len());
    
    for ((public_key, message), signature) in public_keys.iter().zip(messages.iter()).zip(signatures.iter()) {
        let result = if pre_hash {
            verify_prehashed(public_key, message, signature)?
        } else {
            verify_direct(public_key, message, signature)?
        };
        results.push(result);
    }
    
    Ok(results)
}

pub fn batch_verify_all(
    public_keys: &[DilithiumPublicKey],
    messages: &[&[u8]],
    signatures: &[DilithiumSignature],
    pre_hash: bool,
) -> DilithiumResult<bool> {
    let results = batch_verify(public_keys, messages, signatures, pre_hash)?;
    Ok(results.iter().all(|&valid| valid))
}

pub fn verify_with_details(
    public_key: &DilithiumPublicKey,
    message: &[u8],
    signature: &DilithiumSignature,
) -> DilithiumResult<()> {
    match verify_direct(public_key, message, signature) {
        Ok(true) => Ok(()),
        Ok(false) => Err(DilithiumError::InvalidSignature),
        Err(e) => Err(e),
    }
}
pub fn verify_with_details(
    public_key: &DilithiumPublicKey,
    message: &[u8],
    signature: &DilithiumSignature,
) -> DilithiumResult<()> {
    match verify_direct(public_key, message, signature) {
        Ok(true) => Ok(()),
        Ok(false) => Err(DilithiumError::InvalidSignature),
        Err(e) => Err(e),
    }
}


pub mod utils {
    use super::*;
    
   
    pub fn estimate_verification_time(parameter_set: ParameterSet) -> std::time::Duration {
        use crate::constants::tradeoffs::get_performance_profile;
        
        let profile = get_performance_profile(parameter_set);
        std::time::Duration::from_nanos(profile.verify_cycles)
    }
    
   
    pub fn should_pre_hash(message_size: usize) -> bool {
        message_size > common::MAX_MESSAGE_SIZE
    }
    
    
    pub fn context_for_use_case(use_case: &str) -> VerificationContext {
        let parameter_set = crate::constants::tradeoffs::recommended_for_use_case(use_case);
        
        match use_case {
            "on_chain" | "solana" => VerificationContext::new(parameter_set).with_pre_hash(),
            "high_throughput" => VerificationContext::new(ParameterSet::Dilithium2),
            _ => VerificationContext::new(parameter_set),
        }
    }
    
    
    pub fn benchmark_verification(
        public_key: &DilithiumPublicKey,
        message_size: usize,
        signature: &DilithiumSignature,
        iterations: usize,
    ) -> DilithiumResult<std::time::Duration> {
        let message = vec![0u8; message_size];
        let start = std::time::Instant::now();
        
        for _ in 0..iterations {
            let _ = verify_direct(public_key, &message, signature)?;
        }
        
        Ok(start.elapsed() / iterations as u32)
    }
    
    
    pub fn validate_compatibility(
        public_key: &DilithiumPublicKey,
        signature: &DilithiumSignature,
    ) -> DilithiumResult<()> {
        public_key.validate()?;
        signature.validate()?;
        
        if public_key.parameter_set != signature.parameter_set {
            return Err(DilithiumError::UnsupportedParameterSet {
                param_set: format!(
                    "Public key uses {}, signature uses {}",
                    public_key.parameter_set.name(),
                    signature.parameter_set.name()
                ),
            });
        }
        
        Ok(())
    }
    
    
    pub fn estimate_compute_units(parameter_set: ParameterSet) -> u64 {
        
        match parameter_set {
            ParameterSet::Dilithium2 => 50_000,  
            ParameterSet::Dilithium3 => 75_000,  
            ParameterSet::Dilithium5 => 120_000, 
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::ParameterSet;
    use crate::keygen::generate_keypair_random;
    use crate::sign::{sign_direct, sign_prehashed, sign_with_context, sign_detached};
    
    #[test]
    fn test_direct_verification() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Hello, quantum-safe world!";
        
        let signature = sign_direct(&keypair.secret_key, message).unwrap();
        let is_valid = verify_direct(&keypair.public_key, message, &signature).unwrap();
        
        assert!(is_valid);
    }
    
    #[test]
    fn test_prehashed_verification() {
        let param_set = ParameterSet::Dilithium3;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"This message will be hashed before signing and verification";
        
        let signature = sign_prehashed(&keypair.secret_key, message).unwrap();
        let is_valid = verify_prehashed(&keypair.public_key, message, &signature).unwrap();
        
        assert!(is_valid);
    }
    
    #[test]
    fn test_hash_verification() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Test message for hash verification";
        let message_hash = hash_message(message);
        
        let signature = crate::sign::sign_hash(&keypair.secret_key, &message_hash).unwrap();
        let is_valid = verify_hash(&keypair.public_key, &message_hash, &signature).unwrap();
        
        assert!(is_valid);
    }
    
    #[test]
    fn test_verification_context() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Context-based verification test";
        
        let signature = sign_prehashed(&keypair.secret_key, message).unwrap();
        
        let context = VerificationContext::new(param_set).with_pre_hash();
        let is_valid = context.verify(&keypair.public_key, message, &signature).unwrap();
        
        assert!(is_valid);
    }
    
    #[test]
    fn test_multiple_verification() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let messages = vec![b"Message 1".as_slice(), b"Message 2".as_slice(), b"Message 3".as_slice()];
        
        let signatures: Vec<_> = messages.iter()
            .map(|msg| sign_direct(&keypair.secret_key, msg).unwrap())
            .collect();
        
        let results = verify_multiple(&keypair.public_key, &messages, &signatures, false).unwrap();
        
        assert_eq!(results.len(), messages.len());
        assert!(results.iter().all(|&valid| valid));
    }
    
    #[test]
    fn test_detached_verification() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Detached signature verification test";
        
        let (signature, hash) = sign_detached(&keypair.secret_key, message).unwrap();
        let is_valid = verify_detached(&keypair.public_key, &hash, &signature).unwrap();
        
        assert!(is_valid);
    }
    
    #[test]
    fn test_context_verification() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Message with context";
        let context = b"test_context";
        
        let signature = sign_with_context(&keypair.secret_key, message, context).unwrap();
        let is_valid = verify_with_context(&keypair.public_key, message, context, &signature).unwrap();
        
        assert!(is_valid);
    }
    
    #[test]
    fn test_batch_verification() {
        let param_set = ParameterSet::Dilithium2;
        let keypairs: Vec<_> = (0..3).map(|_| generate_keypair_random(param_set).unwrap()).collect();
        let messages = vec![b"Message 1".as_slice(), b"Message 2".as_slice(), b"Message 3".as_slice()];
        
        let public_keys: Vec<_> = keypairs.iter().map(|kp| kp.public_key.clone()).collect();
        let signatures: Vec<_> = keypairs.iter().zip(messages.iter())
            .map(|(kp, msg)| sign_direct(&kp.secret_key, msg).unwrap())
            .collect();
        
        let results = batch_verify(&public_keys, &messages, &signatures, false).unwrap();
        
        assert_eq!(results.len(), messages.len());
        assert!(results.iter().all(|&valid| valid));
        
        let all_valid = batch_verify_all(&public_keys, &messages, &signatures, false).unwrap();
        assert!(all_valid);
    }
    
    #[test]
    fn test_invalid_signature() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Original message";
        let wrong_message = b"Wrong message";
        
        let signature = sign_direct(&keypair.secret_key, message).unwrap();
        let is_valid = verify_direct(&keypair.public_key, wrong_message, &signature).unwrap();
        
        assert!(!is_valid);
    }
    
    #[test]
    fn test_parameter_set_mismatch() {
        let keypair2 = generate_keypair_random(ParameterSet::Dilithium2).unwrap();
        let keypair3 = generate_keypair_random(ParameterSet::Dilithium3).unwrap();
        let message = b"Test message";
        
        let signature = sign_direct(&keypair2.secret_key, message).unwrap();
        let result = verify_direct(&keypair3.public_key, message, &signature);
        
        assert!(result.is_err());
        match result.unwrap_err() {
            DilithiumError::UnsupportedParameterSet { .. } => {},
            _ => panic!("Expected UnsupportedParameterSet error"),
        }
    }
    
    #[test]
    fn test_empty_message_error() {
        let param_set = ParameterSet::Dilithium2;
        let keypair = generate_keypair_random(param_set).unwrap();
        let empty_message = b"";
        
        let dummy_signature = DilithiumSignature::new(
            param_set,
            vec![0u8; param_set.signature_size()]
        ).unwrap();
        
        let result = verify_direct(&keypair.public_key, empty_message, &dummy_signature);
        assert!(result.is_err());
    }
    
    #[test]
    fn test_utils() {
        let param_set = ParameterSet::Dilithium2;
        
        let verify_time = utils::estimate_verification_time(param_set);
        assert!(verify_time.as_nanos() > 0);
        
        assert!(utils::should_pre_hash(common::MAX_MESSAGE_SIZE + 1));
        assert!(!utils::should_pre_hash(100));
        
        let context = utils::context_for_use_case("on_chain");
        assert!(context.pre_hash);
        
        let compute_units = utils::estimate_compute_units(param_set);
        assert!(compute_units > 0);
        
        let keypair = generate_keypair_random(param_set).unwrap();
        let message = b"Test";
        let signature = sign_direct(&keypair.secret_key, message).unwrap();
        
        assert!(utils::validate_compatibility(&keypair.public_key, &signature).is_ok());
    }
}