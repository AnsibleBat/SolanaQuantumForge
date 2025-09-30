use crate::{
    AlgoId, RegistryConfig, RegistryError, RegistryResult, SecurityLevel,
    QuantumSafeSigner, QuantumSafeKEM, QuantumSafeTrait, CryptoOperation,
    SignerWrapper, KEMWrapper, AlgorithmMetadata
};
use dashmap::DashMap;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(feature = "plugin-support")]
use crate::plugins::PluginManager;

#[derive(Debug)]
pub struct CryptoRegistry {
    
    signers: DashMap<AlgoId, Arc<dyn QuantumSafeSigner>>,
    
    kems: DashMap<AlgoId, Arc<dyn QuantumSafeKEM>>,
    
    config: RwLock<RegistryConfig>,
    
    metadata_cache: DashMap<AlgoId, (AlgorithmMetadata, Instant)>,
    
    #[cfg(feature = "plugin-support")]
    plugin_manager: Arc<PluginManager>,
    
    stats: RwLock<RegistryStats>,
}

impl CryptoRegistry {
    
    pub fn new() -> Self {
        Self {
            signers: DashMap::new(),
            kems: DashMap::new(),
            config: RwLock::new(RegistryConfig::new()),
            metadata_cache: DashMap::new(),
            #[cfg(feature = "plugin-support")]
            plugin_manager: Arc::new(PluginManager::new()),
            stats: RwLock::new(RegistryStats::new()),
        }
    }

    
    pub fn with_defaults() -> RegistryResult<Self> {
        let mut registry = Self::new();
        registry.load_default_algorithms()?;
        Ok(registry)
    }

    
    pub fn load_config<P: AsRef<Path>>(&mut self, path: P) -> RegistryResult<()> {
        let config = RegistryConfig::from_file(path)?;
        config.validate()?;
        
        *self.config.write() = config;
        self.reload_algorithms()?;
        
        #[cfg(feature = "plugin-support")]
        if let Some(plugin_config) = &self.config.read().plugins {
            self.plugin_manager.load_plugins(plugin_config)?;
        }
        
        Ok(())
    }

    
    pub fn set_config(&mut self, config: RegistryConfig) -> RegistryResult<()> {
        config.validate()?;
        *self.config.write() = config;
        self.reload_algorithms()?;
        Ok(())
    }

    
    pub fn config(&self) -> RegistryConfig {
        self.config.read().clone()
    }

    
    pub fn register_signer<T>(&self, signer: T) -> RegistryResult<()>
    where
        T: QuantumSafeSigner + 'static,
    {
        let algo_id = signer.algorithm_id();
        
        
        if self.signers.len() >= self.max_algorithms() {
            return Err(RegistryError::RegistryFull(self.max_algorithms()));
        }

        
        if self.signers.contains_key(&algo_id) {
            return Err(RegistryError::AlgorithmAlreadyRegistered(algo_id.to_string()));
        }

        
        let min_level = self.config.read().registry.min_security_level();
        if signer.security_level() < min_level {
            return Err(RegistryError::SecurityLevelTooLow(
                signer.security_level().as_u8(),
                min_level.as_u8()
            ));
        }

        
        self.signers.insert(algo_id, Arc::new(signer));
        
        
        self.stats.write().algorithms_registered += 1;
        
        log::info!("Registered signature algorithm: {}", algo_id);
        Ok(())
    }

    
    pub fn register_kem<T>(&self, kem: T) -> RegistryResult<()>
    where
        T: QuantumSafeKEM + 'static,
    {
        let algo_id = kem.algorithm_id();
        
        
        if self.kems.len() >= self.max_algorithms() {
            return Err(RegistryError::RegistryFull(self.max_algorithms()));
        }

        
        if self.kems.contains_key(&algo_id) {
            return Err(RegistryError::AlgorithmAlreadyRegistered(algo_id.to_string()));
        }

        
        let min_level = self.config.read().registry.min_security_level();
        if kem.security_level() < min_level {
            return Err(RegistryError::SecurityLevelTooLow(
                kem.security_level().as_u8(),
                min_level.as_u8()
            ));
        }

        
        self.kems.insert(algo_id, Arc::new(kem));
        
        
        self.stats.write().algorithms_registered += 1;
        
        log::info!("Registered KEM algorithm: {}", algo_id);
        Ok(())
    }

    
    pub fn get_signer(&self, algo_id: AlgoId) -> RegistryResult<Arc<dyn QuantumSafeSigner>> {
        
        if !self.is_algorithm_enabled(algo_id) {
            return Err(RegistryError::AlgorithmNotFound(format!("Algorithm {} is not enabled", algo_id)));
        }

        
        let signer = self.signers.get(&algo_id)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| RegistryError::AlgorithmNotFound(algo_id.to_string()))?;

        
        self.stats.write().algorithm_lookups += 1;

        Ok(signer)
    }

    
    pub fn get_kem(&self, algo_id: AlgoId) -> RegistryResult<Arc<dyn QuantumSafeKEM>> {
        
        if !self.is_algorithm_enabled(algo_id) {
            return Err(RegistryError::AlgorithmNotFound(format!("Algorithm {} is not enabled", algo_id)));
        }

        
        let kem = self.kems.get(&algo_id)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| RegistryError::AlgorithmNotFound(algo_id.to_string()))?;

        
        self.stats.write().algorithm_lookups += 1;

        Ok(kem)
    }

    
    pub fn get_metadata(&self, algo_id: AlgoId) -> AlgorithmMetadata {
        let cache_ttl = Duration::from_secs(self.config.read().registry.cache.ttl_seconds);
        
        
        if let Some(entry) = self.metadata_cache.get(&algo_id) {
            let (metadata, timestamp) = entry.value();
            if timestamp.elapsed() < cache_ttl {
                return metadata.clone();
            }
        }

        
        let metadata = AlgorithmMetadata::for_algorithm(algo_id);
        
        
        self.metadata_cache.insert(algo_id, (metadata.clone(), Instant::now()));
        
        metadata
    }

    
    pub fn list_signers(&self) -> Vec<AlgoId> {
        self.signers.iter()
            .filter(|entry| self.is_algorithm_enabled(*entry.key()))
            .map(|entry| *entry.key())
            .collect()
    }

    
    pub fn list_kems(&self) -> Vec<AlgoId> {
        self.kems.iter()
            .filter(|entry| self.is_algorithm_enabled(*entry.key()))
            .map(|entry| *entry.key())
            .collect()
    }

    
    pub fn list_algorithms(&self) -> Vec<AlgoId> {
        let mut algorithms = self.list_signers();
        algorithms.extend(self.list_kems());
        algorithms.sort_by_key(|a| a.to_string());
        algorithms.dedup();
        algorithms
    }

    
    pub fn is_algorithm_available(&self, algo_id: AlgoId) -> bool {
        self.is_algorithm_enabled(algo_id) && 
        (self.signers.contains_key(&algo_id) || self.kems.contains_key(&algo_id))
    }

    
    pub fn is_algorithm_enabled(&self, algo_id: AlgoId) -> bool {
        self.config.read().is_algorithm_enabled(algo_id)
    }

    
    pub fn get_best_algorithm(&self, operation: CryptoOperation, min_security_level: SecurityLevel) -> Option<AlgoId> {
        let algorithms = match operation {
            CryptoOperation::Signature => self.list_signers(),
            CryptoOperation::KeyEncapsulation => self.list_kems(),
            CryptoOperation::Hybrid => {
                
                
                self.list_algorithms()
            }
        };

        algorithms.into_iter()
            .filter(|&algo_id| {
                let metadata = self.get_metadata(algo_id);
                metadata.security_level >= min_security_level
            })
            .max_by_key(|&algo_id| {
                let config = self.config.read();
                config.get_algorithm_config(algo_id)
                    .map(|c| c.priority)
                    .unwrap_or(0)
            })
    }

    
    pub fn unregister_algorithm(&self, algo_id: AlgoId) -> RegistryResult<()> {
        let removed_signer = self.signers.remove(&algo_id).is_some();
        let removed_kem = self.kems.remove(&algo_id).is_some();
        
        if !removed_signer && !removed_kem {
            return Err(RegistryError::AlgorithmNotFound(algo_id.to_string()));
        }

        
        self.metadata_cache.remove(&algo_id);
        
        
        if removed_signer || removed_kem {
            self.stats.write().algorithms_unregistered += 1;
        }
        
        log::info!("Unregistered algorithm: {}", algo_id);
        Ok(())
    }

    
    pub fn clear(&self) {
        self.signers.clear();
        self.kems.clear();
        self.metadata_cache.clear();
        
        let mut stats = self.stats.write();
        stats.algorithms_registered = 0;
        stats.algorithms_unregistered = 0;
        
        log::info!("Cleared all registered algorithms");
    }

    
    pub fn stats(&self) -> RegistryStats {
        self.stats.read().clone()
    }

    
    pub fn validate_all(&self) -> RegistryResult<()> {
        let min_level = self.config.read().registry.min_security_level();
        
        for entry in self.signers.iter() {
            let signer = entry.value();
            if signer.security_level() < min_level {
                return Err(RegistryError::SecurityLevelTooLow(
                    signer.security_level().as_u8(),
                    min_level.as_u8()
                ));
            }
        }

        for entry in self.kems.iter() {
            let kem = entry.value();
            if kem.security_level() < min_level {
                return Err(RegistryError::SecurityLevelTooLow(
                    kem.security_level().as_u8(),
                    min_level.as_u8()
                ));
            }
        }

        Ok(())
    }

    
    fn load_default_algorithms(&mut self) -> RegistryResult<()> {
        let config = RegistryConfig::default_with_algorithms();
        *self.config.write() = config;
        
        
        for algo_id in self.config.read().enabled_algorithms() {
            match algo_id {
                AlgoId::Ed25519 => {
                    self.register_signer(Ed25519Signer::new())?;
                },
                AlgoId::X25519 => {
                    self.register_kem(X25519KEM::new())?;
                },
                
                
                AlgoId::Dilithium2 => {
                    
                    log::warn!("Dilithium2 implementation not available, skipping registration");
                },
                AlgoId::Kyber512 => {
                    
                    log::warn!("Kyber512 implementation not available, skipping registration");
                },
                _ => {
                    log::warn!("No default implementation available for {}", algo_id);
                }
            }
        }

        Ok(())
    }

    
    fn reload_algorithms(&mut self) -> RegistryResult<()> {
        
        
        self.validate_all()
    }

    
    fn max_algorithms(&self) -> usize {
        self.config.read().registry.max_algorithms.unwrap_or(crate::MAX_REGISTERED_ALGORITHMS)
    }
}

impl Default for CryptoRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Default)]
pub struct RegistryStats {
    
    pub algorithms_registered: u64,
    
    pub algorithms_unregistered: u64,
    
    pub algorithm_lookups: u64,
    
    pub cache_hits: u64,
    
    pub cache_misses: u64,
    
    pub created_at: Option<Instant>,
}

impl RegistryStats {
    
    pub fn new() -> Self {
        Self {
            created_at: Some(Instant::now()),
            ..Default::default()
        }
    }

    
    pub fn current_algorithms(&self) -> u64 {
        self.algorithms_registered.saturating_sub(self.algorithms_unregistered)
    }

    
    pub fn cache_hit_rate(&self) -> f64 {
        let total = self.cache_hits + self.cache_misses;
        if total == 0 {
            0.0
        } else {
            self.cache_hits as f64 / total as f64
        }
    }
}

#[derive(Debug)]
pub struct Ed25519Signer {
    _private: (),
}

impl Ed25519Signer {
    
    pub fn new() -> Self {
        Self { _private: () }
    }
}

impl QuantumSafeSigner for Ed25519Signer {
    fn keypair(&self) -> RegistryResult<(crate::PublicKey, crate::PrivateKey)> {
        use ed25519_dalek::{Keypair, PublicKey as Ed25519PublicKey, SecretKey};
        use rand::rngs::OsRng;

        let keypair = Keypair::generate(&mut OsRng);
        
        let public_key = crate::PublicKey::new(
            keypair.public.as_bytes().to_vec(),
            AlgoId::Ed25519
        );
        
        let private_key = crate::PrivateKey::new(
            keypair.secret.as_bytes().to_vec(),
            AlgoId::Ed25519
        );

        Ok((public_key, private_key))
    }

    fn sign(&self, message: &[u8], private_key: &crate::PrivateKey) -> RegistryResult<crate::Signature> {
        use ed25519_dalek::{Keypair, SecretKey, Signature as Ed25519Signature, Signer};

        self.validate_private_key(private_key)?;

        let secret_key = SecretKey::from_bytes(private_key.as_bytes())
            .map_err(|e| RegistryError::SigningFailed(e.to_string()))?;
        
        let public_key = ed25519_dalek::PublicKey::from(&secret_key);
        let keypair = Keypair { secret: secret_key, public: public_key };
        
        let signature = keypair.sign(message);
        
        Ok(crate::Signature::new(
            signature.to_bytes().to_vec(),
            AlgoId::Ed25519
        ))
    }

    fn verify(&self, message: &[u8], signature: &crate::Signature, public_key: &crate::PublicKey) -> RegistryResult<bool> {
        use ed25519_dalek::{PublicKey as Ed25519PublicKey, Signature as Ed25519Signature, Verifier};

        self.validate_public_key(public_key)?;
        self.validate_signature(signature)?;

        let public_key = Ed25519PublicKey::from_bytes(public_key.as_bytes())
            .map_err(|e| RegistryError::VerificationFailed(e.to_string()))?;
        
        let signature = Ed25519Signature::from_bytes(signature.as_bytes())
            .map_err(|e| RegistryError::VerificationFailed(e.to_string()))?;

        match public_key.verify(message, &signature) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    fn algorithm_id(&self) -> AlgoId {
        AlgoId::Ed25519
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::Level1
    }

    fn public_key_size(&self) -> usize {
        32
    }

    fn private_key_size(&self) -> usize {
        32
    }

    fn signature_size(&self) -> usize {
        64
    }
}

#[derive(Debug)]
pub struct X25519KEM {
    _private: (),
}

impl X25519KEM {
    
    pub fn new() -> Self {
        Self { _private: () }
    }
}

impl QuantumSafeKEM for X25519KEM {
    fn keypair(&self) -> RegistryResult<(crate::PublicKey, crate::PrivateKey)> {
        use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
        use rand::rngs::OsRng;

        let private_key_scalar = EphemeralSecret::new(OsRng);
        let public_key_point = X25519PublicKey::from(&private_key_scalar);
        
        let public_key = crate::PublicKey::new(
            public_key_point.as_bytes().to_vec(),
            AlgoId::X25519
        );
        
        
        
        let private_key = crate::PrivateKey::new(
            vec![0u8; 32], 
            AlgoId::X25519
        );

        Ok((public_key, private_key))
    }

    fn encapsulate(&self, public_key: &crate::PublicKey) -> RegistryResult<(crate::Ciphertext, crate::SharedSecret)> {
        use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
        use rand::rngs::OsRng;

        self.validate_public_key(public_key)?;

        let public_key_point = X25519PublicKey::from(*array_ref::array_ref!(public_key.as_bytes(), 0, 32));
        let ephemeral_secret = EphemeralSecret::new(OsRng);
        let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_secret);
        
        let shared_secret = ephemeral_secret.diffie_hellman(&public_key_point);
        
        let ciphertext = crate::Ciphertext::new(
            ephemeral_public.as_bytes().to_vec(),
            AlgoId::X25519
        );
        
        let shared_secret = crate::SharedSecret::new(
            shared_secret.as_bytes().to_vec(),
            AlgoId::X25519
        );

        Ok((ciphertext, shared_secret))
    }

    fn decapsulate(&self, ciphertext: &crate::Ciphertext, private_key: &crate::PrivateKey) -> RegistryResult<crate::SharedSecret> {
        
        
        self.validate_ciphertext(ciphertext)?;
        self.validate_private_key(private_key)?;

        
        Ok(crate::SharedSecret::new(
            vec![0u8; 32],
            AlgoId::X25519
        ))
    }

    fn algorithm_id(&self) -> AlgoId {
        AlgoId::X25519
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::Level1
    }

    fn public_key_size(&self) -> usize {
        32
    }

    fn private_key_size(&self) -> usize {
        32
    }

    fn ciphertext_size(&self) -> usize {
        32
    }

    fn shared_secret_size(&self) -> usize {
        32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_creation() {
        let registry = CryptoRegistry::new();
        assert_eq!(registry.list_algorithms().len(), 0);
        assert_eq!(registry.stats().current_algorithms(), 0);
    }

    #[test]
    fn test_register_signer() {
        let registry = CryptoRegistry::new();
        let signer = Ed25519Signer::new();
        
        assert!(registry.register_signer(signer).is_ok());
        assert_eq!(registry.signers.len(), 1);
        assert!(registry.signers.contains_key(&AlgoId::Ed25519));
    }

    #[test]
    fn test_register_kem() {
        let registry = CryptoRegistry::new();
        let kem = X25519KEM::new();
        
        assert!(registry.register_kem(kem).is_ok());
        assert_eq!(registry.kems.len(), 1);
        assert!(registry.kems.contains_key(&AlgoId::X25519));
    }

    #[test]
    fn test_algorithm_lookup() {
        let mut registry = CryptoRegistry::new();
        
        
        let mut config = RegistryConfig::default();
        config.registry.enabled_algos = vec!["Ed25519".to_string()];
        registry.set_config(config).unwrap();
        
        let signer = Ed25519Signer::new();
        registry.register_signer(signer).unwrap();
        
        let retrieved_signer = registry.get_signer(AlgoId::Ed25519);
        assert!(retrieved_signer.is_ok());
        
        let non_existent = registry.get_signer(AlgoId::Dilithium2);
        assert!(non_existent.is_err());
    }

    #[test]
    fn test_ed25519_signer() {
        let signer = Ed25519Signer::new();
        
        let (public_key, private_key) = signer.keypair().unwrap();
        assert_eq!(public_key.len(), 32);
        assert_eq!(private_key.len(), 32);
        
        let message = b"test message";
        let signature = signer.sign(message, &private_key).unwrap();
        assert_eq!(signature.len(), 64);
        
        let is_valid = signer.verify(message, &signature, &public_key).unwrap();
        assert!(is_valid);
        
        let wrong_message = b"wrong message";
        let is_invalid = signer.verify(wrong_message, &signature, &public_key).unwrap();
        assert!(!is_invalid);
    }

    #[test]
    fn test_registry_stats() {
        let registry = CryptoRegistry::new();
        let initial_stats = registry.stats();
        assert_eq!(initial_stats.algorithms_registered, 0);
        
        let signer = Ed25519Signer::new();
        registry.register_signer(signer).unwrap();
        
        let updated_stats = registry.stats();
        assert_eq!(updated_stats.algorithms_registered, 1);
        assert_eq!(updated_stats.current_algorithms(), 1);
    }

    #[test]
    fn test_duplicate_registration() {
        let registry = CryptoRegistry::new();
        
        let signer1 = Ed25519Signer::new();
        let signer2 = Ed25519Signer::new();
        
        assert!(registry.register_signer(signer1).is_ok());
        assert!(registry.register_signer(signer2).is_err());
    }

    #[test]
    fn test_metadata_caching() {
        let registry = CryptoRegistry::new();
        
        let metadata1 = registry.get_metadata(AlgoId::Dilithium2);
        let metadata2 = registry.get_metadata(AlgoId::Dilithium2);
        
        assert_eq!(metadata1, metadata2);
        assert_eq!(metadata1.algo_id, AlgoId::Dilithium2);
    }
}
